using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace PowerShell7Guard.CmdPolicy;

// Loaded into the newly launched cmd. There is no pipe, launcher, or
// managed executable here. The borrowed byte buffer lives for one call only.
public static class Entry
{
    const int Allow = 1, Hold = 2, Failed = -1;
    const int PacketLimit = 8 * 1024 * 1024, TextLimit = CmdSyntax.HardChars;
    const int PathLimit = 32767, FragmentLimit = 16384, KeyLimit = 256;
    const string PolicyUnavailable = "missing:cmd-policy-unavailable";
    static readonly Encoding Utf16 = new UnicodeEncoding(false, false, true);
    static readonly Regex References = new(@"([%!])([A-Za-z0-9_]{1,256})\1",
        RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    static readonly object Gate = new();
    static Session? session;

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern uint GetCurrentThreadId();

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle file,
        [Out] char[] path, uint capacity, uint flags);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct ProcessEntry
    {
        public uint Size, Usage, ProcessId;
        public UIntPtr DefaultHeap;
        public uint ModuleId, Threads, ParentProcessId;
        public int BasePriority;
        public uint Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Executable;
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern SafeWaitHandle CreateToolhelp32Snapshot(uint flags, uint pid);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool Process32FirstW(SafeWaitHandle snapshot, ref ProcessEntry entry);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern bool Process32NextW(SafeWaitHandle snapshot, ref ProcessEntry entry);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool GetProcessTimes(nint process, out long creation, out long exit,
        out long kernel, out long user);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool ProcessIdToSessionId(uint pid, out uint sessionId);

    [UnmanagedCallersOnly(EntryPoint = "GuardCmdPolicyReady")]
    public static int Ready(nint data, int length)
    {
        if (data != 0 || length != 0 || !OperatingSystem.IsWindows() || !Environment.Is64BitProcess)
            return Failed;

        try
        {
            lock (Gate)
            {
                if (session != null)
                    return Allow;
                Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
                int pid = Environment.ProcessId;
                if (!GetProcessTimes(new nint(-1), out long creation, out _, out _, out _) ||
                    !ProcessIdToSessionId((uint)pid, out uint windowsSession))
                    return Failed;
                string image = Environment.ProcessPath ?? throw new InvalidDataException();
                var pending = new Session(pid, creation, checked((int)windowsSession),
                    image, ParentProcessId(pid));
                var context = pending.Snapshot(1, ThreadId(), 0, Directory.GetCurrentDirectory(), false, new());
                var preflight = AstBridge.ScanCmd("rem", context);
                if (preflight.Reason == PolicyUnavailable || preflight.Blocked)
                    return Failed;
                session = pending;
                return Allow;
            }
        }
        catch (Exception) { return Failed; }
    }

    [UnmanagedCallersOnly(EntryPoint = "GuardCmdPolicyScan")]
    public static unsafe int Scan(nint data, int length)
    {
        if (data == 0 || length <= 0 || length > PacketLimit)
            return Failed;
        try
        {
            lock (Gate)
            {
                return session?.Scan(new ReadOnlySpan<byte>((void*)data, length)) ?? Failed;
            }
        }
        catch (Exception) { return Failed; }
    }

    static int ThreadId() => checked((int)GetCurrentThreadId());

    static int? ParentProcessId(int pid)
    {
        // Capture the OS-reported parent of this process only. A parent can
        // already have exited; this advisory value is not an identity check.
        const uint SnapshotProcess = 0x00000002;
        try
        {
            using var snapshot = CreateToolhelp32Snapshot(SnapshotProcess, 0);
            if (snapshot.IsInvalid)
                return null;
            var entry = new ProcessEntry { Size = (uint)Marshal.SizeOf<ProcessEntry>(), Executable = string.Empty };
            if (!Process32FirstW(snapshot, ref entry))
                return null;
            for (int i = 0; i < 65536; i++)
            {
                if (entry.ProcessId == (uint)pid)
                    return entry.ParentProcessId is > 0 and <= int.MaxValue ? (int)entry.ParentProcessId : null;
                if (!Process32NextW(snapshot, ref entry))
                    break;
            }
        }
        catch (Exception) { }
        return null;
    }

    static void Check(bool valid)
    {
        if (!valid)
            throw new InvalidDataException();
    }

    sealed class Session(int pid, long creation, int windowsSession, string image, int? parentPid)
    {
        readonly Guid id = Guid.NewGuid();
        readonly Dictionary<string, FileStream> retained = new(StringComparer.OrdinalIgnoreCase);
        (string Path, ulong Epoch)? previousBatch;

        internal CmdProcessContext Snapshot(long seq, int tid, int cp, string cwd, bool delayed,
            Dictionary<string, string> env) =>
            new(pid, creation, windowsSession, id, seq, image, cwd, delayed, env, tid, parentPid, cp);

        internal int Scan(ReadOnlySpan<byte> data)
        {
            var frame = new Frame(data);
            long seq = checked((long)frame.U64());
            int origin = frame.Count(4);
            int tid = frame.Count(int.MaxValue);
            bool complete = frame.Bit(), delayed = frame.Bit();
            int cp = frame.Count(ushort.MaxValue);
            string cwd = frame.Text(PathLimit), batchPath = frame.Text(PathLimit);
            ulong epoch = frame.U64();
            Check(seq > 0 && origin != 0 && tid != 0 && tid == ThreadId() && cp != 0 &&
                Path.IsPathFullyQualified(cwd) && (origin == 3 ? batchPath.Length != 0 : batchPath.Length == 0 && epoch == 0));

            var fragments = new string[frame.Count(FragmentLimit)];
            int chars = 0;
            for (int i = 0; i < fragments.Length; i++)
            {
                fragments[i] = frame.Text(8194);
                chars += fragments[i].Length;
                Check(chars <= TextLimit);
            }
            var env = frame.Environment();
            if (!complete)
            {
                frame.End();
                return Hold;
            }
            int nodes = 0;
            var root = frame.Node(0, ref nodes);
            frame.End();
            Check(fragments.Length != 0);

            if (origin == 3 && previousBatch != (batchPath, epoch))
            {
                try
                {
                    var source = ReadBatch(batchPath, cp);
                    var variables = new Dictionary<string, string>(env, StringComparer.OrdinalIgnoreCase);
                    int valueChars = variables.Values.Sum(v => v.Length);
                    var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (Match match in References.Matches(source))
                    {
                        var name = match.Groups[2].Value;
                        if (variables.ContainsKey(name) || !names.Add(name))
                            continue;
                        Check(names.Count <= KeyLimit);
                        var value = System.Environment.GetEnvironmentVariable(name);
                        if (value == null)
                            continue;
                        valueChars += value.Length;
                        Check(variables.Count < KeyLimit && value.Length <= PathLimit && valueChars <= TextLimit);
                        variables[name] = value;
                    }
                    var result = AstBridge.ScanCmd(source, Snapshot(seq, tid, cp, cwd, delayed, variables));
                    if (result.Reason == PolicyUnavailable)
                        return Failed;
                    if (result.Blocked || result.Syntax.Issue.Length != 0 || result.Syntax.NeedsContinuation)
                        return Hold;
                    previousBatch = (batchPath, epoch);
                }
                catch (Exception e) when (e is IOException or InvalidDataException or UnauthorizedAccessException
                    or ArgumentException or RegexMatchTimeoutException)
                {
                    return Hold;
                }
            }

            var unit = new CmdNativeUnit(fragments, root, Snapshot(seq, tid, cp, cwd, delayed, env),
                origin switch
                {
                    1 => "startup",
                    2 => "interactive",
                    3 => "batch",
                    _ => "call"
                });
            var (decision, reason) = AstBridge.ScanNativeCmd(unit);
            return reason == PolicyUnavailable ? Failed : decision == 1 ? Hold : Allow;
        }

        string ReadBatch(string path, int codePage)
        {
            Check(path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\' &&
                !path.AsSpan(2).Contains(':') && !path.Any(c => c < ' ' || c is '%' or '!' or '"') &&
                (path.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".bat", StringComparison.OrdinalIgnoreCase)) &&
                new DriveInfo(path[..3]).DriveType == DriveType.Fixed);
            path = Path.GetFullPath(path);
            bool existing = retained.TryGetValue(path, out var stream);
            if (!existing)
            {
                Check(retained.Count < 32);
                for (string? p = path; p != null; p = Path.GetDirectoryName(p))
                    Check((File.GetAttributes(p) & (FileAttributes.ReparsePoint | FileAttributes.Device)) == 0);
                stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            }
            try
            {
                var current = stream!;
                if (!existing)
                {
                    var final = new char[PathLimit + 1];
                    uint n = GetFinalPathNameByHandleW(current.SafeFileHandle, final, (uint)final.Length, 0);
                    Check(n > 4 && n < (uint)final.Length && final.AsSpan(0, 4).SequenceEqual(@"\\?\".AsSpan()) &&
                        MemoryExtensions.Equals(final.AsSpan(4, (int)n - 4), path.AsSpan(), StringComparison.OrdinalIgnoreCase));
                }
                Check(current.Length <= 4L * TextLimit);
                var bytes = new byte[(int)current.Length];
                current.Position = 0;
                current.ReadExactly(bytes);
                var codec = Encoding.GetEncoding(codePage, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
                int bom = codePage == 65001 && bytes.AsSpan().StartsWith(new byte[] { 0xef, 0xbb, 0xbf }) ? 3 : 0;
                string source = codec.GetString(bytes, bom, bytes.Length - bom);
                Check(source.Length <= TextLimit && !source.Contains('\0'));
                if (!existing)
                    retained.Add(path, current);
                return source;
            }
            catch
            {
                if (!existing)
                    stream?.Dispose();
                throw;
            }
        }
    }

    ref struct Frame(ReadOnlySpan<byte> bytes)
    {
        ReadOnlySpan<byte> remaining = bytes;

        ReadOnlySpan<byte> Take(int n)
        {
            Check(n >= 0 && n <= remaining.Length);
            var result = remaining[..n];
            remaining = remaining[n..];
            return result;
        }

        uint U32() => BinaryPrimitives.ReadUInt32LittleEndian(Take(sizeof(uint)));
        internal ulong U64() => BinaryPrimitives.ReadUInt64LittleEndian(Take(sizeof(ulong)));

        internal int Count(int limit)
        {
            uint n = U32();
            Check(n <= (uint)limit);
            return (int)n;
        }

        internal bool Bit() => Count(1) != 0;
        internal void End() => Check(remaining.IsEmpty);

        internal string Text(int limit = TextLimit)
        {
            var text = Utf16.GetString(Take(Count(limit) * sizeof(char)));
            Check(!text.Contains('\0'));
            return text;
        }

        internal Dictionary<string, string> Environment()
        {
            int n = Count(KeyLimit), chars = 0;
            var env = new Dictionary<string, string>(n, StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < n; i++)
            {
                var key = Text(256);
                var value = Text(PathLimit);
                chars += value.Length;
                Check(key.Length != 0 && key.All(c => char.IsAsciiLetterOrDigit(c) || c == '_') &&
                    chars <= TextLimit && env.TryAdd(key, value));
            }
            return env;
        }

        internal CmdNativeNode Node(int depth, ref int nodes)
        {
            Check(depth <= 64 && ++nodes <= 4096);
            uint kind = U32(), flags = U32();
            string head = Text(8194), tail = Text(8194);
            var redirects = new CmdNativeNode.Redirect[Count(64)];
            for (int i = 0; i < redirects.Length; i++)
                redirects[i] = new(Count(ushort.MaxValue), Count(2), Text(8194));
            var children = new CmdNativeNode[Count(3)];
            for (int i = 0; i < children.Length; i++)
                children[i] = Node(depth + 1, ref nodes);
            return new(kind, flags, head, tail, redirects, children);
        }
    }
}
