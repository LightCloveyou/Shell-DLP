using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        sealed partial class AdapterContext
        {
            static bool InFolder(string path, string root) => path.StartsWith(
                root.EndsWith("\\", StringComparison.Ordinal) ? root : root + "\\", StringComparison.OrdinalIgnoreCase);
            Payload InspectFilePayload(string? raw, bool needText, out Disk.Sample? sample, bool forceBytes = false, System.Text.Encoding? encoding = null, bool decodeUnavailable = false, Func<string, string>? sliceText = null, int? tailLines = null, long? headLines = null, string? delimiter = null, bool inspectArchive = true, bool symbolicCompressionCopy = false)
            {
                sample = null;
                if (policy == null)
                    return Missing(policyProblem);
                var path = Disk.Bind(raw, cwd);
                if (path == null)
                {
                    var external = Disk.ExternalRulePath(raw);
                    if (external == null)
                        return Missing("file-path");
                    // Apply configured path rules, but don't open shares or removable
                    // devices in the AMSI callback (availability and identity are unknown).
                    return FilePathEvidence(external, "file-external-content");
                }
                if (PendingFiles.ContainsKey(path))
                    return FilePathEvidence(path, "file-pending");
                if (barrier && !plannedFiles.Contains(path))
                {
                    // An opaque statement may change the provider, working directory or
                    // file bytes. An absolute configured path is still a separate fact.
                    if (barrier && (raw == null || raw.Length < 3 || raw[1] != ':' ||
                        (raw[2] != '\\' && raw[2] != '/')))
                        return Missing("file-location-changed");
                    return FilePathEvidence(path, "file-after-unknown-effects");
                }
                if (plannedFiles.Contains(path))
                {
                    if (!predictedWrites.TryGetValue(path, out var write))
                        return FilePathEvidence(path, "file-pending");
                    if (write.Issue == "file-moved")
                        return write;
                    if (write.PredictedAttributes?.HasFlag(FileAttributes.Directory) == true)
                        return Missing("file-is-directory");
                    var plannedMarks = ConfiguredPathMarks(policy, path, path, out _);
                    if (plannedMarks.Length != 0)
                    {
                        // The destination is also a source in its own right. Do not
                        // mutate a prediction shared with another branch or file.
                        write = write.Copy();
                        write.Tags = MergeActiveMarks(write.Tags.Concat(plannedMarks));
                    }
                    if (write.MayReadOriginal)
                    {
                        plannedFiles.Remove(path);
                        try
                        {
                            var original = InspectFilePayload(path, needText, out _, forceBytes, encoding, decodeUnavailable, sliceText, tailLines, headLines, delimiter, inspectArchive);
                            var alternative = UnknownValue("conditional-file-content", write, original);
                            alternative.IsString = needText && !forceBytes && !decodeUnavailable;
                            return alternative;
                        }
                        finally { plannedFiles.Add(path); }
                    }
                    if (!needText && !forceBytes)
                        return write.Via(path);
                    if (forceBytes && write.Bytes is { } bytes)
                        return Bytes(bytes, path, write.Tags);
                    if (needText && !decodeUnavailable)
                    {
                        if (encoding == null && write.IsString && write.Text is string predicted)
                        {
                            if (sliceText == null)
                                return write.Via(path);
                            var selected = CreateTextPayload(sliceText(predicted), path, FileRecordMarks(write));
                            selected.Complete &= write.Complete;
                            return selected;
                        }
                        if (write.Bytes is { } data)
                        {
                            string? decoded = null;
                            try
                            {
                                if (encoding == null)
                                    decoded = Disk.Decode(data);
                                else
                                {
                                    using var stream = new MemoryStream(data, false);
                                    using var reader = new StreamReader(stream, encoding, detectEncodingFromByteOrderMarks: true);
                                    decoded = reader.ReadToEnd();
                                }
                            }
                            catch (ArgumentException) { }
                            if (decoded != null)
                                return CreateTextPayload(sliceText == null ? decoded : sliceText(decoded), path, FileRecordMarks(write));
                        }
                    }
                    return new Payload
                    {
                        SourceRef = path,
                        Tags = sliceText == null ? write.Tags : FileRecordMarks(write),
                        Issue = decodeUnavailable ? "file-encoding" : "file-pending-format"
                    };
                }
                if (!BeginFile())
                    return FilePathEvidence(path, "file-budget");
                bool metadataCurrent = Store.RefreshDerived(file: true);
                policy = Store.Current(out policyProblem);
                if (policy == null || policyProblem.Length != 0)
                    return Missing("policy-unavailable-or-invalid");
                var snapshot = policy;
                bool requireValue = needText || forceBytes || sliceText != null || headLines.HasValue || tailLines.HasValue || delimiter != null;
                bool checkText = false, pathOnly = false;
                string? confirmedPath = null;
                Mark[] pathMarks = Array.Empty<Mark>();
                bool NeedsContent(Disk.Sample identity)
                {
                    confirmedPath = identity.Path;
                    pathMarks = ConfiguredPathMarks(snapshot, path, identity.Path, out bool blocks);
                    // A path warning must not mask an independent blocking text rule.
                    // Compression output is already symbolic: a definitive blocking path and
                    // the confirmed remaining length suffice. Ordinary byte consumers still read.
                    pathOnly = symbolicCompressionCopy && blocks ||
                        pathMarks.Length != 0 && !requireValue &&
                        (blocks || !snapshot.Rules.Any(r => r.Action == "block" && r.Texts.Length != 0));
                    identity.ContentSkippedForPath = pathOnly;
                    // An unknown decoder cannot establish any textual match. Keep
                    // file-encoding uncertainty instead of reading bytes as default UTF.
                    checkText = !pathOnly && (forceBytes || !decodeUnavailable && (requireValue || snapshot.FileTextRules.Length != 0));
                    return checkText;
                }
                long limit = snapshot.MaxFileBytes == 0 ? long.MaxValue : snapshot.MaxFileBytes;
                Action<Stream, long, Disk.Sample>? streamScan = null;
                if (!decodeUnavailable)
                {
                    if (delimiter != null)
                        streamScan = (stream, size, result) => ScanFileStream(stream, size, result, snapshot, limit, encoding,
                            selection: new DelimitedSelection(delimiter, headLines, tailLines));
                    else if (tailLines is int lines)
                        streamScan = (stream, size, result) => ScanFileTail(stream, size, result, snapshot, limit, encoding, lines);
                    else if (headLines is long first)
                        streamScan = (stream, size, result) => ScanFileHead(stream, size, result, snapshot, limit, encoding, first);
                    else if (sliceText == null)
                        streamScan = (stream, size, result) => ScanFileStream(stream, size, result, snapshot, limit, encoding);
                }
                if (snapshot.MaxTotalFileBytes != 0)
                    limit = Math.Min(limit, Math.Max(0, snapshot.MaxTotalFileBytes - fileBytesReserved));
                string readPath = Disk.ClearAncestors(path) ? path : Disk.ResolveLocalPath(path, () => FileTimeAvailable) ?? path;
                sample = Disk.TrySample(readPath, true, limit, streamScan,
                    reader: snapshot.MaxTotalFileBytes == 0 ? null : stream => new CountedFileStream(stream, this, snapshot.MaxTotalFileBytes),
                    needsContent: NeedsContent);
                if (sample == null)
                {
                    if (confirmedPath != null && pathMarks.Length != 0)
                    {
                        var unavailable = new Payload { SourceRef = confirmedPath, Tags = pathMarks, Issue = "file-content-unavailable" };
                        RecordSource(unavailable, "file");
                        return unavailable;
                    }
                    return Disk.TargetStamp(path) == "" ? Missing("file-unavailable") : FilePathEvidence(path, "file-unavailable");
                }
                var witnessed = Witness(sample.Path, sample.Stamp);
                var tags = pathMarks.Concat(witnessed).Concat(sample.StreamMarks).ToList();
                bool stale = false;
                foreach (var rule in snapshot.Rules)
                {
                    foreach (var entry in rule.Copies)
                    {
                        string copyPath = ConfigPath(entry.GetString("path"), Path.GetDirectoryName(Store.Config)!);
                        if (!PathEq(copyPath, sample.Path))
                            continue;
                        if (entry.GetString("stamp") != sample.Stamp)
                        {
                            stale |= witnessed.Length == 0;
                            continue;
                        }
                        string origin = entry.GetString("origin").Length > 0 ? entry.GetString("origin") : entry.GetString("copied_from");
                        tags.Add(new Mark(rule.Id, origin, entry.GetString("route").Length == 0
                            ? entry.GetString("copied_from") + " → " + sample.Path : entry.GetString("route")));
                    }
                }
                if (encoding != null && sample.Bytes != null)
                {
                    try
                    {
                        using var input = new MemoryStream(sample.Bytes, false);
                        using var reader = new StreamReader(input, encoding, detectEncodingFromByteOrderMarks: true);
                        sample.Text = reader.ReadToEnd();
                    }
                    catch (ArgumentException) { sample.Text = null; }
                }
                if (decodeUnavailable)
                {
                    var evidence = new Payload { SourceRef = sample.Path, Tags = MergeActiveMarks(tags), Issue = "file-encoding" };
                    RecordSource(evidence, "file");
                    return evidence;
                }
                if (sliceText != null && sample.Text != null && !sample.LineSelectionApplied)
                    sample.Text = sliceText(sample.Text);
                var result = pathOnly ? new Payload { SourceRef = sample.Path, Tags = MergeActiveMarks(tags) }
                    : CreateTextPayload(sample.Text, sample.Path, MergeActiveMarks(tags));
                bool checkedText = sample.Text != null || (!needText && !forceBytes && sample.StreamChecked);
                result.Complete = (!checkText || checkedText) && !stale && metadataCurrent;
                result.Issue = !metadataCurrent ? "copy-generation" : stale ? "copy-stale" :
                    result.Complete ? "" : sample.StreamIssue.Length != 0 ? sample.StreamIssue : "file-content";
                if (!pathOnly && inspectArchive && !needText && ArchiveKind(sample.Path, sample.Bytes ?? sample.Probe) is string kind)
                {
                    var packed = sample.Bytes == null ? Missing("archive-not-materialized") : InspectPacked(sample.Bytes, sample.Path, kind);
                    result = Combine(result, packed, preserveCompleteness: false);
                    if (!metadataCurrent || stale)
                    {
                        result.Complete = false;
                        result.Issue = !metadataCurrent ? "copy-generation" : "copy-stale";
                    }
                }
                if (UncertainFileTree(Path.GetDirectoryName(path)))
                {
                    result.InspectionPartial = true;
                    if (result.Issue.Length == 0)
                        result.Issue = "file-after-unknown-write";
                }
                RecordSource(result, "file");
                return result;
            }

            static Mark[] ConfiguredPathMarks(Policy snapshot, string boundPath, string actualPath, out bool blocks)
            {
                var marks = new List<Mark>();
                blocks = false;
                bool distinct = !PathEq(boundPath, actualPath);
                foreach (var rule in snapshot.Rules)
                {
                    bool Match(string p) => rule.Files.Any(f => PathEq(f, p)) || rule.Folders.Any(f => InFolder(p, f));
                    string? origin = Match(actualPath) ? actualPath : distinct && Match(boundPath) ? boundPath : null;
                    if (origin == null)
                        continue;
                    marks.Add(new Mark(rule.Id, origin, origin));
                    blocks |= rule.Action == "block";
                }
                return marks.ToArray();
            }

            Payload FilePathEvidence(string path, string issue)
            {
                var evidence = new Payload { Tags = ConfiguredPathMarks(policy!, path, path, out _), SourceRef = path, Issue = issue };
                RecordSource(evidence, "file");
                return evidence;
            }

            void RecordSource(Payload payload, string kind)
            {
                if (payload.Tags.Length != 0)
                    plan.RecordSensitiveSource(kind, payload.SourceRef, currentStage, payload.Tags);
            }

            Mark[] FileRecordMarks(Payload source) => source.Tags.Where(mark => FindRule(mark.Id) is { } rule &&
                (rule.Sources.Any(s => mark.Origin.Equals(s, StringComparison.OrdinalIgnoreCase) ||
                     mark.Origin.StartsWith(s + "#", StringComparison.OrdinalIgnoreCase)) ||
                 rule.Files.Any(path => PathEq(path, mark.Origin) || PathEq(path, source.SourceRef)) ||
                 rule.Folders.Any(path => InFolder(mark.Origin, path) || InFolder(source.SourceRef, path)) ||
                 rule.Copies.Any(copy => copy.GetString("origin") == mark.Origin && mark.Origin != source.SourceRef))).ToArray();

        }
    }
}
