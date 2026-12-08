using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        sealed partial class AdapterContext
        {
            Payload? LocalCommand(object command, string name, Payload? pipe)
            {
                if (name == "join-path")
                    return JoinFilePath(command, pipe);
                if (name == "expand-archive")
                    return ExpandZipCommand(command, pipe);
                if (name.StartsWith("native-read:", StringComparison.Ordinal))
                    return NativeRead(command, name.Substring(12), NativeInput(pipe));
                if (name is "import-csv" or "convertfrom-csv")
                    return ReadCsv(command, name, pipe);
                if (name is "resolve-path" or "convert-path" or "get-filehash")
                    return ReadMetadata(command, name, pipe);
                if (name == "get-variable")
                    return ReadNamedVariable(command, pipe);
                if (name == "get-acl")
                    return ReadAcl(command, pipe);
                if (name == "group-object")
                    return GroupRead(command, pipe);
                if (name == "get-member")
                    return MemberRead(command, pipe);
                if (name is "get-process" or "get-service" or "get-history" or "read-host" or "get-computerinfo" or "get-netipconfiguration" or "get-location")
                    return ReadSystemCommand(command, name, pipe);
                if (name == "convertfrom-stringdata")
                    return ReadStringData(command, pipe);
                if (name == "import-localizeddata")
                    return ReadLocalizedData(command, pipe);
                if (name is "get-clipboard" or "get-itemproperty" or "get-itempropertyvalue" or "get-winevent" or "get-ciminstance")
                    return ReadLocalSource(command, name, pipe);
                if (name == "select-string")
                    return SearchText(command, pipe);
                if (name == "format-hex")
                    return FormatHex(command, pipe);
                if (name == "select-object")
                    return SelectReadProperties(command, pipe);
                if (name is "import-powershelldatafile" or "import-clixml" or "convertfrom-json" or "select-xml")
                    return ReadStructured(command, name, pipe);
                if (name == "get-item")
                    return GetFileItem(command, pipe);
                if (name == "get-childitem")
                    return FileSet(command, pipe);
                if (name == "convertto-json")
                    return ConvertJson(command, pipe);
                if (name == "compress-archive")
                {
                    if (pipe != null || !PlanArchive(command))
                    {
                        UncertainWrite("archive-creation-shape");
                    }
                    return null;
                }
                if (name == "get-content")
                {
                    using var args = new CommandArguments(this, command, ContentArgs, ContentFlags);
                    Payload Done(Payload result)
                    {
                        if (args.Valid && args.Has("Wait"))
                        {
                            result = UnknownValue("file-wait-future-records", result);
                            result.UnmaterializedFileRecords = true;
                        }
                        return result;
                    }
                    var from = PathArg(args, 0, out int total);
                    if (!args.Valid || from == null || args.Plain.Count != total)
                        return Done(Missing("file-read-shape"));
                    if (args.Has("Credential"))
                        return Done(Missing("file-read-credential"));
                    var delimiter = args.Has("Delimiter") ? EvaluateExpressionValue(args.Get("Delimiter")).Text : null;
                    if (args.Has("Delimiter") && (args.Has("Raw") || args.Has("AsByteStream")))
                        return Done(Missing("file-delimiter"));
                    if (delimiter == "")
                        return Done(CollectElements(Array.Empty<Payload>()));
                    bool unknownDelimiter = args.Has("Delimiter") && delimiter == null;
                    if (delimiter == "\n")
                        delimiter = null;
                    if (args.Has("Wait") && args.Has("Raw"))
                        return Done(Missing("file-wait-raw-binding"));
                    long readCount = 1;
                    bool countKnown = !args.Has("ReadCount") || long.TryParse(EvaluateExpressionValue(args.Get("ReadCount")).Text,
                        NumberStyles.Integer, CultureInfo.InvariantCulture, out readCount);
                    bool tail = args.Has("Tail"), head = args.Has("TotalCount");
                    Func<string, string>? slice = null;
                    int? tailLines = null;
                    long? headLines = null;
                    if (tail || head)
                    {
                        if (tail && head || args.Has("Raw") ||
                            !long.TryParse(EvaluateExpressionValue(args.Get(tail ? "Tail" : "TotalCount")).Text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var take) || take < 0 ||
                            (tail && take > int.MaxValue))
                            return Done(Missing("file-line-count"));
                        if (take == 0 && !(tail && args.Has("Wait")))
                            return Done(new Payload { Elements = Array.Empty<Payload>(), Complete = true, SourceRef = "empty-file-selection" });
                        int count = (int)Math.Min(int.MaxValue, take);
                        slice = delimiter == null ? s => SliceLines(s, count, tail) :
                            s => string.Concat(tail ? DelimitedRecords(s, delimiter).TakeLast(count) : DelimitedRecords(s, delimiter).Take(count));
                        if (tail)
                            tailLines = (int)take;
                        else
                            headLines = take;
                    }
                    if (unknownDelimiter && (head || tail))
                        slice = _ => "";
                    var paths = EvaluateExpressionValue(from);
                    if (paths.Text?.StartsWith("env:", StringComparison.OrdinalIgnoreCase) == true)
                    {
                        if (args.Named.Keys.Except(Paths.Concat(CommonNames), StringComparer.OrdinalIgnoreCase).Any())
                            return Done(Missing("environment-content-arguments"));
                        return Done(EnvironmentItem(paths, "get-content") ?? Missing("environment-selection"));
                    }
                    System.Text.Encoding? encoding = null;
                    if (args.Has("Encoding"))
                        encoding = EvaluateExpressionValue(args.Get("Encoding")).Text?.ToLowerInvariant() switch
                        {
                            "utf8" or "utf8nobom" or "utf8bom" or "65001" => StrictUtf8,
                            "unicode" or "1200" => new System.Text.UnicodeEncoding(false, true, true),
                            "bigendianunicode" or "1201" => new System.Text.UnicodeEncoding(true, true, true),
                            "utf32" or "12000" => new System.Text.UTF32Encoding(false, true, true),
                            "bigendianutf32" or "12001" => new System.Text.UTF32Encoding(true, true, true),
                            "ascii" or "20127" => System.Text.Encoding.ASCII,
                            _ => null
                        };
                    bool unknownEncoding = args.Has("Encoding") && encoding == null;
                    using var selected = SelectFilePaths(paths, args).GetEnumerator();
                    if (!selected.MoveNext())
                        return Done(CollectElements(Array.Empty<Payload>()));
                    var first = selected.Current;
                    bool multiple = selected.MoveNext();
                    int byteBudget = Limits.MaxCollection, rawRoom = MaxContent;
                    if (args.Has("AsByteStream"))
                    {
                        IEnumerable<Payload> Selections()
                        {
                            yield return first;
                            if (multiple)
                                do
                                {
                                    yield return selected.Current;
                                } while (selected.MoveNext());
                        }
                        var batches = new List<Payload>();
                        foreach (var path in Selections())
                        {
                            if (!IsWithinTimeBudget() || batches.Count >= Limits.MaxCollection)
                            {
                                batches.Add(Missing("file-byte-path-limit"));
                                break;
                            }
                            batches.Add(ReadPath(path));
                        }
                        var records = JoinReadBatches(batches, "Get-Content bytes");
                        if (!args.Has("Wait") && capture?.Destination != null)
                            capture.Records = records;
                        return Done(records.Complete && records.Elements?.Length == 1 ? records.Elements[0] : records);
                    }
                    if (!multiple)
                    {
                        var single = ReadPath(first);
                        return Done(first.InspectionPartial ? Partial(single, "conditional-file-selection") : single);
                    }
                    if (args.Has("Raw") && countKnown && readCount == 1)
                    {
                        IEnumerable<Payload> RawRecords()
                        {
                            Payload? Record(Payload path)
                            {
                                var p = ReadPath(path);
                                if (path.InspectionPartial)
                                    return UnknownValue("conditional-file-selection", p);
                                if (p.Complete && p.Elements?.Length == 0)
                                    return null;
                                return p;
                            }
                            if (Record(first) is Payload start)
                                yield return start;
                            do
                            {
                                if (Record(selected.Current) is Payload next)
                                    yield return next;
                            } while (selected.MoveNext());
                        }
                        var records = CollectRawReads(RawRecords());
                        if (!args.Has("Wait") && capture?.Destination != null)
                            capture.Records = records;
                        return Done(records.Complete && records.Elements?.Length == 1 ? records.Elements[0] : records);
                    }
                    IEnumerable<Payload> ReadAll()
                    {
                        yield return ReadPath(first);
                        do
                        {
                            yield return ReadPath(selected.Current);
                        } while (selected.MoveNext());
                    }
                    var combined = Partial(AggregateFileEvidence(ReadAll(), "Get-Content paths"), "file-multi-records");
                    if (!args.Has("AsByteStream") && countKnown)
                    {
                        combined.UnmaterializedFileRecords = true;
                        if (args.Has("Raw"))
                            combined.Issue = "file-multi-raw";
                        else if (readCount != 1)
                            combined.Issue = "file-multi-groups";
                    }
                    return Done(combined);

                    Payload ReadPath(Payload path)
                    {
                        if (path.Text == null)
                            return path;
                        var rawPath = path.Text;
                        var alternate = args.Has("Stream") && !DefaultDataStream(args);
                        string? streamName = alternate ? ExactString(EvaluateExpressionValue(args.Get("Stream"))) : null;
                        if (alternate && !Disk.SafeStreamName(streamName))
                        {
                            var bound = Disk.Bind(rawPath, cwd) ?? Disk.ExternalRulePath(rawPath);
                            var stream = bound != null && policy != null ? FilePathEvidence(bound, "file-alternate-stream") : Missing("file-alternate-stream");
                            stream.InspectionPartial = true;
                            stream.IsString = args.Has("Raw") && !args.Has("AsByteStream");
                            stream.UnmaterializedFileRecords = !stream.IsString;
                            return stream;
                        }
                        if (args.Has("AsByteStream"))
                        {
                            Disk.Sample? binary;
                            var file = alternate ? ReadDataStream(rawPath, streamName!, out binary, true, null, false, null) :
                                InspectFilePayload(rawPath, false, out binary, forceBytes: true, inspectArchive: false);
                            var data = binary?.Bytes ?? file.Bytes;
                            if (data == null || path.InspectionPartial || file.MayReadOriginal || file.InspectionPartial || !countKnown)
                                return new Payload
                                {
                                    Tags = FileRecordMarks(file),
                                    SourceRef = file.SourceRef,
                                    InspectionPartial = true,
                                    Issue = !countKnown ? "file-byte-read-count" : "file-bytes-unavailable"
                                };
                            return FileByteRecords(file, data, args.Has("Raw"), readCount, headLines, tailLines, ref byteBudget, ref rawRoom);
                        }
                        Disk.Sample? sample;
                        var result = alternate ? ReadDataStream(rawPath, streamName!, out sample, false, encoding, unknownEncoding, slice) :
                            InspectFilePayload(rawPath, true, out sample, encoding: encoding,
                            decodeUnavailable: unknownEncoding, sliceText: slice, tailLines: unknownDelimiter ? null : tailLines, headLines: unknownDelimiter ? null : headLines, delimiter: delimiter);
                        var fileText = sample?.Text ?? (result.IsString ? result.Text : null);
                        if (args.Has("Raw") && fileText == "" && result.Complete && !result.InspectionPartial)
                            return CollectElements(Array.Empty<Payload>());
                        if (!unknownEncoding && (sample != null || result.Tags.Length != 0 || result.MayReadOriginal))
                        {
                            if (args.Has("Raw"))
                                result.IsString = true;
                            else if (!result.Complete && fileText == null && countKnown)
                            {
                                result.UnmaterializedFileRecords = true;
                                if (readCount > 1)
                                    result.Issue = "file-unmaterialized-groups";
                            }
                        }
                        if (result.Issue == "file-encoding")
                            return result;
                        if (delimiter != null || unknownDelimiter)
                        {
                            if (delimiter == null || fileText == null || !countKnown)
                            {
                                var partial = UnknownValue(sample?.StreamIssue is { Length: > 0 } reason ? reason : "file-delimited-records", result);
                                partial.UnmaterializedFileRecords = true;
                                return partial;
                            }
                            var records = DelimitedRecords(fileText, delimiter).Take(ProbeCount(Limits.MaxLines)).ToArray();
                            if (records.Length > Limits.MaxLines)
                            {
                                var partial = UnknownValue("file-delimited-record-limit", result);
                                partial.UnmaterializedFileRecords = true;
                                return partial;
                            }
                            var marks = FileRecordMarks(result);
                            var items = records.Select(r => CreateTextPayload(r, result.SourceRef, marks)).ToArray();
                            if (readCount == 1)
                            {
                                var output = CollectElements(items);
                                if (items.Length == 1)
                                    output = items[0].Copy();
                                output.Tags = MergeActiveMarks(KnownMarks(items).Concat(output.Tags));
                                output.InspectionPartial |= result.InspectionPartial || !result.Complete;
                                if (records.Sum(r => (long)r.Length + Environment.NewLine.Length) <= MaxContent)
                                {
                                    output.PipeText = records.Length == 0 ? "" : string.Join(Environment.NewLine, records) + Environment.NewLine;
                                    output.Tags = MergeActiveMarks(output.Tags.Concat(CreateTextPayload(output.PipeText, result.SourceRef).Tags));
                                }
                                if (items.Length == 1)
                                    output.Elements = items;
                                return output;
                            }
                            int size = readCount <= 0 ? Math.Max(1, items.Length) : (int)Math.Min(int.MaxValue, readCount);
                            var groups = items.Select((record, i) => (record, i)).GroupBy(e => e.i / size)
                                .Select(g => CollectElements(g.Select(e => e.record))).ToArray();
                            var grouped = Partial(result, "file-read-count-grouping");
                            grouped.Elements = groups;
                            return grouped;
                        }
                        if (!multiple && !args.Has("Wait") && capture?.Destination != null && !args.Has("Raw") && countKnown && readCount == 1 && fileText is string contents)
                        {
                            // A capture is a collection of output records, not the flattened stdin representation.
                            using var records = new StringReader(contents);
                            var collected = new List<Payload>();
                            var marks = FileRecordMarks(result);
                            string? line;
                            while ((line = records.ReadLine()) != null && collected.Count < MaxOutVariableRecords)
                                collected.Add(CreateTextPayload(line, result.SourceRef, marks));
                            capture.Records = new Payload
                            {
                                Elements = collected.ToArray(),
                                Complete = result.Complete && line == null,
                                SourceRef = result.SourceRef,
                                RecordRemainder = line == null ? null : UnknownValue("out-variable-record-limit", result)
                            };
                        }
                        if (!args.Has("Raw") && fileText != null)
                        {
                            using var lines = new StringReader(fileText);
                            var data = new List<string>();
                            string? line;
                            while ((line = lines.ReadLine()) != null && data.Count < Limits.MaxLines)
                                data.Add(line);
                            if (line != null)
                            {
                                result.Complete = false;
                                result.UnmaterializedFileRecords = countKnown;
                                result.Issue = countKnown && readCount > 1 ? "file-unmaterialized-groups" : "file-line-limit";
                            }
                            else if (countKnown && readCount != 1 && result.Complete)
                            {
                                var marks = FileRecordMarks(result);
                                int groupSize = readCount <= 0 ? Math.Max(1, data.Count) : (int)Math.Min(readCount, Limits.MaxLines);
                                var groups = new List<Payload>();
                                for (int start = 0; start < data.Count; start += groupSize)
                                {
                                    var records = data.Skip(start).Take(groupSize)
                                        .Select(value => CreateTextPayload(value, result.SourceRef, marks)).ToArray();
                                    groups.Add(new Payload { Elements = records, Complete = true, SourceRef = result.SourceRef });
                                }
                                if (!multiple && !args.Has("Wait") && capture?.Destination != null)
                                {
                                    capture.Records = new Payload { Elements = groups.ToArray(), Complete = true };
                                }
                                // Native/stdin stringification remains partial. A consumer that can
                                // serialize the collection can use the individual output records.
                                result = Partial(result, "file-read-count-grouping");
                                result.Elements = groups.ToArray();
                            }
                            else if (!countKnown || readCount != 1)
                                result = Partial(result, "file-read-count-grouping");
                            else
                                result.PipeText = data.Count == 0 ? "" : string.Join(Environment.NewLine, data) + Environment.NewLine;
                            result.Text = data.Count == 1 ? data[0] : null;
                        }
                        return result;
                    }
                }
                if (name is "copy-item" or "move-item")
                {
                    using var args = new CommandArguments(this, command, new[] { "Path", "LiteralPath", "Destination", "OutVariable", "Filter", "Include", "Exclude", "Credential", "FromSession", "ToSession" },
                        new[] { "Force", "WhatIf", "Confirm", "Container", "Recurse", "PassThru" });
                    var from = PathArg(args, 0, out int total);
                    var dest = args.Get("Destination") ?? args.Plain.ElementAtOrDefault(total);
                    if (!args.Has("Destination"))
                        total++;
                    var to = dest == null ? null : EvaluateExpressionValue(dest).Text;
                    if (!args.Valid && !args.Uncertain || args.Has("WhatIf"))
                        return null;
                    if (name == "move-item" && (args.Has("FromSession") || args.Has("ToSession")))
                        return Missing("move-session-binding");
                    if (from == null && dest != null && pipe != null && args.Has("Destination") && args.Plain.Count == 0 &&
                        (args.Has("ToSession") || ShareHost(to) != null) && !args.Has("FromSession") && args.Valid)
                        return RemoteCopy(name, args, pipe, EvaluateExpressionValue(dest));
                    if (!args.Valid || from == null || dest == null || args.Plain.Count != total)
                        return UncertainWrite("copy-shape", to);
                    if (args.Has("ToSession") && args.Has("FromSession"))
                        return Missing("copy-session-conflict");
                    if (args.Has("FromSession"))
                    {
                        if (ShareHost(to) is string shared)
                        {
                            ShareSend(name, shared, new[] { EvaluateExpressionValue(dest), Missing("copy-remote-source") }, "copy-remote-source");
                            return args.Has("PassThru") ? Missing("copy-remote-output") : null;
                        }
                        return UncertainWrite("copy-remote-source", to);
                    }
                    if (args.Has("ToSession") || ShareHost(to) != null)
                        return RemoteCopy(name, args, EvaluateExpressionValue(from), EvaluateExpressionValue(dest));
                    if (args.Has("Credential"))
                        return Missing("copy-provider-credential");
                    var destination = Disk.Bind(to, cwd);
                    if (destination == null)
                        return UncertainWrite("copy-target");
                    var output = args.Has("PassThru") ? new List<Payload>() : null;
                    bool directory = Directory.Exists(destination);
                    var sources = SelectFilePaths(EvaluateExpressionValue(from), args, includeDirectories: true);
                    foreach (var selected in sources)
                    {
                        var source = Disk.Bind(selected.Text, cwd);
                        if (source == null)
                        {
                            var unknown = UncertainWrite("copy-source", destination);
                            output?.Add(unknown);
                            continue;
                        }
                        var target = directory ? Path.Combine(destination, Path.GetFileName(source)) : destination;
                        if (PathEq(source, target))
                            continue;
                        if (selected.InspectionPartial || Directory.Exists(source) || args.Has("Confirm"))
                        {
                            var unknown = UncertainWrite("copy-directory-or-confirmation", target);
                            output?.Add(unknown);
                            if (name == "move-item")
                                UncertainWrite("move-source", source);
                        }
                        else
                            CopyFilePrediction(source, target, name == "move-item", output);
                    }
                    return FileCommandOutput(output);
                }
                if (name is "clear-content" or "remove-item" or "rename-item")
                    return MutateFile(command, name, pipe);
                if (name == "set-content" || name == "out-file" || name == "add-content")
                {
                    bool outFile = name == "out-file";
                    using var args = outFile
                        ? new CommandArguments(this, command, new[] { "FilePath", "LiteralPath", "InputObject", "Encoding", "OutVariable", "Width" },
                            new[] { "NoNewline", "Append", "Force", "WhatIf", "Confirm", "NoClobber" })
                        : new CommandArguments(this, command, new[] { "Path", "LiteralPath", "Value", "Encoding", "OutVariable", "Filter", "Include", "Exclude", "Credential", "Stream" },
                            new[] { "NoNewline", "AsByteStream", "Force", "WhatIf", "Confirm", "PassThru" });
                    var dest = PathArg(args, 0, out int total, outFile ? "FilePath" : "Path");
                    var value = args.Get(outFile ? "InputObject" : "Value");
                    var encoding = args.Get("Encoding");
                    if (args.Plain.Count > total)
                    {
                        if (outFile && encoding == null)
                            encoding = args.Plain[total++];
                        if (!outFile && value == null && pipe == null)
                            value = args.Plain[total++];
                    }
                    if (!args.Valid && !args.Uncertain || args.Has("WhatIf"))
                        return null;
                    var target = dest == null ? pipe?.FileObject?.Path : EvaluateExpressionValue(dest).Text;
                    if (!args.Valid || dest == null || args.Plain.Count != total || (value != null && pipe != null))
                        return UncertainWrite("write-shape", target);
                    if (args.Has("Credential"))
                        return Missing("write-provider-credential");
                    if (args.Has("Stream") && !DefaultDataStream(args))
                        return EvaluateExpressionValue(args.Get("Stream")).Text == null ? UncertainWrite("write-stream", target) : Missing("write-alternate-stream");
                    var payload = value == null ? pipe ?? Missing("write-input") : EvaluateExpressionValue(value);
                    var codec = encoding == null ? "utf8" : EvaluateExpressionValue(encoding).Text?.ToLowerInvariant();
                    bool ascii = codec is "ascii" or "20127";
                    if (ascii && !args.Has("AsByteStream"))
                    {
                        string RoundTrip(string text) => System.Text.Encoding.ASCII.GetString(System.Text.Encoding.ASCII.GetBytes(text));
                        var source = payload;
                        payload = CreateTextPayload(source.Text == null ? null : RoundTrip(source.Text), source.SourceRef, FileRecordMarks(source));
                        if (source.PipeText != null)
                        {
                            payload.PipeText = RoundTrip(source.PipeText);
                            payload.Tags = MergeActiveMarks(payload.Tags.Concat(CreateTextPayload(payload.PipeText, source.SourceRef).Tags));
                        }
                        if (source.Text == null && source.PipeText == null)
                            payload.Tags = MergeActiveMarks(payload.Tags.Concat(source.Tags.Where(m => FindRule(m.Id)?.Texts.All(t => t.All(c => c < 128)) == true)));
                    }
                    foreach (var selected in SelectFilePaths(EvaluateExpressionValue(dest), args))
                    {
                        if (ShareHost(selected.Text) is string share)
                        {
                            var body = ShareBody(payload);
                            ShareSend(name, share, new[] { selected, body }, args.Has("Confirm") ? "confirmation" : null);
                            continue;
                        }
                        var path = Disk.Bind(selected.Text, cwd);
                        if (path == null)
                        {
                            UncertainWrite("write-target", target, payload);
                            continue;
                        }
                        if (args.Has("NoClobber") && (predictedWrites.TryGetValue(path, out var existing) ?
                            existing.Issue != "file-moved" : Disk.TargetStamp(path) != ""))
                            continue;
                        if (selected.InspectionPartial || args.Has("Confirm") || args.Has("Width") || encoding != null && !ascii &&
                            codec is not ("utf8" or "utf8nobom" or "utf8bom" or "unicode" or "bigendianunicode" or "utf32" or
                                "bigendianutf32" or "65001" or "1200" or "1201" or "12000" or "12001"))
                        {
                            UncertainWrite("write-format-or-confirmation", path, payload);
                            continue;
                        }
                        if (args.Has("AsByteStream"))
                        {
                            if (name != "set-content" || args.Has("NoNewline") || payload.Bytes == null)
                                UncertainWrite("write-byte-stream-shape", path, payload);
                            else
                                PlanWrite(path, payload, payload.Bytes, false);
                        }
                        else if (args.Has("NoNewline") && payload.PipeText != null)
                            UncertainWrite("pipeline-format", path, payload);
                        else
                            PlanWrite(path, payload, null, args.Has("Append") || name == "add-content", args.Has("NoNewline"),
                            appendRecordNewline: !outFile, ascii: ascii);
                    }
                    return args.Has("PassThru") ? payload : null;
                }
                if (name == "write-output")
                {
                    using var args = new CommandArguments(this, command, new[] { "InputObject", "OutVariable" }, new[] { "NoEnumerate" });
                    var input = args.Get("InputObject") ?? args.Plain.FirstOrDefault();
                    var output = !args.Valid || args.Plain.Count > (args.Has("InputObject") ? 0 : 1) ||
                        (input != null && pipe != null) ? Missing("write-output-shape") :
                        input == null ? pipe ?? Missing("write-output-input") : EvaluateExpressionValue(input);
                    return output;
                }
                return Missing("unsupported-propagation");
            }

        }
    }
}
