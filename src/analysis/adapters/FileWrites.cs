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
            void InvalidateFileFacts()
            {
                filesUnknown = true;
                foreach (var path in plannedFiles.ToArray())
                    MarkPossibleWrite(path, null);
                plan.Work.RemoveAll(w => w.File);
            }

            bool UncertainFileTree(string? directory)
            {
                if (filesUnknown)
                    return true;
                for (var parent = directory; parent != null; parent = Path.GetDirectoryName(parent))
                    if (predictedWrites.TryGetValue(parent, out var state) && state.Issue == "possible-file-write")
                        return true;
                return false;
            }

            void MarkPossibleWrite(string path, Payload? possible)
            {
                predictedWrites.TryGetValue(path, out var prior);
                var prediction = UnknownValue("possible-file-write", prior, possible);
                if (policy != null)
                    prediction.Tags = MergeActiveMarks(prediction.Tags.Concat(FilePathEvidence(path, "possible-file-write").Tags));
                prediction.MayReadOriginal = prior == null || prior.MayReadOriginal;
                ForgetFilePrediction(path);
                predictedWrites[path] = prediction;
            }

            Payload UncertainWrite(string issue, string? target = null, Payload? possible = null)
            {
                var path = Disk.Bind(target, cwd);
                int first = target?.IndexOfAny(new[] { '*', '?', '[' }) ?? -1;
                if (path == null && target != null && first >= 0)
                {
                    int slash = target.Substring(0, first).LastIndexOfAny(new[] { (char)92, '/' });
                    path = slash < 0 ? cwd : Disk.Bind(target.Substring(0, slash + 1), cwd);
                }
                if (path == null)
                    InvalidateFileFacts();
                else
                {
                    if (Directory.Exists(path))
                    {
                        path = Path.GetFullPath(Path.Combine(path, "."));
                        foreach (var child in plannedFiles.Where(f => InFolder(f, path)).ToArray())
                            MarkPossibleWrite(child, null);
                    }
                    MarkPossibleWrite(path, possible);
                }
                ReportMissing(issue);
                return Missing(issue);
            }

            FileContentProof? SourceProof(string path, string stamp)
            {
                if (policy == null || !IsWithinTimeBudget())
                    return null;
                long limit = policy.MaxFileBytes == 0 ? long.MaxValue : policy.MaxFileBytes;
                if (policy.MaxTotalFileBytes != 0)
                    limit = Math.Min(limit, Math.Max(0, policy.MaxTotalFileBytes - fileBytesReserved));
                return FileContentProof.Capture(path, stamp, limit, IsWithinTimeBudget, count => fileBytesReserved += Math.Min(limit, count));
            }

            void PlanWrite(string? target, Payload content, byte[]? bytes, bool append, bool noNewline = false,
                bool appendRecordNewline = false, FileContentProof? proof = null, bool ascii = false)
            {
                var path = Disk.Bind(target, cwd);
                if (policy == null || path == null || !IsWithinTimeBudget())
                {
                    UncertainWrite("write-target-or-budget", target, content);
                    return;
                }
                bool wasPlanned = plannedFiles.Contains(path);
                predictedWrites.TryGetValue(path, out var previous);
                var previousWork = plan.Work.LastOrDefault(w => w.File && PathEq(w.Target, path));
                var previousStamp = previousWork?.Before;
                if (previousStamp == null && plan.Work.Count >= MaxEffects)
                {
                    UncertainWrite("write-target-or-budget", target, content);
                    return;
                }
                ForgetFilePrediction(path);
                var before = previousStamp ?? Disk.TargetStamp(path);
                string? text = content.PipeText ?? content.Text;
                var label = content.Via(path);
                label.Tags = MergeActiveMarks(KnownMarks(new[] { content }).Select(m => m.Via(path)));
                bool exactText = content.Complete && (content.PipeText != null || (noNewline && content.IsString));
                if (appendRecordNewline && !noNewline && content.PipeText == null && content.IsString && text != null)
                {
                    text += Environment.NewLine;
                    exactText = content.Complete;
                }
                var asciiBytes = ascii && exactText && text != null ? System.Text.Encoding.ASCII.GetBytes(text) : null;
                if (asciiBytes != null)
                    bytes = asciiBytes;
                if (append)
                {
                    byte[]? prefixBytes = previous?.Bytes;
                    Payload? old = previous;
                    if (previous?.Bytes is byte[] previousBytes && Disk.Decode(previousBytes) is string previousText)
                    {
                        old = CreateTextPayload(previousText, path, previous.Tags);
                        old.Complete &= previous.Complete;
                        old.InspectionPartial = previous.InspectionPartial;
                    }
                    var prefixProof = previousWork?.Proof;
                    if (!wasPlanned && before != "" && !barrier)
                    {
                        plannedFiles.Remove(path);
                        try
                        {
                            old = InspectFilePayload(path, true, out var original);
                            prefixBytes = original?.Bytes;
                            if (original != null && original.Text == null)
                                prefixProof = SourceProof(path, original.Stamp);
                        }
                        finally { plannedFiles.Add(path); }
                    }
                    bool empty = previous?.Issue == "file-moved" || !wasPlanned && before == "" && !barrier && !filesUnknown;
                    label.Tags = MergeActiveMarks(KnownMarks(new[] { old, label }));
                    if (!empty)
                    {
                        if (old?.InspectionPartial == true)
                            label.InspectionPartial = true;
                        if (old?.Text is string prefix && old.IsString && old.Complete && text != null &&
                            (long)prefix.Length + text.Length <= MaxContent)
                            text = prefix + text;
                        else
                        {
                            if (exactText && text != null)
                                proof = prefixProof?.Append(text);
                            text = null;
                            exactText = false;
                        }
                        bytes = asciiBytes != null && prefixBytes != null && (long)prefixBytes.Length + asciiBytes.Length <= MaxContent
                            ? prefixBytes.Concat(asciiBytes).ToArray() : null;
                    }
                }
                var marks = MergeActiveMarks(label.Tags.Concat(FilePathEvidence(path, "write-path").Tags));
                var outgoing = bytes != null ? Bytes(bytes, path, marks) : CreateTextPayload(text, path, marks);
                outgoing.IsString = exactText && bytes == null && text != null;
                outgoing.Complete &= label.Complete && !label.InspectionPartial && (bytes != null || outgoing.IsString);
                if (!outgoing.Complete)
                    outgoing.Issue = "file-write-format";
                outgoing.PredictedAttributes = previous?.PredictedAttributes ?? DiskAttributes(path) ??
                    (before == "" ? FileAttributes.Archive : (FileAttributes?)null);
                predictedWrites[path] = outgoing;
                if (before != null && !barrier && !label.InspectionPartial && (proof != null || bytes != null || text != null && content.Complete))
                    plan.Work.Add(new PolicyWork
                    {
                        Target = path,
                        From = content.SourceRef,
                        Before = before,
                        Bytes = bytes,
                        Value = text,
                        Tags = label.Tags,
                        ExactText = exactText,
                        Proof = proof
                    });
            }

            void ForgetFilePrediction(string path)
            {
                plannedFiles.Add(path);
                predictedWrites.Remove(path);
                plan.Work.RemoveAll(w => w.File && PathEq(w.Target, path));
            }
            Payload? FileCommandOutput(List<Payload>? records)
            {
                if (records == null || records.Count == 0)
                    return null;
                return records.Count == 1 ? records[0] : new Payload
                {
                    Files = new FileSetReference(records.ToArray()),
                    Complete = true,
                    SourceRef = "file command output"
                };
            }

            void CopyFilePrediction(string source, string destination, bool move, List<Payload>? output)
            {
                predictedWrites.TryGetValue(source, out var prediction);
                if (prediction?.Issue == "file-moved")
                    return;
                bool text = prediction?.IsString == true && prediction.Bytes == null;
                var content = InspectFilePayload(source, text, out var sample, forceBytes: !text);
                if (sample == null && prediction == null && Disk.TargetStamp(source) == "")
                    return;
                var bytes = sample?.Bytes ?? content.Bytes;
                var proof = bytes == null && !text ? plan.Work.LastOrDefault(w => w.File && PathEq(w.Target, source))?.Proof ??
                    (sample == null ? null : SourceProof(source, sample.Stamp)) : null;
                PlanWrite(destination, content, bytes, false, noNewline: text, proof: proof);
                if (predictedWrites.TryGetValue(destination, out var copy))
                    copy.PredictedAttributes = prediction?.PredictedAttributes ?? DiskAttributes(source);
                output?.Add(new Payload { FileObject = new FileReference(destination), Complete = true, SourceRef = destination });
                if (move)
                {
                    ForgetFilePrediction(source);
                    predictedWrites[source] = Missing("file-moved");
                }
            }

            Payload? MutateFile(object command, string name, Payload? pipe)
            {
                var names = Paths.Concat(new[] { "Filter", "Include", "Exclude", "Credential" });
                names = name == "rename-item" ? names.Append("NewName") : names.Append("Stream");
                var flags = new[] { "Force", "WhatIf", "Confirm" }.AsEnumerable();
                if (name == "remove-item")
                    flags = flags.Append("Recurse");
                else if (name == "rename-item")
                    flags = flags.Append("PassThru");
                using var args = new CommandArguments(this, command, names.ToArray(), flags.ToArray());
                if (!args.Valid && !args.Uncertain || args.Has("WhatIf"))
                    return null;
                var target = PathArg(args, 0, out var count);
                var input = target == null ? pipe : EvaluateExpressionValue(target);
                var newName = args.Get("NewName");
                if (name == "rename-item" && newName == null)
                    newName = args.Plain.ElementAtOrDefault(count++);
                if (input == null || !args.Valid || target != null && args.Plain.Count != count)
                    return UncertainWrite("file-mutation-shape", input?.Text);
                if (args.Has("Credential"))
                    return Missing("file-mutation-credential");
                var output = args.Has("PassThru") ? new List<Payload>() : null;
                var rename = newName == null ? null : EvaluateExpressionValue(newName).Text;
                var stream = args.Has("Stream") && !DefaultDataStream(args);
                foreach (var selected in SelectFilePaths(input, args, includeDirectories: true))
                {
                    var path = Disk.Bind(selected.Text, cwd);
                    if (path == null)
                    {
                        var unknown = UncertainWrite("file-mutation-path", input.Text);
                        output?.Add(unknown);
                        continue;
                    }
                    if (stream)
                    {
                        if (EvaluateExpressionValue(args.Get("Stream")).Text == null)
                            UncertainWrite("file-mutation-stream", path);
                        continue;
                    }
                    string? destination = name == "rename-item" && rename != null && rename.Length > 0 &&
                        Path.GetFileName(rename) == rename ? Disk.Bind(rename, Path.GetDirectoryName(path)) : null;
                    if (selected.InspectionPartial || args.Has("Confirm") || Directory.Exists(path) || name == "rename-item" && destination == null)
                    {
                        var unknown = UncertainWrite("file-mutation-target", path);
                        output?.Add(unknown);
                        if (name == "rename-item")
                            UncertainWrite("rename-destination", destination ?? Path.GetDirectoryName(path));
                        continue;
                    }
                    if (destination != null)
                    {
                        if (!PathEq(path, destination) && Disk.TargetStamp(destination) == "")
                            CopyFilePrediction(path, destination, true, output);
                    }
                    else if (name == "remove-item")
                    {
                        if (!args.Has("Force") && System.IO.File.Exists(path))
                        {
                            try
                            {
                                if ((System.IO.File.GetAttributes(path) & (FileAttributes.ReadOnly | FileAttributes.Hidden)) != 0)
                                    continue;
                            }
                            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                            {
                                UncertainWrite("remove-file-access", path);
                                continue;
                            }
                        }
                        ForgetFilePrediction(path);
                        predictedWrites[path] = Missing("file-moved");
                    }
                    else if (predictedWrites.TryGetValue(path, out var previous) ? previous.Issue != "file-moved" : Disk.TargetStamp(path) is { Length: > 0 })
                        PlanWrite(path, CreateTextPayload("", path), Array.Empty<byte>(), false, noNewline: true);
                }
                return FileCommandOutput(output);
            }

        }
    }
}
