using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;

namespace PowerShell7Guard
{
    public static partial class AstBridge
    {
        sealed class PipelineCompletionObserver
        {
            readonly RunspaceCache state;
            readonly object engine;
            readonly List<VariableAssignment> writes = new List<VariableAssignment>();
            readonly Dictionary<string, Payload> labels = new Dictionary<string, Payload>(StringComparer.OrdinalIgnoreCase);
            readonly List<PolicyWork> work = new List<PolicyWork>();
            readonly EventInfo changed;
            readonly Delegate handler;
            bool unknownEffects, subscribed, finished;
            internal PipelineCompletionObserver(RunspaceCache state, object engine, object pipeline)
            {
                this.state = state;
                this.engine = engine;
                changed = pipeline.GetType().GetEvent("StateChanged", Instance) ?? throw new InvalidOperationException();
                handler = Delegate.CreateDelegate(changed.EventHandlerType!, this,
                    typeof(PipelineCompletionObserver).GetMethod(nameof(OnPipelineStateChanged), Instance)!);
            }

            static bool IsTerminalOutcome(string outcome) => outcome is "Completed" or "Failed" or "Stopped";
            static string GetPipelineOutcome(object? stateInfo) => ToText(ReadProperty(stateInfo, "State"));

            internal bool TrackChanges(object pipeline, IEnumerable<VariableAssignment> assignments, bool unknown, RulePlan plan)
            {
                var outcome = GetPipelineOutcome(ReadProperty(pipeline, "PipelineStateInfo"));
                lock (state.Gate)
                {
                    if (finished)
                        return false;
                    if (!IsTerminalOutcome(outcome))
                    {
                        // GetValue can construct more than one candidate. Subscribe only
                        // on the published PipelineCompletionObserver, while holding the same gate as completion.
                        if (!subscribed)
                        {
                            changed.AddEventHandler(pipeline, handler);
                            subscribed = true;
                        }
                        if (finished)
                            return false;
                        QueueChanges(assignments, unknown, plan);
                    }
                }
                if (IsTerminalOutcome(outcome))
                {
                    CompletePipeline(pipeline, outcome);
                    return false;
                }
                CompletePipeline(pipeline, GetPipelineOutcome(ReadProperty(pipeline, "PipelineStateInfo")));
                return true;
            }

            void QueueChanges(IEnumerable<VariableAssignment> assignments, bool unknown, RulePlan plan)
            {
                unknownEffects |= unknown;
                if (unknown)
                    state.Invalidate();
                foreach (var write in assignments.Where(a => a.Persistent).Take(MaxVars))
                {
                    var key = Canonical(write.Name);
                    var old = writes.FindIndex(x => string.Equals(Canonical(x.Name), key, StringComparison.OrdinalIgnoreCase));
                    if (old < 0 && writes.Count >= MaxVars)
                    {
                        unknownEffects = true;
                        state.Invalidate();
                        continue;
                    }
                    if (old >= 0)
                    {
                        writes[old] = new VariableAssignment(write.Name, "multiple-writes", write.DependsOn, true,
                            writes[old].Before, write.Prediction);
                    }
                    else
                        writes.Add(write);
                    if (plan.Assignments.TryGetValue(key, out var label) ||
                        plan.Assignments.TryGetValue(write.Name, out label))
                        labels[key] = label;
                    else
                        labels.Remove(key);
                    state.MarkDirty(key); // Preserve provenance, but confirm the value before reuse.
                }
                foreach (var update in plan.Work.Take(Math.Max(0, MaxEffects - work.Count)))
                {
                    update.Register();
                    work.Add(update);
                }
            }

            void OnPipelineStateChanged(object? sender, EventArgs e)
            {
                try
                {
                    CompletePipeline(sender, GetPipelineOutcome(ReadProperty(e, "PipelineStateInfo")));
                }
                catch { lock (state.Gate) state.Invalidate(); }
            }

            void CompletePipeline(object? pipeline, string outcome)
            {
                if (!IsTerminalOutcome(outcome))
                    return;
                (VariableAssignment Write, RunspaceCache.Entry? Entry)[] candidates;
                PolicyWork[] updates;
                bool detach;
                long revision;
                lock (state.Gate)
                {
                    if (finished)
                        return;
                    finished = true;
                    detach = subscribed;
                    revision = state.Revision;
                    candidates = writes.Select(write =>
                    {
                        state.Values.TryGetValue(Canonical(write.Name), out var entry);
                        return (write, (RunspaceCache.Entry?)entry);
                    }).ToArray();
                    updates = work.ToArray();
                    work.Clear();
                    writes.Clear();
                }
                if (detach && pipeline != null)
                    try
                    {
                        changed.RemoveEventHandler(pipeline, handler);
                    }
                    catch { }
                // Keep the terminal entry for as long as the pipeline key is alive.
                try
                {
                    var observed = candidates.Select(candidate =>
                        (candidate.Write, candidate.Entry, Value: ReadRuntimeVariable(engine, candidate.Write.Name, true))).ToArray();
                    lock (state.Gate)
                    {
                        bool revisionMatches = state.Revision == revision;
                        if (unknownEffects || outcome != "Completed")
                            state.Invalidate();
                        foreach (var pair in observed)
                        {
                            var a = pair.Write;
                            var key = Canonical(a.Name);
                            state.Values.TryGetValue(key, out var entry);
                            bool canPublish = revisionMatches && ReferenceEquals(pair.Entry, entry) && outcome == "Completed";
                            var mark = canPublish && labels.TryGetValue(key, out var label) &&
                                label.IsString && pair.Value.Type == "String" && label.Text != null &&
                                pair.Value.Known && label.Text == pair.Value.Text ? label.Tags : null;
                            var value = pair.Value.From(a, mark);
                            if (canPublish && value.Structured == null && SafeStableVariable(a.Name))
                                state.Put(key, value.At("observed-after-pipeline"), state.Revision);
                            if (state.Reports.Count >= MaxVars)
                                state.Reports.RemoveAt(0);
                            state.Reports.Add(CreateReportFields("name", a.Name, "outcome", outcome,
                                "updated", value.Known && !value.Same(a.Before),
                                "observed", DescribeVariableObservation(value, a.Name), "candidateOrigin", a.Origin,
                                "dependsOn", a.DependsOn,
                                "predictionMatches", a.Prediction.Known && value.Known ? (bool?)value.Same(a.Prediction) : null));
                        }
                    }
                    foreach (var update in updates)
                        update.Commit(outcome == "Completed", state);
                }
                catch
                {
                    lock (state.Gate)
                        state.Invalidate();
                    foreach (var update in updates)
                        update.Commit(false, state);
                }
                finally { labels.Clear(); }
            }
        }

    }
}
