using System.Text.Json;

namespace Cerberus.Agent.Core;

public sealed partial class AgentApiClient
{
    private int _snapshotByteLimit = AgentTelemetryLimits.DefaultSnapshotBytes;
    private bool _snapshotRejectedAsTooLarge;
    private bool _snapshotSectionsRejected;
    private bool _secondarySnapshot;
    private IReadOnlySet<string> _snapshotSections = AgentSnapshotFactory.SnapshotSectionsFor(null);
    private Action? _snapshotPrivacyRedacted;

    internal void SetSnapshotPrivacyRedacted(Action? callback) => _snapshotPrivacyRedacted = callback;

    public int SnapshotByteLimit => _snapshotByteLimit;
    public IReadOnlySet<string> SnapshotSections => _snapshotSections;

    public Task<AgentIngestAckResponse> SubmitSnapshotAsync(AgentSnapshotRequest body, CancellationToken ct) =>
        SubmitPreparedSnapshotAsync(body, isReplay: false, retryTransient: true, ct);

    // Sessions are sampled again on the next change; never retry or buffer this upload.
    public Task<AgentIngestAckResponse> SubmitSessionWatchSnapshotAsync(
        AgentSnapshotRequest body, CancellationToken ct, Func<bool>? requestAllowed = null)
    {
        if (body.Sections.Count != 1 || !body.Sections.ContainsKey("sessions"))
            throw new ArgumentException("Session watch snapshot must contain only sessions.", nameof(body));
        return SubmitPreparedSnapshotAsync(body, isReplay: false, retryTransient: false, ct,
            isSessionWatch: true, watcherRequestAllowed: requestAllowed);
    }

    private Task<AgentIngestAckResponse> SubmitPreparedSnapshotAsync(AgentSnapshotRequest body,
        bool isReplay, bool retryTransient, CancellationToken ct, bool isSessionWatch = false,
        Func<bool>? watcherRequestAllowed = null)
    {
        string PrepareJson()
        {
            var selected = AgentSnapshotFactory.ForSections(body, SnapshotSections);
            if (isSessionWatch && !selected.Sections.ContainsKey("sessions"))
                throw new InvalidOperationException("Session watch section is not accepted by the backend.");
            return JsonSerializer.Serialize(selected, JsonOpts);
        }
        string FitJson(string candidate)
        {
            var snapshot = JsonSerializer.Deserialize<AgentSnapshotRequest>(candidate, JsonOpts)
                ?? throw new InvalidOperationException("Snapshot body missing.");
            return JsonSerializer.Serialize(AgentSnapshotFactory.Fit(snapshot, SnapshotByteLimit), JsonOpts);
        }
        return SubmitIngestJsonAsync("snapshot", PrepareJson(), retryTransient, ct, PrepareJson,
            isReplay || isSessionWatch ? null : _snapshotPrivacyRedacted, FitJson,
            affectSnapshotPolicy: !isSessionWatch, watcherRequestAllowed: watcherRequestAllowed);
    }
}
