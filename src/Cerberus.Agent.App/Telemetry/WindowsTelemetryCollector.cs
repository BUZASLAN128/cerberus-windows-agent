using Cerberus.Agent.Core;
using Cerberus.Agent.App.Telemetry.Sections;
using Cerberus.Agent.App.Telemetry.Sections.FailedLogons;
using System.Text.Json;

namespace Cerberus.Agent.App.Telemetry;

public sealed class WindowsTelemetryCollector : IAgentTelemetryProvider, IAgentTelemetrySnapshotTrigger
{
    private readonly IReadOnlyList<IWindowsTelemetrySectionCollector> _sections;
    private IReadOnlyList<IAgentTelemetrySnapshotTrigger> _snapshotTriggers = Array.Empty<IAgentTelemetrySnapshotTrigger>();
    private IReadOnlySet<string> _acceptedSections = null!;
    private readonly bool _signedFacts;
    private readonly object _sessionsLock = new();
    private JsonElement? _lastLicensing;
    private JsonElement? _lastPosture;
    private long _sessionDetailsGeneration;

    public WindowsTelemetryCollector()
        : this(WindowsTelemetrySectionCatalog.CreateDefault(publishServiceObservation: false))
    {
    }

    internal WindowsTelemetryCollector(bool publishServiceObservation)
        : this(WindowsTelemetrySectionCatalog.CreateDefault(publishServiceObservation))
    {
    }

    internal WindowsTelemetryCollector(IReadOnlyList<IWindowsTelemetrySectionCollector> sections, bool signedFacts = false)
    {
        _sections = sections.Count == 0
            ? throw new ArgumentException("At least one telemetry section is required.", nameof(sections))
            : sections;
        _signedFacts = signedFacts;
        ConfigureSnapshot(null);
    }

    public void ConfigureSnapshot(HeartbeatResponse? heartbeat)
    {
        _acceptedSections = AgentSnapshotFactory.SnapshotSectionsFor(heartbeat?.SnapshotSections, _signedFacts);
        _snapshotTriggers = _sections.Where(section => _acceptedSections.Contains(section.SectionName))
            .OfType<IAgentTelemetrySnapshotTrigger>().ToArray();
    }

    public bool IsSnapshotRefreshRequired()
        => _snapshotTriggers.Any(trigger => trigger.IsSnapshotRefreshRequired());

    // The common signed-body policy signals only a redacted live snapshot; replay never calls this.
    public void SnapshotPrivacyRedacted() => FailedLogonSection.KeepPendingIfReported(null);

    public void MarkSnapshotSubmitted()
    {
        foreach (var trigger in _snapshotTriggers)
            trigger.MarkSnapshotSubmitted();
        // The upload was accepted: the failed-logon window of the last scheduled snapshot is now reported.
        FailedLogonSection.CommitPending();
    }

    public async Task<AgentSnapshotRequest> BuildSnapshotAsync(
        AgentBuildMetadata metadata,
        HeartbeatResponse? lastHeartbeat,
        CancellationToken ct)
    {
        ConfigureSnapshot(lastHeartbeat);
        var context = new WindowsTelemetryContext(metadata, lastHeartbeat);
        var payload = new Dictionary<string, object?>(StringComparer.Ordinal);

        foreach (var section in _sections)
        {
            if (!_acceptedSections.Contains(section.SectionName)) continue;
            payload[section.SectionName] = await TelemetrySectionCapture
                .CaptureAsync(section, context, ct)
                .ConfigureAwait(false);
            if (section.SectionName == "sessions")
                CacheSessionDetails(payload["sessions"]);
        }

        // Only a failed_logons object that is in this snapshot can have its window committed after the upload.
        FailedLogonSection.KeepPendingIfReported(payload.GetValueOrDefault("security"));
        return AgentSnapshotFactory.Create(metadata, DateTimeOffset.UtcNow, payload, _signedFacts,
            AgentTelemetryLimits.SnapshotBytesFor(lastHeartbeat?.SnapshotMaxBytes));
    }

    internal void CacheSessionDetails(object? section)
    {
        var captured = JsonSerializer.SerializeToElement(section);
        if (captured.ValueKind != JsonValueKind.Object ||
            !captured.TryGetProperty("rds_licensing", out var licensing) ||
            !captured.TryGetProperty("rdp_posture", out var posture) ||
            licensing.ValueKind != JsonValueKind.Object || posture.ValueKind != JsonValueKind.Object) return;
        lock (_sessionsLock)
        {
            _lastLicensing = licensing.Clone();
            _lastPosture = posture.Clone();
            _sessionDetailsGeneration++;
        }
    }

    internal bool HasCachedSessionDetails()
    {
        lock (_sessionsLock)
            return _lastLicensing is not null && _lastPosture is not null;
    }

    internal long SessionDetailsGeneration()
    {
        lock (_sessionsLock) return _sessionDetailsGeneration;
    }

    internal static bool HasSessionDetails(object? section)
    {
        var captured = JsonSerializer.SerializeToElement(section);
        return captured.ValueKind == JsonValueKind.Object &&
            captured.TryGetProperty("rds_licensing", out var licensing) && licensing.ValueKind == JsonValueKind.Object &&
            captured.TryGetProperty("rdp_posture", out var posture) && posture.ValueKind == JsonValueKind.Object;
    }

    internal object ReadLightSessions(CancellationToken ct, IReadOnlyList<SessionsTelemetrySectionCollector.RawSession>? raw = null)
        => ReadLightSessionsWithGeneration(ct, raw).Section;

    internal (object Section, long Generation) ReadLightSessionsWithGeneration(
        CancellationToken ct, IReadOnlyList<SessionsTelemetrySectionCollector.RawSession>? raw = null)
    {
        var section = JsonSerializer.SerializeToElement(SessionsTelemetrySectionCollector.Build(raw ?? SessionsNative.Read(ct)));
        var payload = section.EnumerateObject()
            .Where(p => p.Name is not ("rds_licensing" or "rdp_posture"))
            .ToDictionary(p => p.Name, p => (object?)p.Value.Clone(), StringComparer.Ordinal);
        lock (_sessionsLock)
        {
            if (_lastLicensing is { } licensing) payload["rds_licensing"] = licensing;
            if (_lastPosture is { } posture) payload["rdp_posture"] = posture;
            return (payload, _sessionDetailsGeneration);
        }
    }
}
