using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Cerberus.Agent.Core;

namespace Cerberus.Agent.App.Telemetry;

// Server-service-only opt-in sampler. It never owns the periodic snapshot cursor or offline queue.
internal sealed class SessionWatcher : IAgentSessionWatch
{
    private readonly Func<bool> _sessionsAllowed;
    private readonly Func<int> _snapshotByteLimit;
    private readonly Func<CancellationToken, (object Section, long Generation)> _readSessions;
    private readonly Func<long> _detailsGeneration;
    private readonly Func<AgentSnapshotRequest, CancellationToken, Task> _submit;
    private readonly Func<bool> _recoveryBarrier;
    private readonly Func<bool> _detailsReady;
    private readonly AgentBuildMetadata _metadata;
    private readonly IAgentLifecycleStateStore _lifecycle;
    private readonly IAgentLogger _log;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _changed = new(0, 1);
    private readonly object _gate = new();
    private readonly Queue<DateTimeOffset> _sent = new();
    private int _seconds;
    private string? _fingerprint;
    private bool _awaitFullSnapshot;
    private bool _sendAfterSnapshot;
    private bool _recoverySuspended;
    private bool _liveFullSnapshotReady;
    private CancellationTokenSource? _pendingUpload;
    private DateTimeOffset _retryAfter;

    internal SessionWatcher(AgentApiClient api, AgentBuildMetadata metadata, WindowsTelemetryCollector collector,
        IAgentLifecycleStateStore lifecycle, AgentSignedStateStore signedState, IAgentLogger log, TimeProvider? time = null)
    {
        _sessionsAllowed = () => api.SnapshotSections.Contains("sessions");
        _snapshotByteLimit = () => api.SnapshotByteLimit;
        _readSessions = ct => collector.ReadLightSessionsWithGeneration(ct);
        _detailsGeneration = collector.SessionDetailsGeneration;
        _submit = async (snapshot, ct) => { await api.SubmitSessionWatchSnapshotAsync(snapshot, ct, () => !_recoveryBarrier()).ConfigureAwait(false); };
        _recoveryBarrier = () => signedState.RecoveryControlOnly;
        _detailsReady = collector.HasCachedSessionDetails;
        _metadata = metadata;
        _lifecycle = lifecycle;
        _log = log;
        _time = time ?? TimeProvider.System;
    }

    internal SessionWatcher(AgentBuildMetadata metadata, IAgentLifecycleStateStore lifecycle, IAgentLogger log,
        Func<CancellationToken, object> readSessions,
        Func<AgentSnapshotRequest, CancellationToken, Task> submit, TimeProvider? time = null,
        Func<bool>? recoveryBarrier = null, Func<bool>? detailsReady = null, bool initiallyReady = true,
        Func<CancellationToken, (object Section, long Generation)>? readVersioned = null,
        Func<long>? detailsGeneration = null)
    {
        _sessionsAllowed = () => true;
        _snapshotByteLimit = () => AgentTelemetryLimits.MaxSnapshotBytes;
        _readSessions = readVersioned ?? (ct => (readSessions(ct), 0));
        _detailsGeneration = detailsGeneration ?? (() => 0);
        _submit = submit;
        _recoveryBarrier = recoveryBarrier ?? (() => false);
        _detailsReady = detailsReady ?? (() => true);
        _liveFullSnapshotReady = initiallyReady;
        _metadata = metadata;
        _lifecycle = lifecycle;
        _log = log;
        _time = time ?? TimeProvider.System;
    }

    internal static int ClampSeconds(int? advertised) => advertised is > 0 ? Math.Clamp(advertised.Value, 10, 300) : 0;

    public void Configure(HeartbeatResponse response)
    {
        if (_recoveryBarrier())
        {
            SuspendForRecovery();
            return;
        }
        var seconds = ClampSeconds(response.SessionWatchSeconds);
        lock (_gate)
        {
            if (_recoverySuspended && seconds > 0)
            {
                _sendAfterSnapshot = true;
                _recoverySuspended = false;
            }
            if (seconds == _seconds) return;
            _seconds = seconds;
            if (_changed.CurrentCount == 0) _changed.Release();
        }
    }

    public void SuspendForRecovery()
    {
        CancellationTokenSource? pending;
        lock (_gate)
        {
            _recoverySuspended = true;
            _seconds = 0;
            pending = _pendingUpload;
            if (_changed.CurrentCount == 0) _changed.Release();
        }
        // Cancellation callbacks may reenter watcher state; never invoke them under _gate.
        try { pending?.Cancel(); }
        catch (ObjectDisposedException) { } // The upload completed while recovery was being observed.
    }

    public void FullSnapshotSubmitted(AgentSnapshotRequest snapshot)
    {
        lock (_gate)
        {
            _sendAfterSnapshot = true;
            _awaitFullSnapshot = false;
            if (!_liveFullSnapshotReady && snapshot.Sections.TryGetValue("sessions", out var sessions) &&
                WindowsTelemetryCollector.HasSessionDetails(sessions) && _detailsReady())
                _liveFullSnapshotReady = true;
        }
    }

    public void BufferedSnapshotReplayed()
    {
        lock (_gate)
        {
            _sendAfterSnapshot = true;
        }
    }

    internal static string Fingerprint(object section)
    {
        var value = JsonSerializer.SerializeToElement(section);
        var sessions = value.GetProperty("sessions").EnumerateArray()
            .Select(item => new
            {
                user = item.GetProperty("user").GetString(),
                kind = item.GetProperty("kind").GetString(),
                state = item.GetProperty("state").GetString(),
                logon_time_utc = item.GetProperty("logon_time_utc").GetString(),
            })
            .OrderBy(item => item.user, StringComparer.Ordinal)
            .ThenBy(item => item.kind, StringComparer.Ordinal)
            .ThenBy(item => item.state, StringComparer.Ordinal)
            .ThenBy(item => item.logon_time_utc, StringComparer.Ordinal)
            .ToArray();
        var canonical = JsonSerializer.Serialize(new
        {
            session_count = value.GetProperty("session_count").GetInt32(),
            active_count = value.GetProperty("active_count").GetInt32(),
            disconnected_count = value.GetProperty("disconnected_count").GetInt32(),
            truncated = value.GetProperty("truncated").GetBoolean(),
            sessions,
        });
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    internal async Task TickAsync(CancellationToken ct)
    {
        if (_recoveryBarrier())
        {
            SuspendForRecovery();
            return;
        }
        lock (_gate)
        {
            if (_seconds == 0 || !_liveFullSnapshotReady || !_detailsReady() ||
                _awaitFullSnapshot || _time.GetUtcNow() < _retryAfter) return;
        }
        if (!_sessionsAllowed()) return;
        if (!await CanSampleAsync(ct).ConfigureAwait(false)) return;

        object section;
        long sampleGeneration;
        string fingerprint;
        try
        {
            (section, sampleGeneration) = _readSessions(ct);
            fingerprint = Fingerprint(section);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception ex)
        {
            _log.Warn($"Session watch read failed: {ex.GetType().Name}");
            return;
        }

        // Recovery or lifecycle can change while WTS is being read.
        if (!await CanSampleAsync(ct).ConfigureAwait(false)) return;

        using var upload = CancellationTokenSource.CreateLinkedTokenSource(ct);
        try
        {
            var snapshot = AgentSnapshotFactory.Create(_metadata, _time.GetUtcNow(),
                new Dictionary<string, object?> { ["sessions"] = section },
                maxBytes: _snapshotByteLimit());
            if (!await CanSampleAsync(ct).ConfigureAwait(false)) return;
            lock (_gate)
            {
                var now = _time.GetUtcNow();
                while (_sent.Count > 0 && now - _sent.Peek() >= TimeSpan.FromHours(1)) _sent.Dequeue();
                if (_seconds == 0 || !_liveFullSnapshotReady || !_detailsReady() ||
                    _awaitFullSnapshot || now < _retryAfter ||
                    sampleGeneration != _detailsGeneration() ||
                    (fingerprint == _fingerprint && !_sendAfterSnapshot) || _sent.Count >= 120) return;
                // A failed attempt is skipped; another change or a full snapshot will cover it.
                _fingerprint = fingerprint;
                _sendAfterSnapshot = false;
                _sent.Enqueue(now);
                _pendingUpload = upload;
            }
            if (_recoveryBarrier())
            {
                SuspendForRecovery();
                return;
            }
            await _submit(snapshot, upload.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) when (upload.IsCancellationRequested || _recoveryBarrier())
        {
            if (_recoveryBarrier()) SuspendForRecovery();
        }
        catch (AgentHttpException ex) when (ex.StatusCode == HttpStatusCode.TooManyRequests)
        {
            lock (_gate)
            {
                _retryAfter = _time.GetUtcNow() + (ex.RetryAfter.HasValue && ex.RetryAfter.Value > TimeSpan.Zero
                    ? ex.RetryAfter.Value : TimeSpan.Zero);
                _awaitFullSnapshot = true;
            }
            _log.Warn("Session watch rate limited; waiting for the next full snapshot.");
        }
        catch (Exception ex)
        {
            _log.Warn($"Session watch submit failed: {ex.GetType().Name}");
        }
        finally
        {
            lock (_gate)
                if (ReferenceEquals(_pendingUpload, upload)) _pendingUpload = null;
        }
    }

    private async Task<bool> CanSampleAsync(CancellationToken ct)
    {
        if (_recoveryBarrier())
        {
            SuspendForRecovery();
            return false;
        }
        var lifecycle = await _lifecycle.LoadAsync(ct).ConfigureAwait(false);
        if (_recoveryBarrier())
        {
            SuspendForRecovery();
            return false;
        }
        return AgentLifecycleStates.AllowsAutomaticNetwork(lifecycle.State) && lifecycle.QuiescenceComplete &&
            (lifecycle.NextAttemptUtc is null || lifecycle.NextAttemptUtc <= _time.GetUtcNow());
    }

    internal async Task RunAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int seconds;
                lock (_gate) seconds = _seconds;
                if (seconds == 0)
                {
                    await _changed.WaitAsync(ct).ConfigureAwait(false);
                    continue;
                }
                if (await _changed.WaitAsync(TimeSpan.FromSeconds(seconds), ct).ConfigureAwait(false)) continue;
                try { await TickAsync(ct).ConfigureAwait(false); }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception ex) { _log.Warn($"Session watch interval failed: {ex.GetType().Name}"); }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }
}
