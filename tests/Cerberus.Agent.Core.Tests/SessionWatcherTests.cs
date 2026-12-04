using System.Net;
using System.Text.Json;
using Cerberus.Agent.App.Telemetry;
using Cerberus.Agent.App.Telemetry.Sections;
using Cerberus.Agent.Core;

namespace Cerberus.Agent.Core.Tests;

public sealed class SessionWatcherTests
{
    private static readonly AgentBuildMetadata Metadata = ServerFactJson.Metadata();
    private static readonly DateTimeOffset Start = new(2026, 12, 4, 12, 0, 0, TimeSpan.Zero);
    private static readonly SessionsTelemetrySectionCollector.RawSession First = new(null, "user-a", "active", "rdp", Start);
    private static readonly SessionsTelemetrySectionCollector.RawSession Second = new(null, "user-b", "disconnected", "rdp", Start);
    private static AgentSnapshotRequest Full(object section) => AgentSnapshotFactory.Create(Metadata, Start,
        new Dictionary<string, object?> { ["sessions"] = section });

    private sealed class ManualTime : TimeProvider
    {
        public DateTimeOffset Now = Start;
        public override DateTimeOffset GetUtcNow() => Now;
        public void Advance(TimeSpan duration) => Now += duration;
    }

    private static SessionWatcher Watch(Func<CancellationToken, object> read,
        Func<AgentSnapshotRequest, CancellationToken, Task> send, ManualTime? time = null)
        => new(Metadata, new InMemoryAgentLifecycleStateStore(), NullAgentLogger.Instance, read, send, time);

    [Fact]
    public async Task MissingOrZeroOptInDoesNotReadOrSend()
    {
        var reads = 0;
        var watcher = Watch(_ => { reads++; return SessionsTelemetrySectionCollector.Build([First]); }, (_, _) => Task.CompletedTask);
        await watcher.TickAsync(default);
        watcher.Configure(ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 0 });
        await watcher.TickAsync(default);
        Assert.Equal(0, reads);
    }

    [Fact]
    public async Task DormantLifecycleAndCancellationStopWatcherWork()
    {
        var reads = 0;
        var lifecycle = new InMemoryAgentLifecycleStateStore(new AgentLifecycleSnapshot(AgentLifecycleState.Retired));
        var watcher = new SessionWatcher(Metadata, lifecycle, NullAgentLogger.Instance,
            _ => { reads++; return SessionsTelemetrySectionCollector.Build([First]); }, (_, _) => Task.CompletedTask);
        watcher.Configure(ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 });
        await watcher.TickAsync(default);
        Assert.Equal(0, reads);
        using var stop = new CancellationTokenSource();
        stop.Cancel();
        await watcher.RunAsync(stop.Token);
    }

    [Fact]
    public async Task RecoverySuspendsSamplesUntilEligibleHeartbeatThenSendsOneUnchangedCorrection()
    {
        var recovery = false;
        var reads = 0;
        var sends = 0;
        var watcher = new SessionWatcher(Metadata, new InMemoryAgentLifecycleStateStore(), NullAgentLogger.Instance,
            _ => { reads++; return SessionsTelemetrySectionCollector.Build([First]); },
            (_, _) => { sends++; return Task.CompletedTask; }, recoveryBarrier: () => recovery);
        var eligible = ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 };
        watcher.Configure(eligible);
        await watcher.TickAsync(default);
        Assert.Equal(1, sends);

        recovery = true;
        await watcher.TickAsync(default);
        Assert.Equal(1, reads);
        Assert.Equal(1, sends);
        recovery = false;
        await watcher.TickAsync(default);
        Assert.Equal(1, sends);

        watcher.Configure(eligible);
        await watcher.TickAsync(default);
        await watcher.TickAsync(default);
        Assert.Equal(2, sends);
    }

    [Fact]
    public async Task RecoveryBeginningDuringWtsReadBlocksSendUntilNewHeartbeat()
    {
        var recovery = false;
        var reads = 0;
        var sends = 0;
        var watcher = new SessionWatcher(Metadata, new InMemoryAgentLifecycleStateStore(), NullAgentLogger.Instance,
            _ =>
            {
                reads++;
                if (reads == 2) recovery = true;
                return SessionsTelemetrySectionCollector.Build([First]);
            },
            (_, _) => { sends++; return Task.CompletedTask; }, recoveryBarrier: () => recovery);
        var eligible = ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 };
        watcher.Configure(eligible);
        await watcher.TickAsync(default);
        watcher.FullSnapshotSubmitted(Full(SessionsTelemetrySectionCollector.Build([First])));
        await watcher.TickAsync(default);
        Assert.Equal(1, sends);
        recovery = false;
        await watcher.TickAsync(default);
        Assert.Equal(1, sends);
        watcher.Configure(eligible);
        await watcher.TickAsync(default);
        await watcher.TickAsync(default);
        Assert.Equal(2, sends);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RecoveryPreservesSuccessfulFullOrReplayInvalidation(bool replay)
    {
        var recovery = false;
        var sends = 0;
        var watcher = new SessionWatcher(Metadata, new InMemoryAgentLifecycleStateStore(), NullAgentLogger.Instance,
            _ => SessionsTelemetrySectionCollector.Build([First]),
            (_, _) => { sends++; return Task.CompletedTask; }, recoveryBarrier: () => recovery);
        var eligible = ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 };
        watcher.Configure(eligible);
        await watcher.TickAsync(default);
        if (replay) watcher.BufferedSnapshotReplayed();
        else watcher.FullSnapshotSubmitted(Full(SessionsTelemetrySectionCollector.Build([First])));
        recovery = true;
        await watcher.TickAsync(default);
        recovery = false;
        watcher.Configure(eligible);
        await watcher.TickAsync(default);
        await watcher.TickAsync(default);
        Assert.Equal(2, sends);
    }

    [Theory]
    [InlineData(-1, 0)]
    [InlineData(0, 0)]
    [InlineData(1, 10)]
    [InlineData(10, 10)]
    [InlineData(301, 300)]
    public void OptInClamps(int advertised, int expected)
        => Assert.Equal(expected, SessionWatcher.ClampSeconds(advertised));

    [Fact]
    public async Task FullSuccessForcesOneSendThenOrderIndependentFingerprintSuppressesDuplicates()
    {
        var sends = 0;
        var baseline = SessionsTelemetrySectionCollector.Build([First, Second]);
        var reversed = SessionsTelemetrySectionCollector.Build([Second, First]);
        Assert.Equal(SessionWatcher.Fingerprint(baseline), SessionWatcher.Fingerprint(reversed));
        var watcher = Watch(_ => reversed, (_, _) => { sends++; return Task.CompletedTask; });
        watcher.Configure(ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 });
        await watcher.TickAsync(default);
        Assert.Equal(1, sends);
        watcher.FullSnapshotSubmitted(Full(baseline));
        await watcher.TickAsync(default);
        await watcher.TickAsync(default);
        Assert.Equal(2, sends);
    }

    [Fact]
    public async Task SuccessfulBufferedReplayForcesOneUnchangedSendOnly()
    {
        var sends = 0;
        var watcher = Watch(_ => SessionsTelemetrySectionCollector.Build([First]),
            (_, _) => { sends++; return Task.CompletedTask; });
        watcher.Configure(ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 });
        await watcher.TickAsync(default);
        watcher.BufferedSnapshotReplayed();
        await watcher.TickAsync(default);
        await watcher.TickAsync(default);
        Assert.Equal(2, sends);
    }

    [Fact]
    public async Task ChangedSessionsSendOnlySessionsWithCachedFullCollectionDetails()
    {
        var collector = new WindowsTelemetryCollector();
        var first = SessionsTelemetrySectionCollector.Build([First]);
        collector.CacheSessionDetails(first);
        IReadOnlyList<SessionsTelemetrySectionCollector.RawSession> current = [First];
        var sent = new List<AgentSnapshotRequest>();
        var watcher = Watch(ct => collector.ReadLightSessions(ct, current),
            (snapshot, _) => { sent.Add(snapshot); return Task.CompletedTask; });
        watcher.Configure(ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 });
        await watcher.TickAsync(default);
        sent.Clear();
        current = [First, Second];
        await watcher.TickAsync(default);
        var snapshot = Assert.Single(sent);
        Assert.Equal(["sessions"], snapshot.Sections.Keys);
        var section = JsonSerializer.SerializeToElement(snapshot.Sections["sessions"]);
        Assert.Equal(2, section.GetProperty("session_count").GetInt32());
        Assert.True(section.TryGetProperty("rds_licensing", out _));
        Assert.True(section.TryGetProperty("rdp_posture", out _));
        Assert.Equal("unavailable", section.GetProperty("rds_licensing").GetProperty("status").GetString());
        await watcher.TickAsync(default);
        Assert.Single(sent);
    }

    [Fact]
    public void LightReadOmitsDetailsUntilFullCollection()
    {
        var collector = new WindowsTelemetryCollector();
        var section = JsonSerializer.SerializeToElement(collector.ReadLightSessions(default, [First]));
        Assert.False(section.TryGetProperty("rds_licensing", out _));
        Assert.False(section.TryGetProperty("rdp_posture", out _));
        Assert.False(collector.HasCachedSessionDetails());
    }

    [Fact]
    public async Task ColdWatcherWaitsForSuccessfulLiveFullWithBothCachedDetails()
    {
        var collector = new WindowsTelemetryCollector();
        var reads = 0;
        var sent = new List<AgentSnapshotRequest>();
        var watcher = new SessionWatcher(Metadata, new InMemoryAgentLifecycleStateStore(), NullAgentLogger.Instance,
            ct => { reads++; return collector.ReadLightSessions(ct, [First]); },
            (snapshot, _) => { sent.Add(snapshot); return Task.CompletedTask; },
            detailsReady: collector.HasCachedSessionDetails, initiallyReady: false);
        watcher.Configure(ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 });
        await watcher.TickAsync(default);
        watcher.BufferedSnapshotReplayed();
        await watcher.TickAsync(default);
        Assert.Empty(sent);
        Assert.Equal(0, reads);

        var fullSection = SessionsTelemetrySectionCollector.Build([First]);
        collector.CacheSessionDetails(fullSection);
        Assert.True(collector.HasCachedSessionDetails());
        watcher.BufferedSnapshotReplayed();
        await watcher.TickAsync(default); // Cache and replay still cannot release a cold watcher.
        watcher.FullSnapshotSubmitted(AgentSnapshotFactory.Create(Metadata, Start, new Dictionary<string, object?>()));
        await watcher.TickAsync(default); // A full snapshot without sessions cannot release it.
        watcher.FullSnapshotSubmitted(Full(new { rds_licensing = new { status = "ok" } }));
        await watcher.TickAsync(default); // Nor can one with only one session detail.
        Assert.Empty(sent);
        Assert.Equal(0, reads);

        watcher.FullSnapshotSubmitted(Full(fullSection));
        await watcher.TickAsync(default);
        var snapshot = Assert.Single(sent);
        Assert.Equal(["sessions"], snapshot.Sections.Keys);
        var section = JsonSerializer.SerializeToElement(snapshot.Sections["sessions"]);
        Assert.Equal(1, section.GetProperty("session_count").GetInt32());
        Assert.Equal(JsonValueKind.Object, section.GetProperty("rds_licensing").ValueKind);
        Assert.Equal(JsonValueKind.Object, section.GetProperty("rdp_posture").ValueKind);
        await watcher.TickAsync(default);
        Assert.Single(sent);
    }

    [Fact]
    public async Task RecoveryDuringTokenPreparationCancelsUploadBeforeRequestSend()
    {
        var recovery = false;
        var tokens = new HeldTokenManager();
        var handler = new CountingSnapshotHandler();
        using var http = new HttpClient(handler) { BaseAddress = new Uri("http://backend.test") };
        var api = new AgentApiClient(http, new WatchSecretStore(), tokens, new WatchSigner());
        var eligible = ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 };
        await api.HeartbeatAsync(new { }, default); // Advertises the sessions section to the API client.
        tokens.Hold = true;
        var watcher = new SessionWatcher(Metadata, new InMemoryAgentLifecycleStateStore(), NullAgentLogger.Instance,
            _ => SessionsTelemetrySectionCollector.Build([First]),
            async (snapshot, ct) => await api.SubmitSessionWatchSnapshotAsync(snapshot, ct, () => !recovery),
            recoveryBarrier: () => recovery);
        watcher.Configure(eligible);
        var tick = watcher.TickAsync(default);
        await tokens.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        recovery = true;
        watcher.SuspendForRecovery();
        await tokens.Canceled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        tokens.Release.TrySetResult(); // Simulates a token provider returning after cancellation.
        await tick.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(0, handler.SnapshotRequests);
        watcher.Configure(eligible); // Still in recovery; an advertised setting cannot resume it.
        await watcher.TickAsync(default);
        Assert.Equal(0, handler.SnapshotRequests);
    }

    [Fact]
    public async Task CacheWriteBetweenLightReadAndWatcherLockDropsStaleSampleWithoutConsumingInvalidation()
    {
        var collector = new WindowsTelemetryCollector();
        var original = SessionsTelemetrySectionCollector.Build([First]);
        collector.CacheSessionDetails(original);
        var sent = new List<AgentSnapshotRequest>();
        var reads = 0;
        var watcher = new SessionWatcher(Metadata, new InMemoryAgentLifecycleStateStore(), NullAgentLogger.Instance,
            _ => throw new InvalidOperationException("Versioned read expected."),
            (snapshot, _) => { sent.Add(snapshot); return Task.CompletedTask; },
            detailsReady: collector.HasCachedSessionDetails,
            readVersioned: ct =>
            {
                var sample = collector.ReadLightSessionsWithGeneration(ct, [First]);
                if (++reads == 2)
                    collector.CacheSessionDetails(new
                    {
                        rds_licensing = new { status = "changed" },
                        rdp_posture = new { status = "changed" },
                    });
                return sample;
            },
            detailsGeneration: collector.SessionDetailsGeneration);
        watcher.Configure(ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 });
        await watcher.TickAsync(default);
        Assert.Single(sent);
        watcher.FullSnapshotSubmitted(Full(original));
        await watcher.TickAsync(default);
        Assert.Single(sent); // The read's old detail generation was superseded before send.
        await watcher.TickAsync(default);
        Assert.Equal(2, sent.Count);
        var section = JsonSerializer.SerializeToElement(sent[1].Sections["sessions"]);
        Assert.Equal("changed", section.GetProperty("rds_licensing").GetProperty("status").GetString());
        Assert.Equal("changed", section.GetProperty("rdp_posture").GetProperty("status").GetString());
        await watcher.TickAsync(default);
        Assert.Equal(2, sent.Count);
    }

    private sealed class HeldTokenManager : ITokenManager
    {
        public bool Hold { get; set; }
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Canceled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Release { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public async Task<string> GetAccessTokenAsync(CancellationToken ct)
        {
            if (!Hold) return "token";
            using var registration = ct.Register(() => Canceled.TrySetResult());
            Started.TrySetResult();
            await Release.Task.ConfigureAwait(false);
            return "token";
        }
        public Task RefreshAsync(CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class CountingSnapshotHandler : HttpMessageHandler
    {
        public int SnapshotRequests { get; private set; }
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.AbsolutePath.EndsWith("/snapshot", StringComparison.Ordinal)) SnapshotRequests++;
            var body = request.RequestUri.AbsolutePath.EndsWith("/heartbeat", StringComparison.Ordinal)
                ? JsonSerializer.Serialize(ServerFactJson.AdvertisedHeartbeat()) : "{}";
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") });
        }
    }

    private sealed class WatchSecretStore : ISecretStore
    {
        public Task SaveAsync(AgentIdentity identity, string refreshToken, string privateKeyPem, string backendUrl,
            string? tailscaleLoginServer, string? tailscaleAuthkey, CancellationToken ct) => Task.CompletedTask;
        public Task<(AgentIdentity Identity, string RefreshToken, string PrivateKeyPem, string BackendUrl,
            string? TailscaleLoginServer, string? TailscaleAuthkey)> LoadAsync(CancellationToken ct)
            => Task.FromResult((new AgentIdentity("a1", "t1"), "refresh", "private", "http://backend.test",
                (string?)null, (string?)null));
        public Task ClearAsync(CancellationToken ct) => Task.CompletedTask;
    }

    private sealed class WatchSigner : IRequestSigner
    {
        public string ComputeBodyHash(byte[] bodyBytes) => Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(bodyBytes)).ToLowerInvariant();
        public string CanonicalString(string method, string path, string nonce, long timestamp, string bodyHash)
            => $"{method}:{path}:{nonce}:{timestamp}:{bodyHash}";
        public string Sign(string canonical) => "signature";
    }

    [Fact]
    public async Task FailedSendIsSkippedWithoutRetryOrSnapshotAcknowledgement()
    {
        var sends = 0;
        var watcher = Watch(_ => SessionsTelemetrySectionCollector.Build([First]), (_, _) =>
        {
            sends++;
            throw new HttpRequestException("offline");
        });
        watcher.Configure(ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 });
        await watcher.TickAsync(default);
        await watcher.TickAsync(default);
        Assert.Equal(1, sends);
    }

    [Fact]
    public async Task RateLimitWaitsForRetryAfterAndNextFullSnapshot()
    {
        var time = new ManualTime();
        var sends = 0;
        var watcher = Watch(_ => SessionsTelemetrySectionCollector.Build([First, Second]), (_, _) =>
        {
            sends++;
            if (sends == 1)
                throw new AgentHttpException("limited", new AgentHttpFailureInfo(HttpStatusCode.TooManyRequests,
                    null, null, null, null, TimeSpan.FromMinutes(2)));
            return Task.CompletedTask;
        }, time);
        watcher.Configure(ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 });
        await watcher.TickAsync(default);
        time.Advance(TimeSpan.FromMinutes(3));
        await watcher.TickAsync(default);
        Assert.Equal(1, sends);
        watcher.FullSnapshotSubmitted(Full(SessionsTelemetrySectionCollector.Build([First, Second])));
        await watcher.TickAsync(default);
        Assert.Equal(2, sends);
    }

    [Fact]
    public async Task RollingHourlyLimitStopsAt120AndExpires()
    {
        var time = new ManualTime();
        var index = 0;
        var sends = 0;
        var watcher = Watch(_ => SessionsTelemetrySectionCollector.Build(
            [new SessionsTelemetrySectionCollector.RawSession(null, $"user-{++index}", "active", "rdp", Start)]),
            (_, _) => { sends++; return Task.CompletedTask; }, time);
        watcher.Configure(ServerFactJson.AdvertisedHeartbeat() with { SessionWatchSeconds = 10 });
        for (var i = 0; i < 121; i++) await watcher.TickAsync(default);
        Assert.Equal(120, sends);
        time.Advance(TimeSpan.FromHours(1));
        await watcher.TickAsync(default);
        Assert.Equal(121, sends);
    }
}
