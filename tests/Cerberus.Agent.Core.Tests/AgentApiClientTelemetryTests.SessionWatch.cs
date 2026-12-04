using System.Net;
using System.Text;
using Cerberus.Agent.Core;

namespace Cerberus.Agent.Core.Tests;

public sealed partial class AgentApiClientTelemetryTests
{
    private sealed class SessionWatchRateLimitHandler : HttpMessageHandler
    {
        private readonly HttpStatusCode _status;
        public SessionWatchRateLimitHandler(HttpStatusCode status = HttpStatusCode.TooManyRequests) => _status = status;
        public int Calls { get; private set; }
        public string? Path { get; private set; }
        public bool Signed { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri?.AbsolutePath.EndsWith("/heartbeat", StringComparison.Ordinal) == true)
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(HeartbeatResponseJson().Replace("\"next_snapshot_seconds\": 300,",
                        "\"next_snapshot_seconds\": 300, \"snapshot_sections\": [\"sessions\"],", StringComparison.Ordinal),
                        Encoding.UTF8, "application/json"),
                });
            Calls++;
            Path = request.RequestUri?.AbsolutePath;
            Signed = request.Headers.Contains("X-Signature") && request.Headers.Contains("X-Signature-V2");
            var response = new HttpResponseMessage(_status);
            response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(30));
            return Task.FromResult(response);
        }
    }

    [Fact]
    public async Task SessionWatchFailureDoesNotChangeFullSnapshotBudgetOrConsumePrivacyCallback()
    {
        var handler = new SessionWatchRateLimitHandler(HttpStatusCode.RequestEntityTooLarge);
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://backend.test") };
        var api = new AgentApiClient(http, new StaticSecretStore(), new StaticTokenManager(), new StaticSigner(),
            outgoingPolicy: json => json.Replace("build-1", "build-2", StringComparison.Ordinal));
        await api.HeartbeatAsync(new { }, default);
        var callbacks = 0;
        api.SetSnapshotPrivacyRedacted(() => callbacks++);
        var before = api.SnapshotByteLimit;
        var snapshot = AgentSnapshotFactory.Create(Metadata(), DateTimeOffset.UtcNow,
            new Dictionary<string, object?> { ["sessions"] = new { session_count = 0 } });
        await Assert.ThrowsAsync<AgentHttpException>(() => api.SubmitSessionWatchSnapshotAsync(snapshot, default));
        Assert.Equal(before, api.SnapshotByteLimit);
        Assert.Equal(0, callbacks);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task SessionWatchSnapshotUsesSignedSnapshotRouteWithoutTransientRetry()
    {
        var handler = new SessionWatchRateLimitHandler();
        using var http = new HttpClient(handler) { BaseAddress = new Uri("https://backend.test") };
        var api = new AgentApiClient(http, new StaticSecretStore(), new StaticTokenManager(), new StaticSigner());
        await api.HeartbeatAsync(new { }, default);
        var snapshot = AgentSnapshotFactory.Create(Metadata(), DateTimeOffset.UtcNow,
            new Dictionary<string, object?> { ["sessions"] = new { session_count = 0 } });
        var failure = await Assert.ThrowsAsync<AgentHttpException>(() => api.SubmitSessionWatchSnapshotAsync(snapshot, default));
        Assert.Equal(HttpStatusCode.TooManyRequests, failure.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(30), failure.RetryAfter);
        Assert.Equal(1, handler.Calls);
        Assert.Equal("/api/v1/agents/a1/snapshot", handler.Path);
        Assert.True(handler.Signed);
    }
}
