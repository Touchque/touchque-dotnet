using System.Text.Json.Nodes;
using Xunit;

namespace Touchque.Tests;

/// <summary>
/// Against the shared fake Touchque API: a real HTTP round trip, so request signing is
/// verified too. Same scenarios as the Node/Python/PHP/Go step-up tests.
/// </summary>
[Collection("fake-api")]
public class ContractTests : IAsyncLifetime
{
    private readonly FakeApi _api;

    public ContractTests(FakeApi api) => _api = api;

    public Task InitializeAsync() => _api.ResetAsync();

    public Task DisposeAsync() => Task.CompletedTask;

    private static GuardInput G(string user, string? token = null, bool offline = false, string? code = null, string? codeType = null, string action = "LOGIN") =>
        new() { User = user, Action = action, Token = token, Offline = offline, Code = code, CodeType = codeType };

    private static JsonNode Step(GuardResult r) => r.Body!["touchque"]!;

    private static string Token(GuardResult r) => (string)r.Body!["token"]!;

    [Fact]
    public async Task LoginRequestStatusVerifyAndReportFraud()
    {
        await _api.LinkAsync("ada@acme.com");
        var tq = _api.Client();
        var sent = await tq.Login.RequestAsync(new LoginRequestOptions
        {
            ExternalUsername = "ada@acme.com", Type = "LOGIN", ClientIp = "203.0.113.7", UserAgent = "UA", Details = new LoginDetail[] { ("Amount", "250 EUR") },
            ChallengeDigits = 3, ExpiresIn = 120, Locale = "en",
        });
        Assert.Equal("K7P-2QX", sent.CaseCode);
        JsonAssert.Equal(new
        {
            externalUsername = "ada@acme.com", type = "LOGIN", clientIp = "203.0.113.7", userAgent = "UA", challengeDigits = 3, expiresIn = 120,
            details = new[] { new { label = "Amount", value = "250 EUR" } }, locale = "en",
        }, (await _api.LastCallAsync())["body"]);
        Assert.Equal("PENDING", (await tq.Login.StatusAsync(sent.RequestId)).Status);
        await _api.ApproveAsync(sent.RequestId);
        var status = await tq.Login.StatusAsync(sent.RequestId);
        Assert.Equal(("CONFIRMED", "push"), (status.Status, status.Assurance!.Method));

        var report = await tq.Login.ReportFraudAsync(sent.RequestId, "chargeback", "card holder disputed it");
        Assert.True(report.Reported && !report.AlreadyReported);
        Assert.True((await tq.Login.ReportFraudAsync(sent.RequestId)).AlreadyReported);
        await Assert.ThrowsAsync<TouchqueConfigException>(() => tq.Login.ReportFraudAsync(""));
    }

    [Fact]
    public async Task VerifyRunsOnChallengeBeforeTheWaitAndThrowsOnRejection()
    {
        await _api.LinkAsync("bo@acme.com");
        await _api.OptsAsync(new { numberMatch = true });
        var tq = _api.Client();
        VerifyChallenge? seen = null;
        var verifying = tq.Login.VerifyAsync(new LoginRequestOptions
        {
            ExternalUsername = "bo@acme.com",
            Timeout = TimeSpan.FromSeconds(10),
            OnChallenge = async c =>
            {
                seen = c;
                await _api.ApproveAsync(c.RequestId);
            },
        });
        var result = await verifying;
        Assert.True(result.Approved);
        Assert.Equal("47", seen!.ChallengeCode);
        Assert.Equal("K7P-2QX", seen.CaseCode);
        Assert.Contains(seen.Reasons!, r => r.Code == "number_match_requested");

        var rejected = tq.Login.VerifyAsync(new LoginRequestOptions { ExternalUsername = "bo@acme.com", OnChallenge = c => _api.RejectAsync(c.RequestId) });
        await Assert.ThrowsAsync<TouchqueRejectedException>(() => rejected);

        await _api.OptsAsync(new { passkeyOnly = true });
        var passkey = await Assert.ThrowsAsync<TouchquePasskeyRequiredException>(() => tq.Login.VerifyAsync("bo@acme.com"));
        Assert.Equal("policy", passkey.Reason);
        await _api.OptsAsync(new { passkeyOnly = false });

        var escalated = await Assert.ThrowsAsync<TouchquePasskeyRequiredException>(() => tq.Login.VerifyAsync(new LoginRequestOptions
        {
            ExternalUsername = "bo@acme.com", OnChallenge = c => _api.EscalateAsync(c.RequestId),
        }));
        Assert.Equal("step_up", escalated.Reason);
        await Assert.ThrowsAsync<TouchqueTimeoutException>(() => tq.Login.VerifyAsync(new LoginRequestOptions { ExternalUsername = "bo@acme.com", Timeout = TimeSpan.FromMilliseconds(500) }));
    }

    [Fact]
    public async Task VerifySendsExpiresInAndClientSignals()
    {
        await _api.LinkAsync("eve@acme.com");
        var tq = _api.Client();
        JsonNode? sentBody = null;
        await tq.Login.VerifyAsync(new LoginRequestOptions
        {
            ExternalUsername = "eve@acme.com", ExpiresIn = 120, ClientSignals = "cs.v1.page", Timeout = TimeSpan.FromSeconds(10),
            OnChallenge = async c =>
            {
                sentBody = (await _api.LastCallAsync())["body"]?.DeepClone();
                await _api.ApproveAsync(c.RequestId);
            },
        });
        Assert.Equal(120, (int)sentBody!["expiresIn"]!);
        Assert.Equal("cs.v1.page", (string?)sentBody["clientSignals"]);
    }

    [Fact]
    public async Task UnlinkedUserIsAClearApiError()
    {
        var tq = _api.Client();
        var e = await Assert.ThrowsAsync<TouchqueApiException>(() => tq.Login.RequestAsync("nobody@acme.com"));
        Assert.Equal((404, "device_not_linked"), (e.Status, e.Code));
    }

    [Fact]
    public async Task WaitingStepCarriesTheTelemetryToken()
    {
        await _api.LinkAsync("tel@acme.com");
        var tq = _api.Client();
        Assert.Null((await tq.StartAsync("LOGIN", new StartOptions { User = "tel@acme.com" })).TelemetryToken);
        await _api.OptsAsync(new { telemetry = true });
        Assert.Equal("tt_test", (await tq.StartAsync("LOGIN", new StartOptions { User = "tel@acme.com" })).TelemetryToken);
    }

    [Fact]
    public async Task StartCheckCompleteFullFlow()
    {
        await _api.LinkAsync("jane@acme.com");
        var tq = _api.Client();
        var step = await tq.StartAsync("SEND_MONEY", new StartOptions { User = "jane@acme.com", Details = new LoginDetail[] { (" Amount ", "250 EUR") }, ReferenceId = "tx-9" });
        Assert.Equal(("waiting", "47"), (step.State, step.Number));
        Assert.Equal(new LoginDetail("Amount", "250 EUR"), Assert.Single(step.Details!));
        Assert.Equal("waiting", (await tq.CheckAsync(step.RequestId!)).State);
        await _api.ApproveAsync();
        Assert.Equal("approved", (await tq.CheckAsync(step.RequestId!)).State);
        var expect = new CompleteExpectations { User = "Jane@acme.com", Action = "SEND_MONEY", Details = new LoginDetail[] { ("Amount", "250 EUR") }, ReferenceId = "tx-9" };
        var approval = await tq.CompleteAsync(step.RequestId!, expect);
        Assert.Equal(("push", false), (approval.Assurance!.Method, approval.Assurance.PhishingResistant));
        var again = await Assert.ThrowsAsync<TouchqueApiException>(() => tq.CompleteAsync(step.RequestId!, expect));
        Assert.Equal("already_used", again.Code);
    }

    [Fact]
    public async Task CompleteRefusesADifferentAmountAndUnknownActionsAreConfigErrors()
    {
        await _api.LinkAsync("jane2@acme.com");
        var tq = _api.Client();
        var step = await tq.StartAsync("SEND_MONEY", new StartOptions { User = "jane2@acme.com", Details = new LoginDetail[] { ("Amount", "250 EUR") } });
        await _api.ApproveAsync(step.RequestId);
        await Assert.ThrowsAsync<TouchqueApprovalMismatchException>(() => tq.CompleteAsync(step.RequestId!, new CompleteExpectations
        {
            User = "jane2@acme.com", Action = "SEND_MONEY", Details = new LoginDetail[] { ("Amount", "9999 EUR") },
        }));
        var e = await Assert.ThrowsAsync<TouchqueConfigException>(() => tq.StartAsync("NOT_DEFINED", new StartOptions { User = "jane2@acme.com" }));
        Assert.Contains("NOT_DEFINED", e.Message);
    }

    [Fact]
    public async Task AnEmptyReferenceIdIsNoReference()
    {
        await _api.LinkAsync("jane3@acme.com");
        var tq = _api.Client();
        var step = await tq.StartAsync("SEND_MONEY", new StartOptions { User = "jane3@acme.com", ReferenceId = "" });
        await _api.ApproveAsync(step.RequestId);
        Assert.Equal("SEND_MONEY", (await tq.CompleteAsync(step.RequestId!, new CompleteExpectations { User = "jane3@acme.com", Action = "SEND_MONEY", ReferenceId = "" })).Action);

        var first = await Guard.RunAsync(tq, G("jane3@acme.com", action: "SEND_MONEY") with { ReferenceId = "" });
        await _api.ApproveAsync();
        var done = await Guard.RunAsync(tq, G("jane3@acme.com", Token(first), action: "SEND_MONEY") with { ReferenceId = "" });
        Assert.Equal(200, done.Status);
    }

    [Fact]
    public async Task GuardAnswersAMismatchedApprovalWith503()
    {
        var http = new HttpClient(new StubHandler((req, _) => req.RequestUri!.AbsolutePath switch
        {
            "/login/request" => StubHandler.Json(200, new { requestId = "r1", expiresAt = "soon" }),
            "/login/status/r1" => StubHandler.Json(200, new { status = "CONFIRMED" }),
            _ => StubHandler.Json(200, new { consumed = true, requestId = "r1", externalUsername = "jane@acme.com", type = "PAY", referenceId = "another-tx" }),
        }));
        var tq = new TouchqueClient(new TouchqueOptions { ApiKey = "tq_x", ApiSecret = "s", BaseUrl = "https://api.example" }, http);
        var first = await Guard.RunAsync(tq, G("jane@acme.com", action: "PAY") with { ReferenceId = "tx-1" });
        var done = await Guard.RunAsync(tq, G("jane@acme.com", Token(first), action: "PAY") with { ReferenceId = "tx-1" });
        Assert.Equal((503, null), (done.Status, done.Approved));
        Assert.Equal("unavailable", (string)Step(done)["reason"]!);
    }

    internal sealed class ListLogger : Microsoft.Extensions.Logging.ILogger
    {
        public List<(Microsoft.Extensions.Logging.LogLevel Level, string Message)> Lines { get; } = new();

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => Lines.Add((logLevel, formatter(state, exception)));
    }

    [Fact]
    public async Task GuardAndOnChallengeLogOnlyThroughTheLogger()
    {
        await _api.LinkAsync("jane4@acme.com");
        await _api.OptsAsync(new { numberMatch = true });
        var console = new StringWriter();
        var original = Console.Error;
        Console.SetError(console);
        try
        {
            Assert.Equal(500, (await Guard.RunAsync(_api.Client(), G("jane4@acme.com", action: "NOT_DEFINED"))).Status);
            Assert.Equal("", console.ToString()); // silent by default

            var logger = new ListLogger();
            var tq = new TouchqueClient(new TouchqueOptions { ApiKey = "tq_test_key", ApiSecret = "test_secret", BaseUrl = _api.BaseUrl, Logger = logger });
            Assert.Equal(500, (await Guard.RunAsync(tq, G("jane4@acme.com", action: "NOT_DEFINED"))).Status);
            await tq.Login.VerifyAsync(new LoginRequestOptions
            {
                ExternalUsername = "jane4@acme.com", Timeout = TimeSpan.FromSeconds(10),
                OnChallenge = async c => { await _api.ApproveAsync(c.RequestId); throw new InvalidOperationException("screen gone"); },
            });
            Assert.Equal(Microsoft.Extensions.Logging.LogLevel.Error, logger.Lines[0].Level);
            Assert.Contains("NOT_DEFINED", logger.Lines[0].Message);
            Assert.Equal((Microsoft.Extensions.Logging.LogLevel.Warning, "[Touchque] OnChallenge failed: InvalidOperationException: screen gone"), logger.Lines[1]);
            Assert.Equal("", console.ToString());
        }
        finally
        {
            Console.SetError(original);
        }
    }

    [Fact]
    public async Task ActionTypesDefine()
    {
        var tq = _api.Client();
        var t = await tq.ActionTypes.DefineAsync("EXPORT", "Export data", null, true, new SecondThought { Questions = new[] { "safe_account" }, Locale = "en" });
        Assert.True(t.Critical);
        JsonAssert.Equal(new { type = "EXPORT", name = "Export data", critical = true, secondThought = new { questions = new[] { "safe_account" }, locale = "en" } }, (await _api.LastCallAsync())["body"]);
        Assert.Contains(await tq.ActionTypes.ListAsync(), x => x.Type == "EXPORT");
    }

    [Fact]
    public async Task ActionTypesCategory()
    {
        var tq = _api.Client();
        Assert.Equal(new[] { "sign_in", "payment", "transfer", "account", "security", "data_access", "admin", "other" }, ActionTypesResource.Categories);

        // Sent as given; the API stores it lower-case and the returned type reads it.
        var t = await tq.ActionTypes.DefineAsync("PAYOUT", "Payout", category: "Payment");
        JsonAssert.Equal(new { type = "PAYOUT", name = "Payout", category = "Payment" }, (await _api.LastCallAsync())["body"]);
        Assert.Equal("payment", t.Category);
        Assert.Equal("payment", Assert.Single(await tq.ActionTypes.ListAsync(), x => x.Type == "PAYOUT").Category);

        // Omitted (null) is not sent and keeps the stored category.
        await tq.ActionTypes.DefineAsync("PAYOUT", "Payout", critical: true);
        var kept = (JsonObject)(await _api.LastCallAsync())["body"]!;
        Assert.False(kept.ContainsKey("category"));
        Assert.Equal("payment", Assert.Single(await tq.ActionTypes.ListAsync(), x => x.Type == "PAYOUT").Category);

        // An empty string clears it: sent as JSON null.
        var cleared = await tq.ActionTypes.DefineAsync("PAYOUT", "Payout", category: "");
        var body = (JsonObject)(await _api.LastCallAsync())["body"]!;
        Assert.True(body.ContainsKey("category"));
        Assert.Null(body["category"]);
        Assert.Null(cleared.Category);
        Assert.Null(Assert.Single(await tq.ActionTypes.ListAsync(), x => x.Type == "PAYOUT").Category);

        // An unknown value is the API's 400, with the field named.
        var e = await Assert.ThrowsAsync<TouchqueApiException>(() => tq.ActionTypes.DefineAsync("PAYOUT", "Payout", category: "shopping"));
        Assert.Equal((400, "invalid_request", "category"), (e.Status, e.Code, (string?)e.Body["field"]));
        Assert.Contains("category must be one of", e.Message);
    }

    [Fact]
    public async Task GuardFullFlow()
    {
        await _api.LinkAsync("guard@acme.com");
        await _api.OptsAsync(new { numberMatch = true });
        var tq = _api.Client();
        var first = await Guard.RunAsync(tq, G("guard@acme.com"));
        Assert.Equal(202, first.Status);
        Assert.Equal(("waiting", "47"), ((string)Step(first)["state"]!, (string?)Step(first)["number"]));
        var still = await Guard.RunAsync(tq, G("guard@acme.com", Token(first)));
        Assert.Equal(202, still.Status);
        Assert.True(Guard.IsStatusPoll(tq, G("guard@acme.com", Token(first))));
        await _api.ApproveAsync();
        var done = await Guard.RunAsync(tq, G("guard@acme.com", Token(first)));
        Assert.Equal(200, done.Status);
        Assert.Equal("push", done.Approved!.Assurance!.Method);
        var replay = await Guard.RunAsync(tq, G("guard@acme.com", Token(first)));
        Assert.Null(replay.Approved);
        Assert.Contains(replay.Status, new[] { 403, 408, 409 });
        // A token is bound to its user and action.
        var other = await Guard.RunAsync(tq, G("guard@acme.com", Token(first), action: "SEND_MONEY"));
        Assert.Equal("waiting", (string)Step(other)["state"]!);
        Assert.Equal(401, (await Guard.RunAsync(tq, new GuardInput { User = null, Action = "LOGIN" })).Status);
    }

    [Fact]
    public async Task GuardEnrollThenOfflineCode()
    {
        var tq = _api.Client();
        var first = await Guard.RunAsync(tq, G("new-offline@acme.com"));
        Assert.Equal("enroll", (string)Step(first)["state"]!);
        Assert.StartsWith("data:image/png;base64,", (string)Step(first)["enroll"]!["qrCodeDataUrl"]!);
        await _api.LinkAsync("new-offline@acme.com");
        var waiting = await Guard.RunAsync(tq, G("new-offline@acme.com", Token(first)));
        Assert.Equal("waiting", (string)Step(waiting)["state"]!);
        var off = await Guard.RunAsync(tq, G("new-offline@acme.com", Token(waiting), offline: true));
        Assert.Equal("offline", (string)Step(off)["state"]!);
        Assert.Equal("data:image/png;base64,OFFLINE", (string)Step(off)["offline"]!["qrDataUrl"]!);
        var wrong = await Guard.RunAsync(tq, G("new-offline@acme.com", Token(off), code: "ZZZZ999"));
        Assert.Equal(4, (int)Step(wrong)["offline"]!["attemptsLeft"]!);
        var ok = await Guard.RunAsync(tq, G("new-offline@acme.com", Token(wrong), code: "ABCD123"));
        Assert.Equal(200, ok.Status);
        Assert.Equal(("offline_code", "OFFLINE_CODE"), (ok.Approved!.Assurance!.Method, ok.Approved.ConfirmedVia));
    }

    [Fact]
    public async Task GuardKeepsTheFirstTimeQrWhileItIsUp()
    {
        var tq = _api.Client();
        var first = await Guard.RunAsync(tq, G("qr@acme.com"));
        var enroll = Step(first)["enroll"]!;
        Assert.Equal("data:image/png;base64,QR-qr@acme.com", (string)enroll["qrCodeDataUrl"]!);
        var expiresAt = (string)enroll["expiresAt"]!;
        var ee = DateTimeOffset.Parse(expiresAt, System.Globalization.CultureInfo.InvariantCulture).ToUnixTimeMilliseconds();
        Assert.InRange(ee - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), 270_000, 330_000); // the API's 5 minutes
        Assert.Equal(ee, GuardToken.Verify("test_secret", Token(first))!.EnrollExpiresAt);
        Assert.True(Guard.IsStatusPoll(tq, G("qr@acme.com", Token(first))));
        Assert.False(Guard.IsStatusPoll(tq, G("eve@acme.com", Token(first))));

        // A poll reads the link state only: the page keeps the QR and recovery codes it shows.
        var before = (await _api.CallsAsync()).Count;
        var poll = await Guard.RunAsync(tq, G("qr@acme.com", Token(first)));
        Assert.Equal(202, poll.Status);
        JsonAssert.Equal(new { state = "enroll", expiresAt }, Step(poll));
        var calls = await _api.CallsAsync();
        Assert.Equal(before + 1, calls.Count);
        Assert.Equal(("GET", "/users/qr%40acme.com"), ((string)calls[before]!["method"]!, (string)calls[before]!["path"]!));
        var claims = GuardToken.Verify("test_secret", Token(poll))!;
        Assert.Equal(("enroll", (long?)ee), (claims.State, claims.EnrollExpiresAt));
        var again = await Guard.RunAsync(tq, G("qr@acme.com", Token(poll)));
        JsonAssert.Equal(new { state = "enroll", expiresAt }, Step(again));

        // Linked: the push starts.
        await _api.LinkAsync("qr@acme.com");
        var waiting = await Guard.RunAsync(tq, G("qr@acme.com", Token(again)));
        Assert.Equal((202, "waiting"), (waiting.Status, (string)Step(waiting)["state"]!));
        await _api.ApproveAsync();
        Assert.Equal(200, (await Guard.RunAsync(tq, G("qr@acme.com", Token(waiting)))).Status);
    }

    [Fact]
    public async Task AFirstTimeQrAboutToExpireOrGoneIsReplaced()
    {
        var tq = _api.Client();
        // A QR within 15 s of its expiry is replaced: a new one, with new recovery codes.
        await _api.OptsAsync(new { secretTtlMs = 10_000 });
        var first = await Guard.RunAsync(tq, G("short@acme.com"));
        Assert.Equal("data:image/png;base64,QR-short@acme.com", (string)Step(first)["enroll"]!["qrCodeDataUrl"]!);
        // The poll that renews it is not a status poll: relays count it against the user's limit.
        Assert.False(Guard.IsStatusPoll(tq, G("short@acme.com", Token(first))));
        var next = await Guard.RunAsync(tq, G("short@acme.com", Token(first)));
        Assert.Equal("data:image/png;base64,QR2-short@acme.com", (string)Step(next)["enroll"]!["qrCodeDataUrl"]!);
        Assert.Equal("r2", (string)Step(next)["enroll"]!["recoveryCodes"]![0]!);
        Assert.Equal("/auth/secret/reset", (string)(await _api.LastCallAsync())["path"]!);

        // Touchque no longer knows the user (404): the QR is gone, a new one.
        await _api.OptsAsync(new { secretTtlMs = 300_000 });
        var fresh = await Guard.RunAsync(tq, G("gone@acme.com"));
        await _api.ResetAsync();
        var renewed = await Guard.RunAsync(tq, G("gone@acme.com", Token(fresh)));
        Assert.Equal("data:image/png;base64,QR-gone@acme.com", (string)Step(renewed)["enroll"]!["qrCodeDataUrl"]!);
        Assert.Equal("/auth/generate-secret", (string)(await _api.LastCallAsync())["path"]!);

        // A 5.0 token (no ee): every poll starts again, as before.
        await Guard.RunAsync(tq, G("old@acme.com"));
        var old = GuardToken.Sign("test_secret", new GuardTokenClaims
        {
            User = "old@acme.com", Action = "LOGIN", State = "enroll", ExpiresAt = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + 60_000,
        });
        Assert.False(Guard.IsStatusPoll(tq, G("old@acme.com", old)));
        var restarted = await Guard.RunAsync(tq, G("old@acme.com", old));
        Assert.Equal("data:image/png;base64,QR2-old@acme.com", (string)Step(restarted)["enroll"]!["qrCodeDataUrl"]!);
    }

    [Fact]
    public async Task BeforeStartRunsOnceBeforeAFirstTimeQrPollStartsAnythingAndItsAnswerWins()
    {
        var tq = _api.Client();
        var calls = 0;
        var stop = new GuardResult { Status = 429, Body = new JsonObject { ["error"] = "RATE_LIMITED" }, Step = new Step { State = "rate_limited", RetryAfter = 7 } };
        Func<Task<GuardResult?>> charge = () =>
        {
            calls++;
            return Task.FromResult<GuardResult?>(stop);
        };
        // A fresh attempt, and a poll that keeps the QR: nothing to charge.
        var first = await Guard.RunAsync(tq, G("hook@acme.com") with { BeforeStart = charge });
        var keep = await Guard.RunAsync(tq, G("hook@acme.com", Token(first)) with { BeforeStart = charge });
        Assert.Equal(("enroll", 202, 0), ((string)Step(first)["state"]!, keep.Status, calls));
        // Linked: the push would start; the hook's answer is sent instead and nothing starts.
        await _api.LinkAsync("hook@acme.com");
        var before = (await _api.CallsAsync()).Count;
        Assert.Same(stop, await Guard.RunAsync(tq, G("hook@acme.com", Token(first)) with { BeforeStart = charge }));
        Assert.Equal((1, before + 1), (calls, (await _api.CallsAsync()).Count)); // the link state only
        var waiting = await Guard.RunAsync(tq, G("hook@acme.com", Token(first)) with
        {
            BeforeStart = () =>
            {
                calls++;
                return Task.FromResult<GuardResult?>(null);
            },
        });
        Assert.Equal(("waiting", 2), ((string)Step(waiting)["state"]!, calls));
        // A QR in its last 15 s, and a QR Touchque no longer knows (404): called before the new QR.
        await _api.OptsAsync(new { secretTtlMs = 10_000 });
        var near = await Guard.RunAsync(tq, G("near@acme.com"));
        Assert.Same(stop, await Guard.RunAsync(tq, G("near@acme.com", Token(near)) with { BeforeStart = charge }));
        await _api.ResetAsync();
        Assert.Same(stop, await Guard.RunAsync(tq, G("near@acme.com", Token(near)) with { BeforeStart = charge }));
        Assert.Equal(4, calls);
        Assert.Equal(new[] { "GET" }, (await _api.CallsAsync()).Select(c => (string)c!["method"]!)); // no new secret
        // A waiting token is not a first-time QR: not called.
        await _api.LinkAsync("near@acme.com");
        var push = await Guard.RunAsync(tq, G("near@acme.com"));
        await Guard.RunAsync(tq, G("near@acme.com", Token(push)) with { BeforeStart = charge });
        Assert.Equal(4, calls);
    }

    [Fact]
    public async Task APollThatWasAStatusPollStillGoesThroughBeforeStartWhenItRenewsTheQr()
    {
        var tq = _api.Client();
        await _api.OptsAsync(new { secretTtlMs = 16_000 }); // 1 s above the 15 s margin
        var first = await Guard.RunAsync(tq, G("margin@acme.com"));
        var poll = G("margin@acme.com", Token(first));
        Assert.True(Guard.IsStatusPoll(tq, poll)); // a relay counts it on the poll budget...
        await Task.Delay(1_100); // ...and the QR enters its last 15 s before the guard runs
        var calls = 0;
        var renewed = await Guard.RunAsync(tq, poll with
        {
            BeforeStart = () =>
            {
                calls++;
                return Task.FromResult<GuardResult?>(null);
            },
        });
        Assert.Equal((1, "data:image/png;base64,QR2-margin@acme.com"), (calls, (string)Step(renewed)["enroll"]!["qrCodeDataUrl"]!));
    }

    [Fact]
    public async Task TheQrExpiryFallsBackToTtlMsAndALinkStateErrorIs503()
    {
        string? expiresAt = "soon";
        long? ttlMs = 60_000;
        var http = new HttpClient(new StubHandler((req, _) => req.RequestUri!.AbsolutePath switch
        {
            "/login/request" => StubHandler.Json(404, new { code = "device_not_linked", error = "No linked device found for this user" }),
            "/auth/generate-secret" => StubHandler.Json(200, new { qrCodeDataUrl = "data:image/png;base64,QR", expiresAt, ttlMs, recoveryCodes = new[] { "r1" } }),
            _ => StubHandler.Json(503, new { error = "unavailable" }),
        }));
        var tq = new TouchqueClient(new TouchqueOptions { ApiKey = "tq_x", ApiSecret = "s", BaseUrl = "https://api.example" }, http);
        // The API's expiresAt is not ISO 8601: now + ttlMs.
        var first = await Guard.RunAsync(tq, G("ttl@acme.com"));
        var ee = Steps.EpochMillis((string?)Step(first)["enroll"]!["expiresAt"])!.Value;
        Assert.InRange(ee - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), 50_000, 61_000);
        Assert.Equal(ee, GuardToken.Verify("s", Token(first))!.EnrollExpiresAt);
        // Reading the link state fails with anything but 404: the guard's usual 503.
        var poll = await Guard.RunAsync(tq, G("ttl@acme.com", Token(first)));
        Assert.Equal((503, "unavailable"), (poll.Status, (string)Step(poll)["reason"]!));
        // Neither: no expiry, and the token carries none.
        (expiresAt, ttlMs) = (null, null);
        var noExpiry = await Guard.RunAsync(tq, G("ttl@acme.com"));
        Assert.Null(Step(noExpiry)["enroll"]!["expiresAt"]);
        Assert.Null(GuardToken.Verify("s", Token(noExpiry))!.EnrollExpiresAt);

        Assert.Equal(1_700_000_000_000, Steps.EpochMillis("2023-11-14T22:13:20Z"));
        Assert.Equal(1_700_000_000_000, Steps.EpochMillis("2023-11-15T01:13:20.000+03:00"));
        Assert.Equal("2023-11-14T22:13:20.000Z", Steps.Iso(1_700_000_000_000));
        Assert.Null(Steps.EpochMillis("2023-11-14T22:13:20"));
    }

    [Fact]
    public async Task GuardPhoneRejectKillsTheOfflineQr()
    {
        await _api.LinkAsync("reject-offline@acme.com");
        var tq = _api.Client();
        var start = await Guard.RunAsync(tq, G("reject-offline@acme.com"));
        var off = await Guard.RunAsync(tq, G("reject-offline@acme.com", Token(start), offline: true));
        Assert.Equal("offline", (string)Step(off)["state"]!);
        var qr = (await _api.CallsAsync()).Last(c => (string)c!["path"]! == "/offline/challenge");
        Assert.Equal((string)Step(start)["requestId"]!, (string)qr!["body"]!["requestId"]!);
        var poll = await Guard.RunAsync(tq, G("reject-offline@acme.com", Token(off)));
        Assert.Equal((202, "offline"), (poll.Status, (string)Step(poll)["state"]!));
        Assert.Equal((string)Step(off)["offline"]!["challengeId"]!, (string)Step(poll)["offline"]!["challengeId"]!);
        await _api.RejectAsync();
        var rejected = await Guard.RunAsync(tq, G("reject-offline@acme.com", Token(poll)));
        Assert.Equal((403, "rejected"), (rejected.Status, (string)Step(rejected)["state"]!));
        var late = await Guard.RunAsync(tq, G("reject-offline@acme.com", Token(off), code: "ABCD123"));
        Assert.Equal(("rejected", "request_rejected"), ((string)Step(late)["state"]!, (string)Step(late)["reason"]!));
        var totp = await Guard.RunAsync(tq, G("reject-offline@acme.com", Token(off), code: "123456", codeType: "totp"));
        Assert.Equal("rejected", (string)Step(totp)["state"]!);
        var again = await Guard.RunAsync(tq, G("reject-offline@acme.com", Token(start), offline: true));
        Assert.Equal("rejected", (string)Step(again)["state"]!);
    }

    [Fact]
    public async Task GuardOfflineQrCarriesTheNumber()
    {
        await _api.LinkAsync("nm-offline@acme.com");
        await _api.OptsAsync(new { numberMatch = true });
        var tq = _api.Client();
        var start = await Guard.RunAsync(tq, G("nm-offline@acme.com"));
        var off = await Guard.RunAsync(tq, G("nm-offline@acme.com", Token(start), offline: true));
        Assert.Equal("47", (string)Step(off)["offline"]!["challengeCode"]!);
    }

    [Fact]
    public async Task OfflineChallengeCompactQrForATerminal()
    {
        var tq = _api.Client();
        var ch = await tq.Offline.ChallengeAsync(new OfflineChallengeOptions { ExternalUsername = "ssh@acme.com", QrFormat = "compact", IncludeQrTerminal = true });
        var body = (await _api.CallsAsync()).Last(c => (string)c!["path"]! == "/offline/challenge")!["body"]!;
        Assert.Equal(("compact", true), ((string)body["qrFormat"]!, (bool)body["includeQrTerminal"]!));
        Assert.StartsWith("TQ3:", ch.Qr);
        Assert.Equal("compact", ch.QrFormat);
        Assert.Contains("\n", ch.QrTerminal);

        var standard = await tq.Offline.ChallengeAsync(new OfflineChallengeOptions { ExternalUsername = "ssh@acme.com" });
        body = (await _api.CallsAsync()).Last(c => (string)c!["path"]! == "/offline/challenge")!["body"]!;
        Assert.Null(body["qrFormat"]);
        Assert.Null(body["includeQrTerminal"]);
        Assert.StartsWith("TQ2.", standard.Qr);
        Assert.Equal("standard", standard.QrFormat);
        Assert.Null(standard.QrTerminal);
    }

    /// <summary>The shared fake answers 1,000 iterations, and the code of slot i is "ABCDEFGH" + two alphabet characters from i.</summary>
    private static string FakeDeviceCode(int index)
    {
        const string a = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        return "ABCDEFGH" + a[index % 32] + a[index / 32 % 32];
    }

    [Fact]
    public async Task OfflineDevicePacksIssueCheckReportRevoke()
    {
        await _api.LinkAsync("jane@acme.com");
        var tq = _api.Client();
        var scope = new OfflineDeviceScope { Id = "pc-0f1e2d3c4b5a6978", Name = "LAPTOP-JANE" };
        async Task<JsonNode> Last(string path) => (await _api.CallsAsync()).Last(c => (string)c!["path"]! == path)!["body"]!;

        var pack = await tq.Offline.IssueDevicePackAsync(new OfflineDevicePackOptions { ExternalUsername = "jane@acme.com", Scope = scope, Account = "ACME\\jane", Count = 3 });
        JsonAssert.Equal(new { externalUsername = "jane@acme.com", scope = new { id = scope.Id, name = scope.Name }, account = "ACME\\jane", count = 3 }, await Last("/offline/device-packs"));
        Assert.Equal(new long[] { 1, 2, 3 }, pack.Slots.Select(s => s.Index));
        Assert.Equal(("0123456789abcdef", 10, 1000, "TQ4:SLOT1"), (pack.Scope.Epoch, pack.CodeLength, pack.Kdf.Iterations, pack.Slots[0].Qr));
        Assert.True(pack.ValidUntil > DateTimeOffset.UtcNow);
        Assert.True(OfflineResource.VerifyDeviceCode(pack.Kdf, pack.Slots[0], OfflineResource.FormatDeviceCode(FakeDeviceCode(1))!.ToLowerInvariant()));
        Assert.False(OfflineResource.VerifyDeviceCode(pack.Kdf, pack.Slots[0], FakeDeviceCode(2)));
        Assert.True(OfflineResource.VerifyDeviceCode(pack.Kdf, pack.Slots[1], FakeDeviceCode(2)));
        // The next pack continues the indexes.
        var again = await tq.Offline.IssueDevicePackAsync(new OfflineDevicePackOptions { ExternalUsername = "jane@acme.com", Scope = scope, Account = "ACME\\jane", Count = 2, ValidDays = 7 });
        Assert.Equal(new long[] { 4, 5 }, again.Slots.Select(s => s.Index));

        var at = new DateTimeOffset(2026, 11, 12, 11, 30, 0, TimeSpan.FromHours(3));
        var report = await tq.Offline.ReportDevicePackUseAsync(scope.Id, "jane@acme.com", new[] { new OfflineDeviceUse(1, at), new OfflineDeviceUse(99, at) });
        Assert.Equal((1, 1), (report.Recorded, report.Ignored));
        JsonAssert.Equal(new { scopeId = scope.Id, externalUsername = "jane@acme.com", used = new[] { new { index = 1, at = "2026-11-12T08:30:00.000Z" }, new { index = 99, at = "2026-11-12T08:30:00.000Z" } } }, await Last("/offline/device-packs/report"));
        Assert.Equal(404, (await Assert.ThrowsAsync<TouchqueApiException>(() => tq.Offline.ReportDevicePackUseAsync("pc-other", "jane@acme.com", new[] { new OfflineDeviceUse(1, at) }))).Status);

        Assert.Equal(1, (await tq.Offline.RevokeDeviceScopeAsync(scope.Id, reason: "lost")).Revoked);
        JsonAssert.Equal(new { scopeId = scope.Id, reason = "lost" }, await Last("/offline/device-packs/revoke"));
        Assert.Equal(409, (await Assert.ThrowsAsync<TouchqueApiException>(() => tq.Offline.IssueDevicePackAsync(new OfflineDevicePackOptions { ExternalUsername = "jane@acme.com", Scope = scope, Account = "ACME\\jane" }))).Status);
        Assert.Equal(404, (await Assert.ThrowsAsync<TouchqueApiException>(() => tq.Offline.IssueDevicePackAsync(new OfflineDevicePackOptions { ExternalUsername = "nobody@acme.com", Scope = scope, Account = "ACME\\nobody" }))).Status);
        await _api.OptsAsync(new { devicePacksDisabled = true });
        Assert.Equal(403, (await Assert.ThrowsAsync<TouchqueApiException>(() => tq.Offline.IssueDevicePackAsync(new OfflineDevicePackOptions { ExternalUsername = "jane@acme.com", Scope = new OfflineDeviceScope { Id = "pc-2", Name = "KIOSK" }, Account = "kiosk" }))).Status);
    }

    [Fact]
    public async Task GuardFrozenRateLimitedBlocked()
    {
        await _api.LinkAsync("blocked@acme.com");
        var tq = _api.Client();
        await _api.OptsAsync(new { frozen = true });
        var frozen = await Guard.RunAsync(tq, G("blocked@acme.com"));
        Assert.Equal((423, 900), (frozen.Status, (int)Step(frozen)["retryAfter"]!));
        Assert.Equal(900, frozen.RetryAfter);
        await _api.OptsAsync(new { frozen = false, rateLimited = true });
        Assert.Equal(429, (await Guard.RunAsync(tq, G("blocked@acme.com"))).Status);
        await _api.OptsAsync(new { rateLimited = false, blocked = "geo_policy" });
        var blocked = await Guard.RunAsync(tq, G("blocked@acme.com"));
        Assert.Equal(403, blocked.Status);
        JsonAssert.Equal(new { state = "blocked", reason = "geo_policy", caseCode = "REF-USE" }, Step(blocked));
    }

    [Fact]
    public async Task WaitingPollsRepeatTheRequestsExpiry()
    {
        await _api.LinkAsync("rx@acme.com");
        var tq = _api.Client();
        var first = await Guard.RunAsync(tq, G("rx@acme.com"));
        var expiresAt = (string)Step(first)["expiresAt"]!;
        var rx = DateTimeOffset.Parse(expiresAt, System.Globalization.CultureInfo.InvariantCulture).ToUnixTimeMilliseconds();
        long? Rx(GuardResult r) => GuardToken.Verify("test_secret", Token(r))!.RequestExpiresAt;
        Assert.Equal(rx, Rx(first));
        // Every later poll in waiting carries the same expiresAt, so a page can stop by time on the latest answer.
        var poll = await Guard.RunAsync(tq, G("rx@acme.com", Token(first)));
        var again = await Guard.RunAsync(tq, G("rx@acme.com", Token(poll)));
        Assert.Equal(("waiting", expiresAt, "waiting", expiresAt),
            ((string?)Step(poll)["state"], (string?)Step(poll)["expiresAt"], (string?)Step(again)["state"], (string?)Step(again)["expiresAt"]));
        Assert.Equal(rx, Rx(again));
        // Through the offline QR, its token keeps rx.
        var offline = await Guard.RunAsync(tq, G("rx@acme.com", Token(again), offline: true));
        Assert.Equal(("offline", (long?)rx), ((string?)Step(offline)["state"], Rx(offline)));
        // Vishing Shield: the escalation to a passkey extends the request to 180 s. The polls take the live expiry and keep it.
        await _api.EscalateAsync();
        var passkey = await Guard.RunAsync(tq, G("rx@acme.com", Token(offline)));
        var extended = (string)Step(passkey)["expiresAt"]!;
        var live = DateTimeOffset.Parse(extended, System.Globalization.CultureInfo.InvariantCulture).ToUnixTimeMilliseconds();
        Assert.True(live > rx + 100_000 && Math.Abs(live - DateTimeOffset.UtcNow.AddSeconds(180).ToUnixTimeMilliseconds()) < 30_000, extended);
        Assert.Equal(("passkey_required", (long?)live), ((string?)Step(passkey)["state"], Rx(passkey)));
        var passkeyAgain = await Guard.RunAsync(tq, G("rx@acme.com", Token(passkey)));
        Assert.Equal(("passkey_required", extended), ((string?)Step(passkeyAgain)["state"], (string?)Step(passkeyAgain)["expiresAt"]));
        // A 5.1 token (no rx) gets the live expiry too.
        var old = Steps.VerifyGuardToken("test_secret", Token(first))!;
        old.Remove("rx");
        var legacy = await Guard.RunAsync(tq, G("rx@acme.com", Steps.SignGuardToken("test_secret", old)));
        Assert.Equal(("passkey_required", extended), ((string?)Step(legacy)["state"], (string?)Step(legacy)["expiresAt"]));
    }

    [Fact]
    public async Task APollTakesTheStatusAnswersExpiryElseTheTokens()
    {
        object status = new { status = "PENDING" };
        var http = new HttpClient(new StubHandler((_, _) => StubHandler.Json(200, status)));
        var tq = new TouchqueClient(new TouchqueOptions { ApiKey = "tq_x", ApiSecret = "s", BaseUrl = "https://api.example" }, http);
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var waiting = new GuardTokenClaims { User = "s@acme.com", Action = "LOGIN", State = "waiting", RequestId = "r1", ExpiresAt = now + 60_000 };
        var withRx = GuardToken.Sign("s", waiting with { RequestExpiresAt = now + 20_000 });
        var withoutRx = GuardToken.Sign("s", waiting);
        var kept = Steps.Iso(now + 20_000);
        var later = Steps.Iso(now + 90_000);
        var seen = new List<(string?, string?, long?)>();
        foreach (var answer in new object[]
        {
            new { status = "PENDING" }, new { status = "PENDING", expiresAt = "soon" }, new { status = "PENDING", expiresAt = (object)(now + 30_000) },
            new { status = "PENDING", expiresAt = (object)later },
        })
        {
            status = answer;
            foreach (var token in new[] { withRx, withoutRx })
            {
                var r = await Guard.RunAsync(tq, G("s@acme.com", token));
                seen.Add(((string?)Step(r)["state"], (string?)Step(r)["expiresAt"], GuardToken.Verify("s", Token(r))!.RequestExpiresAt));
            }
        }
        // No expiry in the status answer, one that does not parse, or one that is not a string: the token's (none without rx).
        // One that parses wins and is kept.
        Assert.Equal(new (string?, string?, long?)[]
        {
            ("waiting", kept, now + 20_000), ("waiting", null, null),
            ("waiting", kept, now + 20_000), ("waiting", null, null),
            ("waiting", kept, now + 20_000), ("waiting", null, null),
            ("waiting", later, now + 90_000), ("waiting", later, now + 90_000),
        }, seen);
        // An answer that does not fit at all (a status that is not a string) is an outage: 503, never a throw.
        status = new { status = 5 };
        var unreadable = await Guard.RunAsync(tq, G("s@acme.com", withRx));
        Assert.Equal((503, "unavailable"), (unreadable.Status, (string?)Step(unreadable)["reason"]));
    }

    [Fact]
    public async Task EnrollFalseAnswersEnrollmentOff()
    {
        var tq = _api.Client();
        var guarded = await Guard.RunAsync(tq, G("nophone@acme.com") with { Enroll = false });
        Assert.Equal(202, guarded.Status);
        JsonAssert.Equal(new { state = "enroll", reason = "enrollment_off" }, Step(guarded));
        var started = await tq.StartAsync("LOGIN", new StartOptions { User = "nophone@acme.com", Enroll = false });
        Assert.Equal(("enroll", "enrollment_off"), (started.State, started.Reason));
        // The relay's /login without GetLoginUser (a typed username proves nothing) answers the same.
        var relay = new Relay.RelayHandler<string>(tq, new Relay.RelayOptions<string> { GetUserId = u => u });
        var typed = (await relay.HandleAsync(new Relay.RelayRequest<string>
        {
            Method = "POST", Path = "/login", Ip = "203.0.113.9", Native = "x", Header = _ => null,
            Body = new JsonObject { ["externalUsername"] = "nophone@acme.com" },
        }))!;
        Assert.Equal(202, typed.Status);
        JsonAssert.Equal(new { state = "enroll", reason = "enrollment_off" }, typed.Body["touchque"]);
        // No first-time QR was made for anyone.
        Assert.All(await _api.CallsAsync(), c => Assert.Equal("/login/request", (string?)c!["path"]));
    }

    [Fact]
    public async Task FirstWaitingStepCarriesTheMirrorCanaryPollsDoNot()
    {
        await _api.LinkAsync("canary@acme.com");
        await _api.OptsAsync(new { canary = true });
        var tq = _api.Client();
        var first = await Guard.RunAsync(tq, G("canary@acme.com"));
        Assert.EndsWith(".gif", (string)Step(first)["canary"]!["url"]!);
        var poll = await Guard.RunAsync(tq, G("canary@acme.com", Token(first)));
        Assert.Equal("waiting", (string)Step(poll)["state"]!);
        Assert.Null(Step(poll)["canary"]);
        Assert.Equal("K7P-2QX", (string?)Step(poll)["caseCode"]);
    }

    [Fact]
    public async Task PushTappedDuringACallBecomesPasskeyRequiredAlsoFromTheOfflineQr()
    {
        await _api.LinkAsync("oncall@acme.com");
        var tq = _api.Client();
        var first = await Guard.RunAsync(tq, G("oncall@acme.com"));
        var rid = (string)Step(first)["requestId"]!;
        var off = await Guard.RunAsync(tq, G("oncall@acme.com", Token(first), offline: true));
        await _api.EscalateAsync(rid);
        var poll = await Guard.RunAsync(tq, G("oncall@acme.com", Token(off)));
        Assert.Equal((202, "passkey_required", rid), (poll.Status, (string)Step(poll)["state"]!, (string)Step(poll)["requestId"]!));
        var typed = await Guard.RunAsync(tq, G("oncall@acme.com", Token(off), code: "ABCD123"));
        Assert.Equal("passkey_required", (string)Step(typed)["state"]!);
    }

    [Fact]
    public async Task ProvisionalApprovalAndTheCriticalActionLock()
    {
        await _api.LinkAsync("prov@acme.com");
        var tq = _api.Client();
        var step = await tq.StartAsync("LOGIN", new StartOptions { User = "prov@acme.com" });
        await _api.ApproveAsync(step.RequestId, provisional: true);
        var approval = await tq.CompleteAsync(step.RequestId!, new CompleteExpectations { User = "prov@acme.com", Action = "LOGIN" });
        Assert.Equal((true, false), (approval.Provisional, approval.Revoked));
        var locked = await tq.StartAsync("SEND_MONEY", new StartOptions { User = "prov@acme.com" });
        Assert.Equal(("blocked", "provisional", "REF-USE"), (locked.State, locked.Reason, locked.CaseCode));
        await _api.ReconfirmAsync(step.RequestId);
        Assert.Equal("waiting", (await tq.StartAsync("SEND_MONEY", new StartOptions { User = "prov@acme.com" })).State);
    }

    [Fact]
    public async Task AnApprovalTakenBackIsNeverUsed()
    {
        await _api.LinkAsync("revoke@acme.com");
        var tq = _api.Client();
        var first = await Guard.RunAsync(tq, G("revoke@acme.com"));
        var rid = (string)Step(first)["requestId"]!;
        await _api.ApproveAsync(rid);
        await _api.RevokeAsync(rid);
        var done = await Guard.RunAsync(tq, G("revoke@acme.com", Token(first)));
        Assert.Equal(408, done.Status);
        JsonAssert.Equal(new { state = "expired", reason = "revoked" }, Step(done));
    }

    [Fact]
    public async Task RecoveryCodeAndAuthUser()
    {
        var tq = _api.Client();
        var gen = await tq.Auth.GenerateSecretAsync("eve@acme.com");
        Assert.StartsWith("data:image/png;base64,", gen.QrCodeDataUrl);
        Assert.Equal(409, (await Assert.ThrowsAsync<TouchqueApiException>(() => tq.Auth.GenerateSecretAsync("eve@acme.com"))).Status);
        var pending = await tq.Auth.GetUserAsync("eve@acme.com");
        Assert.False(pending.Used);
        Assert.Null(pending.Device);
        await _api.LinkAsync("eve@acme.com");
        var linked = await tq.Auth.GetUserAsync("eve@acme.com");
        Assert.Equal((true, "healthy", "ios"), (linked.Used, linked.Device!.State, linked.Device.Platform));
        Assert.Equal(404, (await Assert.ThrowsAsync<TouchqueApiException>(() => tq.Auth.GetUserAsync("nobody@acme.com"))).Status);
        var sent = await tq.Login.RequestAsync("eve@acme.com");
        Assert.True((bool?)(await tq.Login.ApproveWithRecoveryCodeAsync(sent.RequestId, "r1"))["success"]);
    }

    [Fact]
    public async Task ContextAndSecurityChangesAndDestination()
    {
        var vectors = Paths.Fixture("actions-api-vectors.json")["context"]!;
        await _api.LinkAsync("ctx@example.com");
        var tq = _api.Client();
        await tq.Login.RequestAsync(new LoginRequestOptions
        {
            ExternalUsername = "ctx@example.com", Context = new Dictionary<string, object?> { ["roles"] = new[] { "admin" }, ["amount"] = 2500 },
        });
        JsonAssert.Equal(vectors["loginRequest"]!["body"], (await _api.LastCallAsync())["body"]);
        await tq.Risk.CheckAsync(new RiskCheckOptions { ExternalUsername = "ctx@example.com", Type = "LOGIN", Context = new Dictionary<string, object?> { ["roles"] = new[] { "admin" } } });
        JsonAssert.Equal(vectors["riskCheck"]!["body"], (await _api.LastCallAsync())["body"]);

        var res = await tq.Login.RequestAsync(new LoginRequestOptions
        {
            ExternalUsername = "ctx@example.com",
            SecurityChanges = new SecurityChanges { Mfa = new DateTimeOffset(2026, 10, 25, 9, 30, 0, TimeSpan.Zero) },
            Destination = new Destination { Kind = "iban", Value = "TR33 0006 1005 1978 6457 9413 26", Known = new[] { "TR330006100519786457841326" } },
        });
        var body = (await _api.LastCallAsync())["body"]!;
        Assert.Equal("2026-10-25T09:30:00.000Z", (string)body["securityChanges"]!["mfa"]!);
        Assert.False(res.Destination!.Known);
        Assert.Equal("same_start_and_end", Assert.Single(res.Destination.Lookalike).Reason);
    }
}
