using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Xunit;

namespace Touchque.Tests;

/// <summary>
/// The risk-fit contract against the shared fake Touchque API (a real, signed HTTP round trip):
/// what each call sends (read back from the fake's records) and what the SDK makes of the answers:
/// RiskLevel, correlation ids, the page's Device risk identification ("" included, cut to 64), the
/// evidence of the offline QR and code, passkey sign-in and recovery, and the new refusals. Same
/// scenarios as the Node SDK's riskFit.contract tests.
/// </summary>
[Collection("fake-api")]
public class RiskFitContractTests : IAsyncLifetime
{
    private const string User = "jane@acme.com";
    private static readonly string LongId = "dre_" + new string('z', 90);
    private static readonly Regex CorrelationId = new("^[A-Za-z0-9._:-]{8,128}$");
    private readonly FakeApi _api;
    private TouchqueClient _tq = null!;

    public RiskFitContractTests(FakeApi api) => _api = api;

    public async Task InitializeAsync()
    {
        await _api.ResetAsync();
        await _api.LinkAsync(User);
        _tq = _api.Client();
    }

    public Task DisposeAsync() => Task.CompletedTask;

    private async Task<JsonNode?> LastBodyAsync(string path)
    {
        JsonNode? body = null;
        foreach (var c in await _api.CallsAsync())
        {
            if ((string?)c?["path"] == path) body = c!["body"];
        }
        return body;
    }

    private async Task<JsonObject> LastRequestAsync()
    {
        var all = (JsonArray)(await _api.GetAsync("/__test/requests"))!;
        return (JsonObject)all[^1]!;
    }

    [Fact]
    public async Task ThePagesIdentificationGoesWhenGivenEmptyIncludedALongOneCut()
    {
        var sent = await _tq.Login.RequestAsync(new LoginRequestOptions { ExternalUsername = User, DeviceRiskRequestId = "" });
        JsonAssert.Equal(new { externalUsername = User, type = "LOGIN", deviceRiskRequestId = "" }, await LastBodyAsync("/login/request"));
        Assert.Equal(RiskLevel.Low, sent.RiskLevel);
        Assert.Equal("", (string?)(await LastRequestAsync())["deviceRiskRequestId"]);

        await _tq.Login.RequestAsync(new LoginRequestOptions { ExternalUsername = User, DeviceRiskRequestId = LongId });
        Assert.Equal(LongId[..64], (string?)(await LastRequestAsync())["deviceRiskRequestId"]);

        // Null (a page without the tag) is left out, as before.
        await _tq.Login.RequestAsync(new LoginRequestOptions { ExternalUsername = User });
        JsonAssert.Equal(new { externalUsername = User, type = "LOGIN" }, await LastBodyAsync("/login/request"));

        await _tq.Risk.CheckAsync(new RiskCheckOptions { ExternalUsername = User, DeviceRiskRequestId = "" });
        JsonAssert.Equal(new { externalUsername = User, deviceRiskRequestId = "" }, await _api.LastCheckAsync());
    }

    [Fact]
    public async Task TheSilentChecksCorrelationIdLinksThePushThatFollowsAndAMadeUpOneIsIgnored()
    {
        var risk = await _tq.Risk.CheckAsync(new RiskCheckOptions { ExternalUsername = User, BrowserProof = "p" });
        Assert.True(risk.Prompt);
        Assert.Matches(CorrelationId, risk.CorrelationId);

        await _tq.Login.RequestAsync(new LoginRequestOptions { ExternalUsername = User, ParentCorrelationId = risk.CorrelationId, PasskeyCapable = true });
        JsonAssert.Equal(new { externalUsername = User, type = "LOGIN", parentCorrelationId = risk.CorrelationId, passkeyCapable = true }, await LastBodyAsync("/login/request"));
        var last = await LastRequestAsync();
        Assert.Equal(risk.CorrelationId, (string?)last["parentCorrelationId"]);
        Assert.True((bool)last["passkeyCapable"]!);

        await _tq.Login.RequestAsync(new LoginRequestOptions { ExternalUsername = User, ParentCorrelationId = "not-one-of-mine-0001" });
        last = await LastRequestAsync();
        Assert.Null(last["parentCorrelationId"]);
        Assert.False((bool)last["passkeyCapable"]!);
        Assert.False(((JsonObject)(await LastBodyAsync("/login/request"))!).ContainsKey("passkeyCapable"));

        // Another user's check does not link this user's push.
        await _api.LinkAsync("bob@acme.com");
        var bobs = await _tq.Risk.CheckAsync(new RiskCheckOptions { ExternalUsername = "bob@acme.com" });
        await _tq.Login.RequestAsync(new LoginRequestOptions { ExternalUsername = User, ParentCorrelationId = bobs.CorrelationId });
        Assert.Null((await LastRequestAsync())["parentCorrelationId"]);

        // A correlation id in a shape Touchque never takes back is dropped.
        Assert.Null(RiskResource.ParseCheck(JsonNode.Parse("""{"prompt":true,"correlationId":"bad id"}""")).CorrelationId);
    }

    [Fact]
    public async Task RiskLevelIsOnTheAnswerAndOnTheStatus()
    {
        await _api.OptsAsync(new { riskLevel = "high" });
        var sent = await _tq.Login.RequestAsync(new LoginRequestOptions { ExternalUsername = User });
        Assert.Equal(RiskLevel.High, sent.RiskLevel);
        Assert.Equal(RiskLevel.High, (await _tq.Login.StatusAsync(sent.RequestId)).RiskLevel);
    }

    [Fact]
    public async Task NoVerdictRefusesThePushRetryablyAndTheSilentCheckAsks()
    {
        await _api.OptsAsync(new { riskUnavailable = true });
        var e = await Assert.ThrowsAsync<TouchqueRiskUnavailableException>(() => _tq.Login.RequestAsync(new LoginRequestOptions { ExternalUsername = User }));
        Assert.Equal(503, e.Status);
        Assert.Equal(TouchqueErrorCodes.RiskUnavailable, e.Code);
        Assert.Equal(30, e.RetryAfter);
        Assert.Equal("REF-USE", e.CaseCode);
        Assert.True(e.Retryable);
        Assert.IsNotAssignableFrom<TouchqueFeatureException>((object)e);

        var risk = await _tq.Risk.CheckAsync(new RiskCheckOptions { ExternalUsername = User });
        Assert.True(risk.Prompt);
        Assert.Equal("checks_incomplete", risk.Reasons[0].Code);
        Assert.NotNull(risk.CorrelationId);
    }

    [Fact]
    public async Task AnActionsRefusalIsBlockedWithReasonAction()
    {
        await _api.OptsAsync(new { actionDeny = true });
        var e = await Assert.ThrowsAsync<TouchqueApiException>(() => _tq.Login.RequestAsync(new LoginRequestOptions { ExternalUsername = User }));
        Assert.False(e.Retryable);
        Assert.Equal(403, e.Status);
        Assert.Equal(TouchqueErrorCodes.Blocked, e.Code);
        Assert.Equal("action", e.Reason);
        Assert.Equal("REF-USE", e.CaseCode);
    }

    [Fact]
    public async Task TheOfflineQrAndCodeCarryThePagesEvidenceAndAnswerTheDecision()
    {
        var ch = await _tq.Offline.ChallengeAsync(new OfflineChallengeOptions
        {
            ExternalUsername = User, Type = "SEND_MONEY", Details = new LoginDetail[] { ("Amount", "5") }, RequireNumberMatch = true,
            DeviceRiskRequestId = "", ClientSignals = "cs1", DeviceRisk = "REPORT",
            SecurityChanges = new SecurityChanges { Password = new DateTimeOffset(2026, 11, 20, 8, 0, 0, TimeSpan.Zero) },
            Context = new Dictionary<string, object?> { ["plan"] = "pro" }, PasskeyCapable = true,
        });
        JsonAssert.Equal(JsonNode.Parse("""
            {"externalUsername":"jane@acme.com","type":"SEND_MONEY","details":[{"label":"Amount","value":"5"}],"requireNumberMatch":true,
             "deviceRiskRequestId":"","clientSignals":"cs1","deviceRisk":"REPORT","securityChanges":{"password":"2026-11-20T08:00:00.000Z"},
             "context":{"plan":"pro"},"passkeyCapable":true}
            """), await LastBodyAsync("/offline/challenge"));
        Assert.Equal("QRC-2QX", ch.CaseCode);
        Assert.Equal(RiskLevel.Low, ch.RiskLevel);
        Assert.Equal("critical_action", ch.Reasons![0].Code);

        var ok = await _tq.Offline.VerifyTotpAsync(new OfflineTotpVerifyOptions { ExternalUsername = User, Code = "123456", UserAgent = "UA", DeviceRiskRequestId = LongId });
        JsonAssert.Equal(new { externalUsername = User, code = "123456", type = "LOGIN", userAgent = "UA", deviceRiskRequestId = LongId[..64] },
            await LastBodyAsync("/offline/totp/verify"));
        Assert.True(ok.Approved);
        Assert.Equal("TTP-2QX", ok.CaseCode);
        Assert.Equal(RiskLevel.Low, ok.RiskLevel);

        // The positional form sends what it did before.
        await _tq.Offline.VerifyTotpAsync(User, "123456", clientIp: "203.0.113.7");
        JsonAssert.Equal(new { externalUsername = User, code = "123456", type = "LOGIN", clientIp = "203.0.113.7" }, await LastBodyAsync("/offline/totp/verify"));
    }

    [Fact]
    public async Task TheCodesRefusalsNameWhatRefusedItInBlockedByAsTheApiAnswers()
    {
        await _api.OptsAsync(new { passkeyRequired = "risk" });
        var res = await _tq.Offline.VerifyTotpAsync(new OfflineTotpVerifyOptions { ExternalUsername = User, Code = "123456", PasskeyCapable = true });
        Assert.Equal((TouchqueErrorCodes.PasskeyRequired, "risk"), (res.Reason, res.Detail));

        var m = typeof(OfflineResource).GetMethod("NotApprovedAsResult", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        Task<OfflineVerifyResult> Refuse(string body) => (Task<OfflineVerifyResult>)m.Invoke(null, new object[]
        {
            new Func<Task<OfflineVerifyResult>>(() => throw new TouchqueApiException(403, JsonNode.Parse(body)!.AsObject())),
        })!;
        res = await Refuse("{\"approved\":false,\"reason\":\"blocked\",\"blockedBy\":\"geo_policy\"}");
        Assert.Equal((false, TouchqueErrorCodes.Blocked, "geo_policy"), (res.Approved, res.Reason, res.Detail));
        // The risk engine's own refusal names nothing.
        res = await Refuse("{\"approved\":false,\"reason\":\"blocked\"}");
        Assert.Equal((TouchqueErrorCodes.Blocked, (string?)null), (res.Reason, res.Detail));
    }

    [Fact]
    public async Task TheOfflineRefusalsNameWhatAskedAndNoVerdictIsAnException()
    {
        var code = new OfflineTotpVerifyOptions { ExternalUsername = User, Code = "123456" };
        var qr = new OfflineChallengeOptions { ExternalUsername = User };

        await _api.OptsAsync(new { passkeyRequired = "action" });
        var res = await _tq.Offline.VerifyTotpAsync(code);
        Assert.Equal((false, TouchqueErrorCodes.PasskeyRequired, "action", "REF-USE"), (res.Approved, res.Reason, res.Detail, res.CaseCode));
        var e = await Assert.ThrowsAsync<TouchqueApiException>(() => _tq.Offline.ChallengeAsync(qr));
        Assert.Equal((403, TouchqueErrorCodes.PasskeyRequired, "action"), (e.Status, e.Code, e.Reason));

        await _api.OptsAsync(new { passkeyRequired = (string?)null, phoneNotAttested = true });
        res = await _tq.Offline.VerifyTotpAsync(code);
        Assert.Equal((TouchqueErrorCodes.PhoneNotAttested, (string?)null), (res.Reason, res.Detail));
        Assert.Equal(TouchqueErrorCodes.PhoneNotAttested, (await Assert.ThrowsAsync<TouchqueApiException>(() => _tq.Offline.ChallengeAsync(qr))).Code);

        await _api.OptsAsync(new { phoneNotAttested = (bool?)null, actionDeny = true });
        res = await _tq.Offline.VerifyTotpAsync(code);
        Assert.Equal((TouchqueErrorCodes.Blocked, "action"), (res.Reason, res.Detail));

        await _api.OptsAsync(new { actionDeny = (bool?)null, riskUnavailable = true });
        await Assert.ThrowsAsync<TouchqueRiskUnavailableException>(() => _tq.Offline.VerifyTotpAsync(code));
        var u = await Assert.ThrowsAsync<TouchqueRiskUnavailableException>(() => _tq.Offline.ChallengeAsync(qr));
        Assert.Equal((30, "REF-USE"), (u.RetryAfter, u.CaseCode));
    }

    [Fact]
    public async Task APasskeySignInSendsTheEvidenceAndAStepUpNamesItsCorrelationIdForThePush()
    {
        var credentialId = (string)(await _api.PostAsync("/__test/passkey", new { user = User }))!["credentialId"]!;
        var response = new JsonObject { ["id"] = credentialId };
        var first = await _tq.WebAuthn.PrimaryOptionsAsync(User);
        var signedIn = await _tq.WebAuthn.PrimaryVerifyAsync(new WebAuthnPrimaryVerifyOptions
        {
            AttemptId = first.AttemptId, Response = response, ClientIp = "203.0.113.7", UserAgent = "UA", DeviceRiskRequestId = "dre_x", ClientSignals = "cs1",
        });
        JsonAssert.Equal(new
        {
            attemptId = first.AttemptId, response = new { id = credentialId }, clientIp = "203.0.113.7", userAgent = "UA", deviceRiskRequestId = "dre_x", clientSignals = "cs1",
        }, await LastBodyAsync("/webauthn/authenticate/primary/verify"));
        Assert.True(signedIn.Success);
        Assert.Equal((User, RiskLevel.Low, "PKY-2QX", (string?)null), (signedIn.ExternalUsername, signedIn.RiskLevel, signedIn.CaseCode, signedIn.CorrelationId));
        Assert.Equal("CONFIRMED", (await _tq.Login.StatusAsync(signedIn.RequestId!)).Status);

        await _api.OptsAsync(new { passkeyStepUp = true });
        var autofill = await _tq.WebAuthn.PrimaryOptionsAsync();
        var stepUp = await _tq.WebAuthn.PrimaryVerifyAsync(autofill.AttemptId, response);
        Assert.True(stepUp.RequiresStepUp);
        Assert.False(stepUp.Success);
        Assert.Equal(RiskLevel.Medium, stepUp.RiskLevel);
        Assert.Matches(CorrelationId, stepUp.CorrelationId);
        Assert.Equal("number_match_requested", stepUp.Reasons![0].Code);
        await _tq.Login.RequestAsync(new LoginRequestOptions { ExternalUsername = stepUp.ExternalUsername!, ParentCorrelationId = stepUp.CorrelationId });
        Assert.Equal(stepUp.CorrelationId, (string?)(await LastRequestAsync())["parentCorrelationId"]);
    }

    [Fact]
    public async Task RecoveryStartSendsTheResetPagesEvidenceAndRefusesLikeASignIn()
    {
        await _api.LinkAsync("v1@acme.com");
        await _api.LinkAsync("v2@acme.com");
        var started = await _tq.Recovery.StartAsync(new StartRecoveryOptions
        {
            ExternalUsername = User, FallbackVouchers = new[] { "v1@acme.com", "v2@acme.com" }, DeviceRiskRequestId = "",
            Context = new Dictionary<string, object?> { ["ticket"] = "T-1" },
        });
        JsonAssert.Equal(new
        {
            externalUsername = User, fallbackVouchers = new[] { "v1@acme.com", "v2@acme.com" }, deviceRiskRequestId = "", context = new { ticket = "T-1" },
        }, await LastBodyAsync("/recovery/start"));
        Assert.Equal(("RCV-2QX", RiskLevel.Low, "AWAITING_DEVICE"), (started.CaseCode, started.RiskLevel, started.Status));

        await _api.OptsAsync(new { riskUnavailable = true });
        await Assert.ThrowsAsync<TouchqueRiskUnavailableException>(() => _tq.Recovery.StartAsync(new StartRecoveryOptions { ExternalUsername = User }));
        await _api.OptsAsync(new { riskUnavailable = (bool?)null, actionDeny = true });
        var e = await Assert.ThrowsAsync<TouchqueApiException>(() => _tq.Recovery.StartAsync(new StartRecoveryOptions { ExternalUsername = User }));
        Assert.Equal((TouchqueErrorCodes.Blocked, "action"), (e.Code, e.Reason));
    }
}
