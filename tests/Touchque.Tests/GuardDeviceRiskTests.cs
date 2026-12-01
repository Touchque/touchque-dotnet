using System.Text.Json.Nodes;
using Touchque.Relay;
using Xunit;

namespace Touchque.Tests;

/// <summary>
/// The adapters forward the page's Device risk identification by themselves (the body's
/// touchque_request_id first, then X-Touchque-Device), link the silent check to the push that
/// follows and say passkeyCapable; read back from the shared fake API's records. Same cases as the
/// Node, Go and PHP adapters' tests.
/// </summary>
[Collection("fake-api")]
public class GuardDeviceRiskTests : IAsyncLifetime
{
    private const string User = "jane@acme.com";
    private readonly FakeApi _api;

    public GuardDeviceRiskTests(FakeApi api) => _api = api;

    public async Task InitializeAsync()
    {
        await _api.ResetAsync();
        await _api.LinkAsync(User);
    }

    public Task DisposeAsync() => Task.CompletedTask;

    /// <summary>A relay request for User: body field (null: none), then header name/value pairs.</summary>
    private static RelayRequest<string> Request(string path, string? field, params string[] headers)
    {
        var h = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < headers.Length; i += 2) h[headers[i]] = headers[i + 1];
        var body = new JsonObject();
        if (field is not null) body[Guard.DeviceRiskField] = field;
        return new RelayRequest<string>
        {
            Method = "POST", Path = path, Body = body, Ip = "203.0.113.7", UserAgent = "Mozilla/5.0", Native = User,
            Header = n => h.TryGetValue(n, out var v) ? v : null,
        };
    }

    private RelayHandler<string> Relay(Func<RelayOptions<string>, RelayOptions<string>>? more = null)
    {
        var o = new RelayOptions<string> { GetUserId = u => u, GetLoginUser = u => u, RateLimit = null };
        return new RelayHandler<string>(_api.Client(), more is null ? o : more(o));
    }

    private async Task<List<JsonObject>> BodiesAsync(string path) =>
        (await _api.CallsAsync()).Where(c => (string?)c!["path"] == path).Select(c => (JsonObject)c!["body"]!).ToList();

    private static string? DeviceOf(JsonObject body) => body.TryGetPropertyValue("deviceRiskRequestId", out var v) ? (string?)v : null;

    [Fact]
    public async Task RiskUnavailableIs503UnavailableWithRetryAfterAndCaseCode()
    {
        await _api.OptsAsync(new { riskUnavailable = true });
        var res = (await Relay().HandleAsync(Request("/login", null)))!;
        Assert.Equal(503, res.Status);
        Assert.Contains(res.Headers, h => h.Key == "Retry-After" && h.Value == "30");
        var step = res.Body["touchque"]!;
        Assert.Equal("blocked", (string?)step["state"]);
        Assert.Equal("unavailable", (string?)step["reason"]);
        Assert.Equal(30, (int?)step["retryAfter"]);
        Assert.Equal("REF-USE", (string?)step["caseCode"]);
    }

    [Fact]
    public async Task TheRelayForwardsTheHeaderAndTheBodyFieldTheBodyFirstAndPollsSendNothing()
    {
        var relay = Relay();
        await relay.HandleAsync(Request("/login", null, Guard.DeviceHeader, "hdr-1"));
        await relay.HandleAsync(Request("/login", "body-1", Guard.DeviceHeader, "hdr-2"));
        await relay.HandleAsync(Request("/login", "", Guard.DeviceHeader, "hdr-3"));
        var first = (await relay.HandleAsync(Request("/login", null)))!;
        // A poll starts nothing and sends nothing.
        var poll = (await relay.HandleAsync(Request("/login", "body-2", Guard.TokenHeader, (string)first.Body["token"]!)))!;
        Assert.Equal(202, poll.Status);

        var pushes = await BodiesAsync("/login/request");
        Assert.Equal(4, pushes.Count);
        Assert.Equal(new[] { "hdr-1", "body-1", "hdr-3" }, pushes.Take(3).Select(DeviceOf));
        Assert.False(pushes[3].ContainsKey("deviceRiskRequestId"), "a page without the tag sends nothing");
        // The relay runs the passkey step through its /passkey/login routes.
        Assert.All(pushes, p => Assert.True((bool?)p["passkeyCapable"] == true, p.ToJsonString()));
        Assert.Empty(await BodiesAsync("/risk/check"));
    }

    [Fact]
    public async Task DeviceRiskRequiredYourOwnSourceAnEmptyHeaderAndTheCutTo64()
    {
        await Relay(o => o with { DeviceRiskRequired = true }).HandleAsync(Request("/login", null));
        await Relay(o => o with { DeviceRisk = _ => null }).HandleAsync(Request("/login", "body-1", Guard.DeviceHeader, "hdr-1"));
        await Relay(o => o with { DeviceRisk = u => "own-" + u }).HandleAsync(Request("/login", "body-1"));
        await Relay().HandleAsync(Request("/login", new string('a', 80)));
        await Relay().HandleAsync(Request("/login", null, Guard.DeviceHeader, ""));
        await Relay(o => o with { DeviceRisk = _ => null, DeviceRiskRequired = true }).HandleAsync(Request("/login", "body-1"));

        var pushes = await BodiesAsync("/login/request");
        Assert.Equal(6, pushes.Count);
        Assert.Equal("", DeviceOf(pushes[0])); // DeviceRiskRequired sends an absent identification as ''
        Assert.False(pushes[1].ContainsKey("deviceRiskRequestId"), "a source that returns null forwards nothing");
        Assert.Equal("own-" + User, DeviceOf(pushes[2]));
        Assert.Equal(new string('a', 64), DeviceOf(pushes[3]));
        Assert.Equal("", DeviceOf(pushes[4])); // an empty header is sent as it came
        Assert.Equal("", DeviceOf(pushes[5]));
    }

    [Fact]
    public async Task TheSilentCheckCarriesTheIdentificationAndThePushNamesTheCheck()
    {
        var relay = Relay(o => o with { SilentSignIn = new SilentSignInOptions() });
        var res = (await relay.HandleAsync(Request("/login", "body-1", Guard.BrowserHeader, "proof-1")))!;
        Assert.Equal(202, res.Status);
        Assert.Equal("body-1", (string?)(await _api.LastCheckAsync())!["deviceRiskRequestId"]);
        var push = (await BodiesAsync("/login/request"))[0];
        var parent = (string?)push["parentCorrelationId"];
        Assert.Equal("body-1", DeviceOf(push));
        Assert.False(string.IsNullOrEmpty(parent), "the push names the check");
        // The fake keeps only a check it answered for this user.
        var requests = (JsonArray)(await _api.GetAsync("/__test/requests"))!;
        Assert.Equal(parent, (string?)requests[^1]!["parentCorrelationId"]);
    }

    [Fact]
    public async Task WithoutASilentCheckThePushNamesNoParent()
    {
        await Relay().HandleAsync(Request("/login", "body-1", Guard.BrowserHeader, "proof-1"));
        Assert.False((await BodiesAsync("/login/request"))[0].ContainsKey("parentCorrelationId"));
    }

    [Fact]
    public async Task PasskeySignInForwardsTheIdentificationTheAddressAndTheBrowser()
    {
        string? seen = null;
        var http = new HttpClient(new StubHandler((_, body) =>
        {
            seen = body;
            return StubHandler.Json(200, new { success = true, externalUsername = User, requestId = "req_2" });
        }));
        var tq = new TouchqueClient(new TouchqueOptions { ApiKey = "tq_x", ApiSecret = "s", BaseUrl = "https://api.example" }, http);
        var relay = new RelayHandler<string>(tq, new RelayOptions<string> { GetUserId = u => u, RateLimit = null });
        var req = Request("/passkey/authenticate/verify", "body-1", Guard.DeviceHeader, "hdr-1");
        req.Body["attemptId"] = "att_1";
        req.Body["response"] = new JsonObject { ["id"] = "x" };
        var res = (await relay.HandleAsync(req))!;
        Assert.Equal(200, res.Status);
        var sent = JsonNode.Parse(seen!)!;
        Assert.Equal(("att_1", "body-1", "203.0.113.7", "Mozilla/5.0"),
            ((string?)sent["attemptId"], (string?)sent["deviceRiskRequestId"], (string?)sent["clientIp"], (string?)sent["userAgent"]));
    }

    [Fact]
    public async Task TheOfflineRoutesForwardNoIdentification()
    {
        await Relay().HandleAsync(Request("/offline/challenge", "body-1", Guard.DeviceHeader, "hdr-1"));
        var challenges = await BodiesAsync("/offline/challenge");
        Assert.Single(challenges);
        Assert.False(challenges[0].ContainsKey("deviceRiskRequestId"), "Touchque links the push's");
    }

    [Fact]
    public async Task TheGuardSendsWhatItIsGivenAndPasskeyCapableOnlyWhenTold()
    {
        var tq = _api.Client();
        var first = await Guard.RunAsync(tq, new GuardInput { User = User, Action = "LOGIN", DeviceRisk = "hdr-1" });
        Assert.Equal(202, first.Status);
        await Guard.RunAsync(tq, new GuardInput { User = User, Action = "LOGIN", PasskeyCapable = true });
        // A poll with the first token sends nothing.
        await Guard.RunAsync(tq, new GuardInput { User = User, Action = "LOGIN", Token = (string)first.Body!["token"]!, DeviceRisk = "hdr-2" });

        var pushes = await BodiesAsync("/login/request");
        Assert.Equal(2, pushes.Count);
        Assert.Equal("hdr-1", DeviceOf(pushes[0]));
        Assert.False(pushes[0].ContainsKey("passkeyCapable"));
        Assert.False(pushes[1].ContainsKey("deviceRiskRequestId"));
        Assert.True((bool?)pushes[1]["passkeyCapable"]);
    }

    [Fact]
    public async Task StartPassesTheIdentificationTheParentAndPasskeyCapableOn()
    {
        var tq = _api.Client();
        var parent = (await tq.Risk.CheckAsync(new RiskCheckOptions { ExternalUsername = User, BrowserProof = "proof-1" })).CorrelationId;
        Assert.NotNull(parent);
        var id = "dre_" + new string('x', 70);
        await tq.StartAsync("LOGIN", new StartOptions { User = User, DeviceRiskRequestId = id, ParentCorrelationId = parent, PasskeyCapable = true });
        var push = (await BodiesAsync("/login/request"))[0];
        Assert.Equal(id[..64], DeviceOf(push));
        Assert.Equal(parent, (string?)push["parentCorrelationId"]);
        Assert.True((bool?)push["passkeyCapable"]);

        await tq.StartAsync("LOGIN", new StartOptions { User = User });
        var plain = (await BodiesAsync("/login/request"))[1];
        Assert.False(plain.ContainsKey("deviceRiskRequestId") || plain.ContainsKey("parentCorrelationId") || plain.ContainsKey("passkeyCapable"), plain.ToJsonString());
    }

    [Fact]
    public void DeviceRiskInputPicksTheFieldThenTheHeader()
    {
        Assert.Equal("f", Guard.DeviceRiskInput(null, false, "f", "h"));
        Assert.Equal("h", Guard.DeviceRiskInput(null, false, "", "h"));
        Assert.Equal("", Guard.DeviceRiskInput(null, false, "", null));
        Assert.Null(Guard.DeviceRiskInput(null, false, null, null));
        Assert.Equal("", Guard.DeviceRiskInput(null, true, null, null));
        Assert.Null(Guard.DeviceRiskInput(() => null, false, null, "h"));
        Assert.Equal("own", Guard.DeviceRiskInput(() => "own", true, null, "h"));
    }
}
