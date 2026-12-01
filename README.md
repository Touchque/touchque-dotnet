# Touchque for .NET

The official .NET server SDK for [Touchque](https://touchque.com): push approvals with number
matching, passkeys, silent sign-ins, offline codes, verified webhooks, Touchque Actions, AI agent
approvals, Touchque Login (hosted sign-in and the Management API) and the server side of the
Mobile SDK.

| Package | What it is |
| --- | --- |
| `Touchque` | The client. .NET 8+, async throughout, nullable annotations, `HttpClient` / `IHttpClientFactory` friendly. |
| `Touchque.AspNetCore` | `AddTouchque()`, `RequireTouchque()` on endpoints and `[RequireTouchque]` on controllers, the relay endpoints `@touchque/web` needs, verified webhooks, Touchque Login sign-in endpoints and a bearer handler. |

📘 Full docs: **[support.touchque.com](https://support.touchque.com)**

## Install

```bash
dotnet add package Touchque.AspNetCore   # ASP.NET Core (brings Touchque)
dotnet add package Touchque              # anything else: workers, consoles, Azure Functions
```

The packages, assemblies and namespaces are `Touchque` and `Touchque.AspNetCore` (`using Touchque;`, `using Touchque.AspNetCore;`). Coming from 4.x, where the namespaces were spelled with a capital Q: see the 5.0.0 entry in the [CHANGELOG](CHANGELOG.md).

## Setup

Get an API key and secret from your [Touchque dashboard](https://dashboard.touchque.com):

```bash
export TQ_API_KEY=tq_auth_your_key
export TQ_API_SECRET=your_api_secret
```

The secret signs every request: it belongs on your server only, never in a browser or an app.

```csharp
builder.Services.AddTouchque();                       // from the environment
builder.Services.AddTouchque(o => o.ApiKey = "…");    // or from your own configuration
```

Outside ASP.NET Core:

```csharp
var tq = new TouchqueClient();                                            // TQ_API_KEY / TQ_API_SECRET
var tq = new TouchqueClient(new TouchqueOptions { ApiKey = "…", ApiSecret = "…" });
```

`TouchqueClient` is thread-safe: create one and reuse it.

## Quick start (ASP.NET Core)

One line per protected endpoint:

```csharp
app.MapPost("/transfer", (Transfer t, HttpContext http) =>
    {
        var approval = http.GetTouchqueApproval()!;   // only reached once the user approved
        return Results.Ok();
    })
    .RequireAuthorization()
    .RequireTouchque("SEND_MONEY", o => o.Details = c =>
        [("Amount", c.Argument<Transfer>()!.Amount), ("To", c.Argument<Transfer>()!.To)]);
```

Controllers:

```csharp
[HttpPost("/payouts")]
[RequireTouchque("PAYOUT")]
public IActionResult Create() => Ok(HttpContext.GetTouchqueApproval());
// details, a login user or silent sign-ins for it:
builder.Services.Configure<TouchqueGuardOptions>("PAYOUT", o => o.Details = c => …);
```

Until the user approves on their phone the endpoint answers
**`202 {"touchque": step, "token": "..."}`**. Your page shows `step` in its own design (the
matching number, or a QR code the first time the user links the app) and sends the same request
again with header `X-Touchque-Token: <token>`; [`@touchque/web`](https://www.npmjs.com/package/@touchque/web)
does this loop for you. Once approved the endpoint runs **once**. Refusals answer 403 (rejected,
blocked), 408 (expired), 423 (frozen) or 429 (rate limited) with `Retry-After`. Every refusal
also carries `X-Touchque-State: <state>`, and `X-Touchque-Reason: <reason>` when the step has
one. A page on another origin must expose them (`Access-Control-Expose-Headers`).

The approving user is the signed-in user's `email` claim, else `sub`, else the name. For your
login endpoint (nobody is signed in yet) set `o.User = c => …` to whoever just passed your
password check. `o.Enroll = false` never shows a first-time QR: a user with no phone gets 202
with reason `enrollment_off`.

**The end user's address.** The risk checks (Tor, location, impossible travel) and the location
shown on the phone use `HttpContext.Connection.RemoteIpAddress`. Behind a load balancer add
`app.UseForwardedHeaders()` with your proxy as a known proxy, so it is the address your proxy saw.

### Refusals in your app's error shape (`ErrorBody`)

By default, 403, 408, 423 and 429 refusals answer `{"touchque": step, "token": "..."}`, and 401,
500 and 503 answer `{"touchque": step, "error": {"code": ..., "message": ...}}`. To keep your
app's own error shape, set `ErrorBody`:

```csharp
app.MapPost("/transfer", …)
    .RequireTouchque("SEND_MONEY", o => o.ErrorBody = r => new { message = r.Message, code = r.Code });
// 403 {"message":"The approval was rejected.","code":"rejected","touchque":{"state":"rejected",...}}

// Controllers: one action with Configure<TouchqueGuardOptions>("PAYOUT", …), every action with
builder.Services.ConfigureAll<TouchqueGuardOptions>(o => o.ErrorBody = r => new { message = r.Message, code = r.Code });
```

- It is called for every answer with status 400 or more (401, 403, 408, 423, 429, 500, 503),
  never for a 202 step or on approval.
- `r.Status`; `r.Code`: the guard's `error.code`, else the step's `reason`, else its `state`;
  `r.Message`: the guard's message, else a sentence for the state ("The approval was rejected.",
  "The approval expired. Try again.", "Too many rejected approvals. Try again later.", "Too many
  attempts. Try again later.", "The approval was refused."); `r.Touchque`: the step.
- What it returns is written with your app's JSON options: MVC's (`AddJsonOptions`) for a
  controller, the minimal APIs' (`ConfigureHttpJsonOptions`) for an endpoint. When that gives a
  JSON object (an anonymous object, a record, a dictionary, a `JsonObject`), it is sent with
  `touchque` set to the step, and no other spelling of that key is kept (the SDK's key wins, so
  `@touchque/web` still sees the state). No `token` is added. Anything else (a string, a number,
  an array, null) is sent as it is.
- The status and headers stay the same: JSON, `Cache-Control: no-store`, `Retry-After`,
  `X-Touchque-State`, `X-Touchque-Reason`. The callback gets a copy of the step.
- If it throws, or returns what the serializer cannot write, the default body is sent and
  `[Touchque] errorBody failed: <message>` is logged.

### Without an API key

`AddTouchque()` builds the client on the first guarded request, so the app starts without
`TQ_API_KEY` / `TQ_API_SECRET`. Until they are set, a guarded endpoint never runs. It answers 401
`unauthenticated` without a signed-in user, otherwise 500 with `Cache-Control: no-store`:

```json
{"touchque":{"state":"blocked","reason":"misconfigured"},"error":{"code":"misconfigured","message":"Two-factor approval is not configured correctly."}}
```

It is a 500 and not a 503 because it is a setup mistake to fix, not an outage to retry.
`@touchque/web` shows "Approvals are not set up correctly on this site." The SDK logs it once
through `TouchqueOptions.Logger` (or `Debug`): `[Touchque] TQ_API_KEY and TQ_API_SECRET are not set: routes guarded by Touchque answer 500 misconfigured.`
`MapTouchqueRelay` still needs the keys when the app starts, and the webhook endpoint when a
delivery arrives. A guard inside your own handler answers the same with `Guard.WithoutClient(input)`
(see below).

## Action types

`"SEND_MONEY"` above is an action type: one kind of approval, with the title the phone shows and
whether it is critical. Define each one once, in the dashboard (**Developers → Action types**)
or from code:

```csharp
await tq.ActionTypes.DefineAsync("SEND_MONEY", name: "Send money", critical: true, category: "transfer");
```

`category` groups the type's statistics: one of `ActionTypesResource.Categories` (`sign_in`, `payment`,
`transfer`, `account`, `security`, `data_access`, `admin`, `other`; stored lower-case). Left out (null) it
keeps what the dashboard has, `""` clears it, and any other value is a `TouchqueApiException` (400
`invalid_request`, `Body["field"]` `category`). `ListAsync` returns it as `ActionTypeInfo.Category` (null when unset).

The guard refuses what is not ready. A name that is not defined is a setup error
(`TouchqueConfigException`, "Unknown action …"): the guard answers 500 with `reason: "misconfigured"`. A type
turned off in the dashboard answers 403 with `reason: "action_disabled"`, which stops that kind of
approval at once, without a deploy.

## The three primitives (any framework)

```csharp
var step = await tq.StartAsync("SEND_MONEY", new StartOptions { User = "jane@acme.com", Details = [("Amount", "250 EUR")] });
// step.State: waiting (show step.Number) | enroll (show step.Enroll.QrCodeDataUrl) | passkey_required | blocked | frozen | rate_limited
var now = await tq.CheckAsync(step.RequestId!);
var approval = await tq.CompleteAsync(step.RequestId!, new CompleteExpectations
{
    User = "jane@acme.com", Action = "SEND_MONEY", Details = [("Amount", "250 EUR")],
});   // uses the approval once, and only for this user, action and amount
```

## Guard inside your handler

`Guard.RunAsync` is the whole two-phase contract of `RequireTouchque` as one call, for any
framework (minimal APIs, controllers, Azure Functions). Use it when your own checks must come
first. `r.ToResult()` turns its answer into the status, headers and JSON body that
`RequireTouchque`, `[RequireTouchque]` and `MapTouchqueRelay` send (they share the code):

```csharp
app.MapPost("/transfer", async (Transfer t, HttpContext http) =>
{
    var user = http.User.TouchqueUser();
    // 1. Your own checks first (ownership, balance): a request you refuse anyway never reaches the phone.
    if (!await accounts.CanSendAsync(user, t.Amount)) return Results.Conflict(new { error = "insufficient_funds" });

    var h = http.Request.Headers;
    var input = new GuardInput
    {
        User = user, Action = "SEND_MONEY", Details = [("Amount", t.Amount), ("To", t.To)],
        Ip = http.TouchqueClientIp(), UserAgent = h.UserAgent,
        Token = h[Guard.TokenHeader], Offline = h[Guard.OfflineHeader] == "1",
        Code = h[Guard.CodeHeader], CodeType = h[Guard.CodeTypeHeader],
    };
    GuardResult r;
    try
    {
        // The client AddTouchque registers, resolved per request: built on the first one, never at startup.
        r = await Guard.RunAsync(http.RequestServices.GetRequiredService<TouchqueClient>(), input, http.RequestAborted);
    }
    catch (TouchqueConfigException)
    {
        r = Guard.WithoutClient(input);   // no TQ_API_KEY / TQ_API_SECRET yet: 500 misconfigured (401 without a user)
    }
    // 2. A step (202) or a refusal: its status, headers (Cache-Control, Retry-After, X-Touchque-*) and JSON body.
    if (r.Approved is null) return r.ToResult();
    // 3. Approved: run the action once. The approval is used up.
    return Results.Ok(await payments.SendAsync(t));
});
```

- The client: resolve it per request from `http.RequestServices` and answer
  `Guard.WithoutClient(input)` while it cannot be built. That client reads `AddTouchque`'s options,
  then the environment. Do not take `TouchqueClient` as a handler parameter: it is resolved before
  your code runs, and without keys it throws `TouchqueConfigException` outside your `try`.
- Keys in the environment only (no options in `AddTouchque`, or no `AddTouchque`): pass `null`.
  `Guard.RunAsync(null, input)` uses `Guard.DefaultClient()`, built from `TQ_API_KEY`,
  `TQ_API_SECRET` and `TQ_API_URL` on the first request and kept (a failed build is tried again on
  the next one). It never reads `AddTouchque`'s options. While it cannot be built, the answer is
  401 `unauthenticated` without a user, else 500 `misconfigured`, and
  `Guard.IsStatusPoll(null, input)` is false.
- That null-client path logs nothing: the SDK's logger belongs to a client, and it is silent by
  default. To fail fast, call `Guard.DefaultClient()` at startup: it throws
  `TouchqueConfigException`, naming the problem. To give the path a logger, set a client built with
  one: `Guard.SetDefaultClient(new TouchqueClient(new TouchqueOptions { Logger = logger }))`.
  `Guard.SetDefaultClient(null)` forgets it, and the next call builds one from the environment again.
- Tests: `RequireTouchque()`, `[RequireTouchque]`, `MapTouchqueWebhook` and the handler above take
  the `TouchqueClient` that `AddTouchque` registers from `RequestServices` on each request, and
  `MapTouchqueRelay` takes it once, when it maps its routes; none of them uses the client
  `Guard.SetDefaultClient` sets. An integration test replaces that registration with
  `ConfigureTestServices`: the `TouchqueClient` singleton (`AddSingleton`, not `TryAddSingleton`,
  which keeps the registered client), or test keys in `Configure<TouchqueOptions>` with a fake API
  as `BaseUrl` or a fake handler on the named HttpClient `Touchque`
  (`TouchqueServiceCollectionExtensions.HttpClientName`):
  `factory.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton(new TouchqueClient(new TouchqueOptions { ApiKey = "tq_test", ApiSecret = "test", BaseUrl = fakeApiUrl }))))`.
- Run it after your own checks (ownership, balance), with the details the phone shows, built on
  your server.
- Not approved: return `r.ToResult(errorBody)`, or `await r.WriteAsync(http, errorBody)` where you
  write the response yourself. Its headers are `Cache-Control: no-store`, `Retry-After` on 423 and
  429, and on a refusal `X-Touchque-State` and `X-Touchque-Reason`. `errorBody` is your shape for
  refusals, with the [`ErrorBody`](#refusals-in-your-apps-error-shape-errorbody) rules: written
  with your app's JSON options (MVC's in a controller action), and a failure is logged through
  `TouchqueOptions.Logger`.
- Approved (`r.Approved` is set): run the action once. A replay of the same token is refused.
- 202 `{"touchque": step, "token": "..."}`: the page shows the step and sends the same request
  again with `X-Touchque-Token: <token>`, every ~1.5 s (`touchqueFetch` from `@touchque/web` does
  this). The token is bound to the user, action, details and `ReferenceId`.
- Waiting polls (`waiting`, `passkey_required`) carry the request's `expiresAt` on every answer,
  not only the first, so a page can stop by time on the latest one. It is the live expiry from
  Touchque's status answer: a Vishing Shield escalation to a passkey extends it to 180 s.
- While the first-time QR is up, polls answer `{state: "enroll", expiresAt}` without `enroll`:
  keep showing the QR you have. About 15 s before it expires, a new QR comes with
  `enroll.qrCodeDataUrl`, together with new recovery codes; the old QR and the old codes stop
  working. Pages on @touchque/web need 2.1.0.
- `Enroll = false` never shows a first-time QR: a user with no phone gets 202
  `{"state": "enroll", "reason": "enrollment_off"}`. `@touchque/web` 2.2.0 stops polling there and
  says no phone is linked yet.
- A 202 state other than `waiting` or `enroll` (`passkey_required`, `offline`, an `enroll` with a
  reason) needs `@touchque/web`, or your own UI following this contract.
- `Guard.IsStatusPoll(tq, input)` is true for a poll that only reads a state (a push on its way,
  or a first-time QR with more than 15 s left), so your own rate limit can let it through. If it
  does, charge what such a poll may still start in `BeforeStart = async () => …`: the guard calls
  it once, right before a first-time QR poll starts a push (the phone got linked) or a new QR, and
  answers your result instead when you return one. `MapTouchqueRelay` does this, so every start
  is counted.
- `GuardRefusal.From(r)` gives a refusal's status, code and message for your own error body.

## Waiting in one call

```csharp
var result = await tq.Login.VerifyAsync(new LoginRequestOptions
{
    ExternalUsername = "jane@acme.com",
    Type = "LOGIN",
    ClientIp = ip, UserAgent = userAgent,
    // Number matching: show the number now; the phone asks for it.
    OnChallenge = c => { if (c.ChallengeCode is { } n) Notify($"Pick {n} on your phone"); return Task.CompletedTask; },
});
```

`VerifyAsync` throws `TouchqueRejectedException`, `TouchqueTimeoutException` or
`TouchquePasskeyRequiredException` (`Reason` `policy`: approve with a passkey; `step_up`: the user
tapped Approve during a call and the request now waits for a passkey).

## Relay endpoints for `@touchque/web`

```csharp
app.MapTouchqueRelay("/touchque", new RelayOptions<HttpContext>
{
    GetUserId = http => http.User.TouchqueUser(),
    // The user who already passed your password step. Binds /login and the offline routes to them.
    GetLoginUser = http => http.Session.GetString("password_verified_user"),
    OnAuthenticated = async (http, response, info) => await SignInAsync(http, info.ExternalUsername),
    SilentSignIn = new(),   // a known browser with nothing new skips the push
});
```

Routes: `POST /login`, `/enroll/start`, `GET /enroll/status`, `/offline/challenge|verify|totp`,
`/passkey/authenticate/options|verify`, `/passkey/login/options|verify`,
`/passkey/register/options|verify`, `GET /passkey/credentials`, `DELETE /passkey/credentials/{id}`.
Pre-auth routes are rate limited (20 per IP, 5 per username a minute; `RateLimit = new() { Store = … }`
for Redis across instances). The offline routes stay off until `GetLoginUser` is set, and so does
the first-time QR on `/login`: without `GetLoginUser`, a user with no phone gets 202
`{"state": "enroll", "reason": "enrollment_off"}`. Adding a passkey for a user with a linked phone
waits for the phone first.

## Linking the phone (first-time QR)

Before it links, the Touchque app shows where the QR was asked for: the IP address with its city
and country, the browser and the system, so someone tricked into scanning an attacker's QR sees
the attacker's place and device. Touchque records this from the request that asked for the QR,
never in the QR itself. `RequireTouchque`, `MapTouchqueRelay` and `Guard.RunAsync` send the
browser's IP and User-Agent for you, the ones their login requests carry (`tq.StartAsync` sends
`StartOptions.Ip` and `UserAgent`). When you call `GenerateSecretAsync` yourself, pass them from the
request as you do for a login; `ValidateSecretAsync` returns what Touchque recorded as `SetupContext`.

```csharp
var qr = await tq.Auth.GenerateSecretAsync(userId, http.TouchqueClientIp(), http.Request.Headers.UserAgent);
// show qr.QrCodeDataUrl. The secret the phone scanned, checked:
var check = await tq.Auth.ValidateSecretAsync(secret);
// check.SetupContext?.Ip, .Location?.City, .Device?.Browser, .RequestedAt, .FarFromPhone: each may be null
```

## Webhooks

```csharp
app.MapTouchqueWebhook("/webhooks/touchque", async (JsonObject e, HttpContext http) =>
{
    if ((string?)e["event"] == WebhookResource.EventApprovalRevoked) await EndSessionAsync((string)e["requestId"]!);
});
```

The signature (your API secret over the canonical JSON), the signed timestamp (5 minutes) and the
`jti` (replays answered 200 without calling you again) are checked first. The in-process replay
cache is registered by `AddTouchque()`; with several instances register your own
`IWebhookReplayCache` (Redis `SET NX EX`). Anywhere else: `tq.Webhook.VerifyAsync(rawBody, signatureHeader, 300, cache)`.

## Silent sign-ins

```csharp
var risk = await tq.Risk.CheckAsync(new RiskCheckOptions { ExternalUsername = user, BrowserProof = Request.Headers["X-Touchque-Browser"], ClientIp = ip });
if (!risk.Prompt) SignIn(user);   // a known browser, nothing new: no push
```

Fails closed: only an answer of exactly `prompt: false` skips the phone. `tq.Risk.BrowsersAsync()`
lists a user's known browsers, `ForgetBrowsersAsync()` forgets them (after a password reset). Pass
the check's `CorrelationId` as `ParentCorrelationId` on the push that follows (see below).

## Risk level, Device risk and one sign-in across calls

**`RiskLevel` instead of a score.** Approvals and decisions say how risky Touchque's risk engine
found them in one word (the `RiskLevel` constants): `low` (allowed without number matching),
`medium` (number matching for a signal that is not a blind spot), `high` (a hard signal),
`critical` (the engine refused it), `unknown` (the only friction is a blind spot, such as no usable
address) or `unavailable` (no verdict). It is on `LoginRequestResult`, `LoginStatus`,
`WebAuthnPrimaryResult`, `OfflineChallenge`, `OfflineVerifyResult` and the `RecoveryCase` that
`Recovery.StartAsync` returns, and in the login-result webhooks (`riskLevel`). `RiskScore`, where
an answer still has it, is a capped sum of the risk flags' weights, not a probability: compare
`RiskLevel`. Older servers leave it null.

**The page's Device risk identification.** With the Device risk tag on the page, the form carries
`touchque_request_id`, or the request the `X-Touchque-Device` header. Pass it as it came as
`DeviceRiskRequestId` of `LoginRequestOptions`, `RiskCheckOptions`, `OfflineChallengeOptions`,
`OfflineTotpVerifyOptions`, `WebAuthnPrimaryVerifyOptions` and `StartRecoveryOptions`: it is sent
whenever it is not null, `""` included (the page should have carried one and did not:
`device_identification_missing`, measured only), and cut to 64 characters. Leave it null on pages
without the tag. The offline QR and code, passkey sign-in and recovery also take `ClientSignals`,
`DeviceRisk`, `SecurityChanges` and `Context`, as `LoginRequestOptions` does, so your workspace's
access rules and Actions see the same evidence on every channel; `WebAuthnPrimaryVerifyOptions` and
`OfflineTotpVerifyOptions` also send the end user's `ClientIp` and `UserAgent`.

**One sign-in across calls.** `RiskCheckResult.CorrelationId` is the check's id, and
`WebAuthnPrimaryResult.CorrelationId` is set when it asks for a step-up. Pass it as
`ParentCorrelationId` on the `Login.RequestAsync` that follows for the same user, within 10
minutes: Touchque's risk engine then reads them as one sign-in (any other value is ignored). Set
`PasskeyCapable` when your page can run a passkey ceremony for the request: when the risk check
asks for a phishing-resistant approval and the user has a passkey, the request then waits for the
passkey (`RequiresPasskey`) instead of a push. `OfflineChallengeOptions` and
`OfflineTotpVerifyOptions` take it too: with it, such a QR or code is refused with
`passkey_required` so your page asks for the passkey.

```csharp
var device = form["touchque_request_id"].FirstOrDefault() ?? headers["X-Touchque-Device"].FirstOrDefault();
var passed = await tq.WebAuthn.PrimaryVerifyAsync(new WebAuthnPrimaryVerifyOptions
{
    AttemptId = attemptId, Response = response, ClientIp = ip, UserAgent = userAgent, DeviceRiskRequestId = device,
});
if (passed.RequiresStepUp)
{
    var sent = await tq.Login.RequestAsync(new LoginRequestOptions
    {
        ExternalUsername = passed.ExternalUsername!, ClientIp = ip, DeviceRiskRequestId = device,
        ParentCorrelationId = passed.CorrelationId, PasskeyCapable = true,
    });
    // sent.RiskLevel, sent.CaseCode: "medium", "K7P-2QX"
}
```

**The adapters do it for you.** The relay (`RelayHandler`, `MapTouchqueRelay`) forwards the page's
identification by itself: the JSON body's `touchque_request_id` (`Guard.DeviceRiskField`) first, then
the `X-Touchque-Device` header (`Guard.DeviceHeader`, sent by `@touchque/web`). `RequireTouchque`
reads a form post's field (only when the request has form content; the form is kept, so your
endpoint still reads it), then the header; a JSON body is never read there. A new attempt sends it
on the push and on the silent check (polls send nothing), and the push after a silent check is
linked to it. The relay says it can run the passkey step (`passkeyCapable`); set `PasskeyCapable`
on `TouchqueGuardOptions` when your page runs it (`@touchque/web` with the relay mounted). Passkey
sign-in forwards the identification, the address and the browser; the offline routes need none
(Touchque links the push the QR follows). `RelayOptions` and `TouchqueGuardOptions` take
`DeviceRisk` (your own source; one that returns null forwards nothing) and `DeviceRiskRequired`
(your pages always carry the tag: a request without the identification is sent as `""`, measured
only). Calling `Guard.RunAsync` yourself: set `GuardInput.DeviceRisk` and `PasskeyCapable`;
`StartOptions` takes `DeviceRiskRequestId`, `ParentCorrelationId` and `PasskeyCapable`.

```csharp
app.MapPost("/transfer", (Transfer t) => Results.Ok()).RequireTouchque("SEND_MONEY", o =>
{
    o.DeviceRisk = c => c.Argument<Transfer>()?.TouchqueRequestId; // your own source: the JSON body's field
    o.DeviceRiskRequired = true; // these pages always carry the tag: a missing identification is sent as ""
    o.PasskeyCapable = true;     // the page runs @touchque/web's passkey step (relay mounted)
});
```

**When the risk check cannot answer.** Your workspace decides (App user policy, "When the risk
check cannot answer"): ask with number matching (the default), refuse critical actions, or refuse.
A refusal throws `TouchqueRiskUnavailableException` (a `TouchqueApiException`, 503
`risk_unavailable`): `Retryable` is true, try again after its `RetryAfter` seconds (30 when the API
names none), and show its `CaseCode` if it keeps happening. The silent check never refuses: it
asks.

## Passkeys, offline codes, recovery, help desk

- `tq.WebAuthn`: registration, second factor and passwordless sign-in options/verify, list and delete passkeys.
- `tq.Offline`: QR challenge and typed codes with the phone offline; `TotpVerifiersAsync(usernames, scope, ...)` +
  `OfflineResource.MatchTotpVerifier` check the scope's outage codes while Touchque is unreachable
  (`scope` is an `OfflineOutageScope { Id, Name }`: an organization or your own outage server; the
  phone shows its code under the normal one, and the normal time-based code is never in the list).
  For a terminal or a small screen, `ChallengeAsync(new OfflineChallengeOptions { ..., QrFormat = "compact",
  IncludeQrTerminal = true })` returns a smaller QR (`Qr` starts with `TQ3:`, same challenge and same 7-character
  code) and `QrTerminal`, the QR drawn with Unicode half blocks, ready to print; the answer's `QrFormat` says
  which format `Qr` is. The compact QR carries no location block, so put what the phone should show in `Details`.
- `tq.Recovery` (Never Locked Out): vouchers, `StartAsync` (show `BindUri` as a QR), `StatusAsync`, `VetoAsync`.
- `tq.Assist` (help desk): `OpenAsync`, `VerifyAsync` (a 2-digit code the agent reads to the person), `SpendAsync`, `UnfreezeAsync`, `EndAsync`.
- `ApprovalProof.Verify(proof, options)`: the phone's own signature over what it showed ("what you see is what you sign").

## Offline sign-in packs (a device with no network)

For your own device that must sign a person in for days without reaching Touchque (a laptop, a kiosk, a
field tablet): your server asks for "the next N offline sign-ins" of that person on that device, and the
device keeps them. Per slot it gets only a salt, a slow digest (PBKDF2-SHA256) and a QR sealed for the
person's phone: nothing on the device can produce a code. Requires the workspace policies
`offlineSignEnabled` and `offlineDevicePacksEnabled`.

```csharp
// Your server, right after a sign-in the person approved on the phone at that device itself:
var pack = await tq.Offline.IssueDevicePackAsync(new OfflineDevicePackOptions
{
    ExternalUsername = "jane@acme.com",
    Scope = new OfflineDeviceScope { Id = "pc-0f1e2d3c4b5a6978", Name = "LAPTOP-JANE" }, // one id per device install
    Account = @"ACME\jane",                                                              // shown on the phone
    Count = 10, ValidDays = 14,                                                          // the defaults
});
// Send the pack to the device. Offline, it shows the lowest unused slot's QR (slot.Qr, or
// slot.QrTerminal in a terminal); the person scans it with the Touchque app, approves and types
// the 10-character code (XXXXX-XXXXX):
if (OfflineResource.VerifyDeviceCode(pack.Kdf, slot, typed))
{
    // signed in: drop this slot and every lower one, keep new OfflineDeviceUse(slot.Index, now) to report
}

// Back online:
await tq.Offline.ReportDevicePackUseAsync(pack.Scope.Id, "jane@acme.com", used);
// A lost, stolen or reinstalled device:
await tq.Offline.RevokeDeviceScopeAsync(pack.Scope.Id, reason: "lost");
```

- Issue a pack only after a sign-in the person approved on the phone **at that device itself**, never for a
  remote session.
- Show the QR of the **lowest unused slot** and accept a code only for that slot; then drop it and every
  lower one.
- Lock after **5 wrong codes in 15 minutes**, refuse when the device's **clock went back** (keep the latest
  time you have seen), and drop a pack's slots at its own `ValidUntil` (their QRs carry it: a newer pack does not
  extend older slots).
- Report the slots used when the device is back online, and **revoke a lost device**; a reinstalled device
  gets a new scope id. `OfflineResource.NormalizeDeviceCode` and `FormatDeviceCode` ignore case, spaces and
  dashes.

## Touchque Actions

```csharp
await tq.Actions.DeployAsync("night-alert", new DeployActionOptions
{
    Trigger = "approval.decided",
    Template = ActionTemplateRef.Of("alert", new { channel = "slack", when = new { countries = new[] { "TR" } } }),
});
var replay = await tq.Actions.DryRunAsync(new DryRunActionOptions { Trigger = "login.request", Code = code, Limit = 500 });
```

Plus `TestAsync`, `RollbackAsync`, `LogsAsync`, `MetricsAsync`, `TemplatesAsync`, `Secrets`. Action code is JavaScript run by Touchque in a sandbox, whatever language your server is in. Action types: `tq.ActionTypes.DefineAsync("SEND_MONEY", "Send money", critical: true)`.

## AI agents

Your server registers agents (public key only) and checks their approvals; the agent signs in with its own key:

```csharp
var keys = AgentKeys.Generate();                       // where the agent runs; ES256 or "EdDSA"
var agent = await tq.Agents.CreateAsync(new CreateAgentOptions { Name = "Invoice bot", AllowedTypes = ["PAY_INVOICE"], PublicKey = keys.PublicJwk });

// The agent (TQ_AGENT_ID, TQ_AGENT_KEY): private_key_jwt + DPoP, never your API key.
using var bot = new TouchqueAgent();
var approved = await bot.RequireApprovalAsync("ayse@acme.com", "PAY_INVOICE", new[] { payment },
    onChallenge: s => Say($"Type {s.ChallengeCode} on your phone"));

// Your server, right before it pays:
var used = await tq.Agents.RedeemApprovalAsync(approved.ApprovalToken!, new ApprovalExpectation { User = "ayse@acme.com", AuthorizationDetails = payment });
```

Also: mandates (`RequestMandateAsync`), the token vault (`tq.Agents.Vault`, `bot.GetConnectionTokenAsync`),
policies, blocks, the kill switch, offline token checks (`VerifyApprovalTokenAsync`).
`TouchqueOrgAgent` is an organization's agent on Touchque SSO (DPoP tokens for one app, token
exchange, CIBA, the token vault, shared accounts; GitHub Actions and Kubernetes tokens instead of
a stored key). `McpAuth` protects an MCP server whose authorization server is Touchque SSO
(`app.MapTouchqueMcpMetadata(auth)`, `.RequireTouchqueMcp(auth)`).

### Cross App Access (ID-JAG) and A2A agent cards

An organization's identity provider (Touchque SSO) can let one of its apps reach another service for a member with no consent screen (Cross App Access, ID-JAG, an open IETF draft): the app trades the member's ID token for an ID-JAG, then the ID-JAG for an access token at the other service. If you run an authorization server, the verifier checks an ID-JAG (issuer, single audience, your client, expiry, `typ`) and uses it once. Before your agent trusts another agent's A2A card, check its signatures (A2A 1.0 §8.4: JWS over the RFC 8785 canonical card); keys named by `jku` are only fetched from the card's own host or hosts you trust.

```csharp
var jag = await CrossAppAccess.RequestIdJagAsync(new() { Issuer = "https://sso.touchque.com", ClientId = clientId,
    ClientSecret = secret, IdToken = idToken, Audience = "https://auth.files.example" });
var tokens = await CrossAppAccess.RedeemIdJagAsync(new() { TokenEndpoint = "https://auth.files.example/token", ClientId = "acme",
    ClientSecret = filesSecret, Assertion = jag.Assertion });

// Your own authorization server (jwt-bearer grant). Build the verifier once and keep it: its
// used-once jti store and key cache live in the instance.
var verifier = new IdJagVerifier(new() { Issuer = "https://sso.touchque.com", Audience = "https://auth.files.example" });
// Then, for each token request:
var claims = await verifier.VerifyAsync(form["assertion"]!, authenticatedClientId);

await AgentCard.VerifyAsync(cardJson, new() { CardUrl = "https://agent.example/.well-known/agent-card.json" });
```

`RequestIdJagAsync` and `RedeemIdJagAsync` throw `TouchqueIdJagException`. Only a 2xx answer that is a JSON object is a success: another 2xx is `invalid_response` with its `Status` (from `RequestIdJagAsync` also a JSON object that is not an ID-JAG, without a `Status`). Any other status, a redirect too (none is followed), gives that `Status` and the answer's JSON `error` as `Error` when it is an RFC 6749 error code (printable ASCII or space, no `"` or `\`, at most 128 characters), else `server_error`; `WWW-Authenticate` never sets it. A token endpoint that cannot be reached or read (refused, reset, no answer within 10 s, an answer HttpClient refuses, such as one with more than 256 KB of headers) throws `temporarily_unavailable` without a `Status`, with HttpClient's exception as `InnerException`. A cancellation you ask for with the `CancellationToken` still throws `OperationCanceledException`.

**DPoP (optional, RFC 9449).** `CrossAppAccess.CreateIdJagDpopKey()` makes a P-256 key (`IdJagDpopKey`; keep it in this process, dispose it when done). Set it as `DpopKey` on both calls: each sends a fresh proof, and the identity provider binds the ID-JAG to the key (`cnf.jkt` = `dpopKey.Thumbprint`). The grant's `DpopBound` is true when the ID-JAG came back bound, false when the identity provider ignored the proof, null without a key. A token endpoint that asks for a nonce (RFC 9449 section 8: 400 or 401 `use_dpop_nonce` with a `DPoP-Nonce` header) gets the same request once more, with a new proof that carries it, once per call and only for a valid nonce (printable ASCII except space, `"` and `\`, the same value if the header repeats). Every `TouchqueIdJagException` the two calls throw carries in `DpopNonce` the latest valid nonce the server sent during the call, in any answer, a 2xx too (null when there was none).

When the access token comes back DPoP-bound (`token_type` `DPoP`), each call to the resource carries `Authorization: DPoP <token>` and `DPoP: <proof>`, a proof for that call's method and URL with the token (`IdJagDpopProof(dpopKey, url, method, accessToken)` adds its hash, `ath`). HttpClient sends the URL in System.Uri's form (`%7E` as `~`, `|` as `%7C`, `.` and `..` segments resolved), so make the proof from the exact URI the request sends, `call.RequestUri!.AbsoluteUri` (the `AbsoluteUri` of the `Uri` object you send), and its method, `call.Method.Method`: then `htu` and `htm` match what the server sees. The proof's `htu` is the URL as System.Uri parses it (an absolute http or https URL, else `TouchqueConfigException`) with the scheme and host lowercased, the default port dropped, `/` for an empty path, the path kept as given (percent-escapes included; only `\`, `.` and `..` segments, and characters a path cannot hold, such as a space, change) and no query or fragment. Its `htm` is the method without leading and trailing ASCII whitespace (space, tab, CR, LF, VT, FF), `POST` when that leaves nothing, uppercased; a method with anything but RFC 9110 token characters (a NUL or U+00A0 too) throws `TouchqueConfigException`. A resource server that wants a nonce answers 401 `WWW-Authenticate: DPoP error="use_dpop_nonce"` with a `DPoP-Nonce` header: send the call again with a new proof that carries it (`IdJagDpopProof(dpopKey, url, method, accessToken, nonce)`).

An authorization server of another company that accepts Touchque ID-JAGs must verify the DPoP proof itself (`typ`, the signature with the `jwk` in it, `htm`, `htu`, `iat`, each `jti` once) and check `cnf.jkt`, refusing a bound ID-JAG unless the proof key's thumbprint matches it; this SDK's verifier does the `cnf.jkt` part when given the proof key's thumbprint. Verify the proof, and any nonce your server requires, before you call the verifier: the verifier uses up the ID-JAG's `jti`, so a request you refuse after it (for its proof, or with `use_dpop_nonce`) could not be sent again with that ID-JAG. `VerifyAsync(assertion, clientId, dpopJkt)` checks it before the ID-JAG is used up (`AgentKeys.Thumbprint(jwk)` gives it for a P-256 or Ed25519 key) and sets `CnfJkt` on the claims (null for an unbound ID-JAG, which still passes); the two-argument call refuses bound ID-JAGs.

```csharp
using var dpopKey = CrossAppAccess.CreateIdJagDpopKey();
var bound = await CrossAppAccess.RequestIdJagAsync(new() { Issuer = "https://sso.touchque.com", ClientId = clientId,
    ClientSecret = secret, IdToken = idToken, Audience = "https://auth.files.example", DpopKey = dpopKey });   // bound.DpopBound
var boundTokens = await CrossAppAccess.RedeemIdJagAsync(new() { TokenEndpoint = "https://auth.files.example/token", ClientId = "acme",
    ClientSecret = filesSecret, Assertion = bound.Assertion, DpopKey = dpopKey });

// A call with the DPoP-bound access token: a proof for the exact URI and method it sends, with the token.
var accessToken = (string)boundTokens["access_token"]!;
using var call = new HttpRequestMessage(HttpMethod.Get, "https://api.files.example/v1/files");
call.Headers.Authorization = new AuthenticationHeaderValue("DPoP", accessToken);
call.Headers.Add("DPoP", CrossAppAccess.IdJagDpopProof(dpopKey, call.RequestUri!.AbsoluteUri, call.Method.Method, accessToken));

// Your authorization server, once the request's DPoP proof and the nonce you require, if any, check out (proofJwk: the jwk in its header):
var boundClaims = await verifier.VerifyAsync(form["assertion"]!, authenticatedClientId, AgentKeys.Thumbprint(proofJwk));   // boundClaims.CnfJkt
```

## Shared Signals (security events from Touchque SSO)

When something happens to an organization member's account after sign-in, Touchque SSO sends a Security Event Token (OpenID Shared Signals Framework 1.0, RFC 8417) to the receivers its admin adds (Organization > Continuous access): CAEP `session-revoked`, `credential-change`, `device-compliance-change`; RISC `account-disabled`, `credential-compromise`. Your app ends the person's sessions or asks them to sign in again. `SecurityEventVerifier` checks the signature (RS256, with the keys named by the issuer's `/.well-known/ssf-configuration`, or `JwksUri` / pinned `Jwks`), `typ`, the issuer, your audience and that the SET carries exactly one event; `Txn` is the case code of Touchque's decision.

```csharp
var verifier = new SecurityEventVerifier(new() { Issuer = "https://sso.touchque.com", Audience = "https://app.example.com" });

// Push delivery (RFC 8935): the SET is the request body (application/secevent+jwt).
app.MapPost("/ssf", async (HttpRequest req) =>
{
    try
    {
        var ev = await verifier.VerifyAsync(await new StreamReader(req.Body).ReadToEndAsync());
        if (ev.Name == "session-revoked") await EndSessionsAsync((string?)ev.Subject["email"]);
        return Results.StatusCode(202);
    }
    catch (TouchqueSecurityEventException e)
    {
        return Results.Json(new { err = e.Error, description = e.Message }, statusCode: e.Error == "temporarily_unavailable" ? 503 : 400);
    }
});

// Poll delivery (RFC 8936): acknowledge the jtis you handled, read the SETs that wait.
var (sets, moreAvailable) = await SecurityEvents.PollAsync(new() { Url = pollUrl, Token = streamToken, Ack = handled });
foreach (var (jti, set) in sets) await HandleAsync(await verifier.VerifyAsync(set));
```

A refused SET throws `TouchqueSecurityEventException`; `Error` is the RFC 8935 code to answer with (`invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience`), or `temporarily_unavailable` when the issuer's keys could not be read (answer 503: the transmitter tries again). A SET does not expire: keep the jtis you handled and skip a repeat. `SecurityEvents.Types` maps the short names to the event type URIs.

## Touchque Login (hosted sign-in)

```csharp
builder.Services.AddTouchqueLogin(o =>
{
    o.Domain = "acme.login.touchque.com";
    o.ClientId = "…";
    o.ClientSecret = "…";
    o.Scope = "openid profile email offline_access";
});
app.UseAuthentication();
app.UseAuthorization();
app.MapTouchqueLogin();                                  // GET /login, /callback, /logout
app.MapGet("/account", (ClaimsPrincipal u) => u.FindFirstValue("email")).RequireAuthorization();
```

The session is ASP.NET Core's cookie authentication; tokens are kept in it
(`HttpContext.GetTokenAsync("access_token")`) and refreshed before they expire. Your API checks
Touchque Login access tokens with a bearer scheme:

```csharp
builder.Services.AddAuthentication().AddTouchqueBearer(o =>
{
    o.Domain = "acme.login.touchque.com";
    o.Audience = "https://api.acme.com";
    o.RequiredScopes = ["read:orders"];
});
```

`HostedLogin` is the OpenID Connect client underneath (PKCE, ID token checks, refresh, token
exchange, CIBA, the token vault, client credentials, logout); `login.MyAccount(accessToken)` is
the customer's own account API (profile, sign-in methods, sessions, apps, data export, deletion).
The Management API is `tq.Identity` (users, roles, organizations, apps, connections, custom domains,
imports and exports, attack protection, email and SMS providers, the passkey domain, the user store). Its
refusals are `TouchqueApiException` with the API's code in `Error` and the field in `Body["field"]`.

### Custom domains

```csharp
var domain = await tq.Identity.CustomDomains.CreateAsync(new { domain = "login.acme.com" });   // records: what to add in DNS
domain = await tq.Identity.CustomDomains.VerifyAsync((string)domain["id"]!);                   // checks its DNS now
var overview = await tq.Identity.CustomDomains.OverviewAsync();                                 // Domains, VerifiedDomains, SlugPasskeys
```

A domain on one your organization verified (Organization → Domains: `login.acme.com` on `acme.com`)
is verified when it is added and needs only its CNAME; another needs the TXT record of `records` too.
Touchque checks a new domain by itself every 5 minutes for 72 hours (`autoCheckUntil`), `VerifyAsync`
checks it now, and `dns` is what its DNS said at the last check. `ListAsync()` answers the domains;
`OverviewAsync()` (alias: `tq.Identity.GetCustomDomainsAsync()`) also your organization's
`VerifiedDomains` (null when they could not be read) and `SlugPasskeys`. The API has no read by id:
`GetAsync(id)` finds the domain in the list, and throws `TouchqueApiException` 404 `not_found` when it
is not there.

### Passkey domain

A passkey belongs for good to the domain it was made for, its relying party ID: by default the host
it was made on, so one made on `acme.login.touchque.com` or `login.acme.com` works only there. With
a passkey domain, passkeys made on it or on a host under it belong to it, and keep working when
sign-in moves to another host under it.

```csharp
await tq.Identity.SetPasskeyDomainAsync("acme.com");   // null: each host its own again
```

Only a proved domain is taken: one of your verified custom domains, or a domain above one of them
that your organization verified (Organization → Domains: `acme.com` for `login.acme.com`). Set it
before customers make passkeys: a change that would leave theirs behind is refused with 409
`passkeys_exist` (their number in `Body["count"]`). Other refusals: 409 `not_your_domain`, 409
`organization_unavailable` (your organization's domains could not be read: try again) and 400
`invalid_request` (field `passkeyDomain`) for a value that is not a domain; before Touchque Login is
set up for the workspace, 400 `invalid_request` with field `slug`. The answer is the tenant, with
`passkeyDomain`. `SlugPasskeys` of `CustomDomains.OverviewAsync()` counts customer passkeys made on
`{slug}.login.touchque.com`, which stay with that name and do not work on a custom domain. This is
for customers' passkeys on the hosted pages; `tq.WebAuthn` passkeys use the passkey domain set in
the dashboard (Developers → App user policy).

### Moving customers in from your own user database

Customers keep the password they have with you. While one has no account here yet, Touchque asks
your endpoint; once it confirms the password, the account is made here with it (Argon2id) and your
database is not asked about that customer again.

```csharp
await tq.Identity.SetUserStoreAsync("https://api.acme.com/touchque/user-store", enabled: true);
var ping = await tq.Identity.TestUserStoreAsync();     // { ok, error, ms }: a failed ping is an answer, not an exception
var store = await tq.Identity.GetUserStoreAsync();     // url, enabled, active, movedIn, lastCall, paused, updatedAt
await tq.Identity.RemoveUserStoreAsync();              // stops asking; accounts already moved in stay
```

`SetUserStoreAsync` sends only the arguments that are not null (the endpoint set stays; `enabled`
stays as it is, on for a new one). The endpoint must be a public https address. It is asked only
while it is enabled and passwords are on (`active`): turning it on with passwords off is refused
with 409 `passwords_off`, and turning passwords off (`signInMethods.password: false`) while it is on
with 409 `user_store_on`. `TestUserStoreAsync(url)` pings another address before you set it (null or
`""`: the endpoint set). `RemoveUserStoreAsync` succeeds when none is set too; 404 `not_enabled`
means Touchque Login is not set up.

Touchque signs its requests to your endpoint like its webhooks, so `MapTouchqueWebhook` checks the
signature, the timestamp and the `jti` (elsewhere: `tq.Webhook.VerifyAsync(rawBody, signatureHeader)`).
The signature is checked over the body as received; in the payload an unpaired surrogate (which
JSON.stringify writes as `\ud800`) is U+FFFD, so a password reads and encodes as UTF-8:

```csharp
app.MapTouchqueWebhook("/touchque/user-store", async (JsonObject e, HttpContext http) =>
{
    var email = (string?)e["email"];
    var customer = (string?)e["event"] switch
    {
        "user_store.verify_password" => await customers.CheckPasswordAsync(email!, (string?)e["password"]),   // null: unknown or wrong
        "user_store.get_user" => await customers.FindAsync(email!),
        _ => null,                                                                                         // user_store.ping
    };
    return Results.Json(new { user = customer is null ? null : new { id = customer.Id, email, emailVerified = customer.EmailVerified, name = customer.Name } });
});
```

- `user_store.verify_password` { email, password }: a password sign-in of an address with no account here yet.
- `user_store.get_user` { email }: a password reset, an email code or a sign-up with such an address
  (the account is made without a password; the reset or the code proves the inbox).
- `user_store.ping`: `TestUserStoreAsync`.

Each also carries `tenant`, `timestamp` and `jti`. Answer 200 `{ "user": { … } }` or
`{ "user": null }` within 5 seconds, the same for an unknown address and a wrong password (404
counts as null). `id` (your id for the customer, kept as its `externalId`) and `email` (the address
asked about) are required; `emailVerified`, `name`, `givenName`, `familyName`, `nickname`, `picture`
(https), `locale`, `phone`, `userMetadata` and `appMetadata` are taken too. Another status, a
redirect, a body that is not JSON, a user without `id` or with another `email`, or no answer in 5
seconds counts as unavailable: a password sign-in is then not refused as a wrong password, and 5 in
a row pause asking for a minute (`paused`).

## Mobile SDK (your own app approves)

```csharp
var e = await tq.Mobile.CreateEnrollmentAsync(userId);   // the app spends e.EnrollmentToken
var push = MobileResource.PushFromWebhook(webhookEvent);  // a MOBILE_PUSH webhook → APNs payload / FCM data
```

Or give Touchque your APNs key / FCM service account (`UpdateSettingsAsync`) and it pushes for you.

## Pairing a browser by QR code

Your page shows a QR code, the person scans it with the Touchque app, and the phone that scanned is the one asked to approve, with number matching. Your page sends the thumbprint of its browser key (`@touchque/web` `browserKey.thumbprint()`); the nonce in the QR never leaves your server (Touchque keeps its hash).

```csharp
var p = await tq.QrPairings.CreateAsync(new CreateQrPairingOptions { KeyThumbprint = thumb, ClientIp = ip, UserAgent = userAgent });
// show p.Uri (touchque://pair-browser?...) as a QR code; poll:
var now = await tq.QrPairings.GetAsync(p.PairingId);   // waiting -> scanned -> confirmed
if (now.State == "confirmed")
    await tq.Login.RequestAsync(new LoginRequestOptions { ExternalUsername = now.ExternalUsername!, QrPairing = p.PairingId });
// or: await tq.QrPairings.RefuseAsync(p.PairingId, new RefuseQrPairingOptions { Reason = "device_not_approved", Message = "Ask IT to approve this computer." });
```

`get` says `scanned` / `confirmed` once a phone holding one of your users' accounts read it (with `proximity`: same network, same country), `reported` when the person said someone told them to scan it (their 2FA freezes). `refuse` tells the phone why your own checks said no.

## A code typed back on the phone

When a sign-in needs a code another service sent the person (a text message, WhatsApp, e-mail), ask them to type it on the phone instead. The phone encrypts it to a one-time key you made for this request: Touchque only ever holds the ciphertext. Such a request lives 5 minutes.

```csharp
var key = CodeReply.NewKey();   // keep key.PrivateKey for this request
var sent = await tq.Login.RequestAsync(new LoginRequestOptions { ExternalUsername = user, Reply = new LoginReplyRequest(key.PublicKey, "sms", "+**********26") });
var status = await tq.Login.StatusAsync(sent.RequestId);   // once CONFIRMED
var code = status.Reply is { } r ? CodeReply.Open(key.PrivateKey, sent.RequestId, r.Ct) : null;
```

## Safe Guard (Safe transactions approved on the phone)

TouchqueSafeGuard is a transaction guard for a Safe: a transaction runs only with approvals signed by the P-256 keys on its approvers' phones. You send the raw transaction; the phone decodes it itself, shows its own rows and signs what it computed with a key only its biometrics unlock. Delegatecalls, changes to the Safe and proxy upgrades are governance: scheduled, time-locked and vetoable. A phone without that key yet gets `409 crypto_key_missing`.

```csharp
var tx = new SafeGuardTx
{
    ChainId = "1", Safe = safe, Guard = guard,
    Tx = new SafeTxCall { To = to, Value = "0", Data = data, Operation = 0, Nonce = "42" },
    Config = new SafeGuardConfig { Threshold = 2, GovThreshold = 3, GovDelay = 172800, ExitDelay = 259200 },
    BatchTargets = [multiSendCallOnly],
    ApproverIndex = 0,   // this approver's index in the guard
};
var sent = await tq.SafeGuard.RequestAsync(new SafeGuardRequestOptions { ExternalUsername = "treasurer@acme.com", Type = "safe_payment", SafeTx = tx });
var done = await tq.SafeGuard.WaitForApprovalAsync(sent.RequestId);   // 5 minutes at most
var approval = done.SafeTx!.Approval!;

// Check it yourself: your own transaction, the approver's key from the guard on chain, the purpose you act on.
var purpose = done.SafeTx.Purpose;   // "approve" runs the transaction, "schedule" only starts a governance change's waiting time
var check = SafeApproval.Verify(tx, approval, approverKey, new VerifySafeApprovalOptions { Purpose = purpose, ApproverIndex = 0 });
if (!check.Valid) throw new InvalidOperationException($"approval refused: {check.Reason}");
var payload = purpose == "approve"
    ? SafeApproval.WithApprovals(ownerSignatures, [approval])                  // execTransaction(…, signatures)
    : SafeApproval.ScheduleCall(safe, check.GovernanceHash, [approval]);      // a call to the guard; runs after govDelay
```

`SafeApproval.Verify` makes the guard's check off chain, so a co-signer or your own server never has to trust Touchque: it computes the Safe transaction hash (EIP-712) and the governance hash from the raw fields, rebuilds the 149-byte message the phone signed and checks the P-256 signature. It refuses a high `s`, an approval that expired or is valid for more than a day, another approver index, and, when you pass `Rows` or `DisplayDigest` from your own decoding, rows the phone did not show. Without `Purpose` it checks only an ordinary approval (`approve`): an approval to schedule a governance change covers no Safe nonce or gas fields, so it is accepted only when you pass `Purpose = "schedule"`. `Reason` is `approval_malformed`, `public_key_invalid`, `approver_index_mismatch`, `approval_expired`, `rows_differ`, `high_s` or `signature_invalid`. `SafeApproval.SafeTxHash`, `GovernanceHash`, `Message` and `DisplayDigest` are public too.

## Errors, case codes and retries

| Exception | When |
| --- | --- |
| `TouchqueApiException` | Touchque answered with an error: `Status`, `Code` (`device_not_linked`, `already_used`…), `Reason`, `CaseCode`, `RetryAfter`, `Retryable`, `Body` |
| `TouchqueRiskUnavailableException` | a `TouchqueApiException`: 503 `risk_unavailable`, the risk check could not answer and your workspace refuses then; `Retryable` true, `RetryAfter` (30 when the API names none) |
| `TouchqueNetworkException` | the request never reached Touchque (safe to retry) |
| `TouchqueRejectedException`, `TouchqueTimeoutException`, `TouchquePasskeyRequiredException` | `VerifyAsync` outcomes |
| `TouchqueWebhookSignatureException`, `TouchqueWebhookReplayException` | webhooks |
| `TouchqueApprovalException`, `TouchqueApprovalMismatchException` | agent approvals |
| `TouchqueConfigException` | a missing key, an unknown action type, a wrong argument |

A feature your organization cannot use here throws a `TouchqueFeatureException` (still a `TouchqueApiException`, status 403) with `Feature` (`device_risk`, `ai_agents`…) and `FeatureReason`: `TouchqueFeatureNotInPlanException`, `TouchqueFeatureReadOnlyException` or `TouchqueFeatureOffException` — not in its plan (an owner or admin adds it in the Touchque dashboard), being turned off (reads work for 14 days, changes are refused) or switched off on this Touchque deployment.

Refusals to branch on are the `TouchqueErrorCodes` constants (`Code`; `Reason` says by what):
`risk_unavailable` (503, above), `phone_not_attested` (403: your workspace accepts only an attested
phone here), `passkey_required` (403, reason `action`: one of your Touchque Actions, or `risk`: the
risk check), `blocked` (403, reason `action`, `risk`, `geo_policy`, `access_policy`…) and
`requested_by_not_allowed` (400: a platform-only field this SDK never sends). `Offline.VerifyAsync`
and `VerifyTotpAsync` return the 403 ones as an `OfflineVerifyResult` with `Approved` false, the code
as `Reason`, what lay behind it as `Detail` and the refusal's `CaseCode`, except `risk_unavailable`,
which throws.

**"Why?" case codes.** Refusals and pushes carry a 6-character case code (`K7P-2QX`): show it
("Tell your support team: K7P-2QX"); your team opens the whole decision by it in the dashboard.

**Retries.** Every request is signed with a one-time nonce, so the SDK never replays one and you
should not add a retry handler to the `Touchque` HttpClient. Retry `TouchqueNetworkException` at
the call site; on 429 / 423 wait `RetryAfter` seconds. The client never follows redirects and
refuses plain `http://` except for localhost.

**HttpClient.** `AddTouchque()` registers the named client `Touchque` (no redirects, connections
recycled every 5 minutes) and returns its `IHttpClientBuilder` for logging or a proxy. Outside
DI pass your own: `new TouchqueClient(options, httpClient)`.

## Logging

The SDK writes nothing to the console on its own. To see its own problems (a misconfigured guard or missing keys behind one, a failed `ErrorBody` or `OnChallenge`, a relay without `GetLoginUser`), set `TouchqueOptions.Logger` to an `ILogger` (`loggerFactory.CreateLogger("Touchque")`), or `Debug = true` for `Console.Error`. Lines carry an error's type and message, never the request.

## Development

```bash
dotnet test        # needs Node.js: the tests run against testing/fake-touchque-api.mjs and fixtures/
dotnet pack -c Release
```

## License

MIT
