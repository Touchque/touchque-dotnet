using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Touchque.Internal;

namespace Touchque;

/// <summary>Offline Sign: QR challenge and typed-code approvals that work with the phone offline.</summary>
public sealed class OfflineResource
{
    private const string CodeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private const int DeviceCodeLength = 10;
    private readonly TouchqueHttp _http;

    internal OfflineResource(TouchqueHttp http) => _http = http;

    /// <summary>
    /// Issues an offline QR challenge. With number matching the answer has
    /// <c>ChallengeCode</c>: print it under the QR; the phone offers it among two decoys.
    /// Details are REQUIRED for critical action types. Always pass
    /// <see cref="OfflineChallengeOptions.RequestId"/> when the QR follows a push: a
    /// phone-side rejection then kills the QR. For a terminal or a small screen set
    /// <see cref="OfflineChallengeOptions.QrFormat"/> to "compact" (a smaller <c>TQ3:</c> QR,
    /// same code) and <see cref="OfflineChallengeOptions.IncludeQrTerminal"/> to get
    /// <c>QrTerminal</c>, the QR drawn with Unicode half blocks.
    /// </summary>
    public Task<OfflineChallenge> ChallengeAsync(OfflineChallengeOptions options, CancellationToken ct = default)
    {
        var body = new JsonObject { ["externalUsername"] = options.ExternalUsername, ["type"] = string.IsNullOrEmpty(options.Type) ? "LOGIN" : options.Type };
        if (options.Details is not null) body["details"] = LoginRequestOptions.DetailsJson(options.Details);
        body.Put("clientIp", options.ClientIp).Put("userAgent", options.UserAgent).Put("ttlSeconds", options.TtlSeconds);
        if (!options.IncludeQrImage) body["includeQrImage"] = false;
        body.Put("requestId", options.RequestId);
        if (options.RequireNumberMatch) body["requireNumberMatch"] = true;
        body.Put("qrFormat", options.QrFormat);
        if (options.IncludeQrTerminal) body["includeQrTerminal"] = true;
        return _http.PostAsync<OfflineChallenge>("/offline/challenge", body, ct);
    }

    /// <summary>
    /// Verifies the 7-character code the phone shows. Never throws for a wrong,
    /// expired or used code: check <c>Approved</c>; <c>Reason</c> is invalid_code,
    /// locked, expired, used, unknown_challenge, request_rejected, too_many_failures or device_not_enrolled.
    /// </summary>
    public Task<OfflineVerifyResult> VerifyAsync(string challengeId, string code, CancellationToken ct = default) =>
        NotApprovedAsResult(() => _http.PostAsync<OfflineVerifyResult>("/offline/verify", new JsonObject { ["challengeId"] = challengeId, ["code"] = code }, ct));

    /// <summary>
    /// Verifies the rolling time-based code (no QR scan needed). Refused for critical
    /// action types. <paramref name="requestId"/>: the push this sign-in belongs to; a
    /// code is refused (request_rejected) once the phone rejected it.
    /// </summary>
    public Task<OfflineVerifyResult> VerifyTotpAsync(string externalUsername, string code, string type = "LOGIN", string? clientIp = null, string? requestId = null, CancellationToken ct = default)
    {
        var body = new JsonObject { ["externalUsername"] = externalUsername, ["code"] = code, ["type"] = type };
        body.Put("clientIp", clientIp).Put("requestId", requestId);
        return NotApprovedAsResult(() => _http.PostAsync<OfflineVerifyResult>("/offline/totp/verify", body, ct));
    }

    /// <summary>
    /// For checking typed codes while your server cannot reach Touchque (an outage): salted,
    /// slow digests of each user's next OUTAGE codes for one scope, never a key. Outage codes
    /// are not the normal time-based code: each scope (an organization, or your own outage
    /// server) has its own, the user's phone shows them under the normal code
    /// ("&lt;name&gt;: code for when Touchque can't be reached") once a call has named the scope
    /// for the user, and <see cref="VerifyTotpAsync"/> never accepts them. <paramref name="scope"/>
    /// is required. Up to 1,000 users and 24,000 user-steps a call; <paramref name="steps"/> 1-480
    /// (default 480, four hours). Check a code with <see cref="MatchTotpVerifier"/>. Requires the
    /// workspace policies offlineTotpEnabled and outageVerifiersEnabled. Fetch again every few
    /// minutes from the step you have: removed and frozen users fall out. A call without a scope is
    /// refused with 400 scope_required; quotas are per scope (429 scope_quota_exceeded) and per workspace.
    /// </summary>
    public Task<OfflineTotpVerifiers> TotpVerifiersAsync(IEnumerable<string> externalUsernames, OfflineOutageScope scope, long? fromStep = null, int? steps = null, CancellationToken ct = default)
    {
        var body = new JsonObject { ["externalUsernames"] = new JsonArray(externalUsernames.Select(u => (JsonNode)u).ToArray()) };
        body["scope"] = new JsonObject { ["id"] = scope.Id, ["name"] = scope.Name };
        body.Put("fromStep", fromStep).Put("steps", steps);
        return _http.PostAsync<OfflineTotpVerifiers>("/offline/totp/verifiers", body, ct);
    }

    /// <summary>
    /// Checks a typed code against one user's digests without calling Touchque: the
    /// step the code belongs to (the current one or one either side), or null.
    /// Accept each step once: remember the step you accepted and refuse codes for it or an older one.
    /// </summary>
    public static long? MatchTotpVerifier(OfflineTotpVerifiers verifiers, OfflineTotpVerifierUser user, string code, DateTimeOffset? at = null)
    {
        var given = code.ToUpperInvariant().Replace(" ", "").Replace("-", "").Replace("\t", "");
        if (given.Length != 7 || given.Any(c => CodeAlphabet.IndexOf(c) < 0) || verifiers.StepSeconds <= 0) return null;
        byte[] salt, digests;
        try
        {
            salt = Convert.FromBase64String(user.Salt);
            digests = Convert.FromBase64String(user.Digests);
        }
        catch (FormatException)
        {
            return null;
        }
        var length = verifiers.Kdf.Length;
        if (length <= 0) return null;
        var per = verifiers.DigestsPerStep is > 0 ? verifiers.DigestsPerStep.Value : 2;
        var now = (at ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds() / verifiers.StepSeconds;
        foreach (var step in new[] { now, now - 1, now + 1 })
        {
            if (step < user.FromStep || step > verifiers.NotAfterStep) continue;
            var i = (int)(step - user.FromStep) * per * length;
            if (i + per * length > digests.Length) continue;
            var s = salt.Concat(Encoding.UTF8.GetBytes(":" + step)).ToArray();
            var got = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(given), s, verifiers.Kdf.Iterations, HashAlgorithmName.SHA256, length);
            for (var k = 0; k < per; k++)
            {
                if (CryptographicOperations.FixedTimeEquals(digests.AsSpan(i + k * length, length), got)) return step;
            }
        }
        return null;
    }

    /// <summary>
    /// The next offline sign-ins of a person on one device (a laptop, a kiosk, a field tablet) that
    /// must sign them in with no network. Ask only right after a sign-in the person approved on the
    /// phone at that device itself, never for a remote session. Each slot is the slow digest of a
    /// 10-character code and a QR (<c>TQ4:</c>) only the person's phone opens: nothing in the pack can
    /// produce a code. Offline, the device shows the lowest unused slot's QR; the person scans it with
    /// the Touchque app, approves and types the code (XXXXX-XXXXX); check it with
    /// <see cref="VerifyDeviceCode"/>. Indexes continue from the device's last pack and are never issued
    /// twice. Requires the workspace policies offlineSignEnabled and offlineDevicePacksEnabled (403
    /// offline_device_packs_disabled); refused under a passkey-only policy (403
    /// phishing_resistant_required), for a phone not enrolled for offline sign (409
    /// device_not_enrolled_for_offline), for a revoked device (409 scope_revoked) and after 12 packs an
    /// hour per person and device (429 too_many_packs).
    /// </summary>
    public Task<OfflineDevicePack> IssueDevicePackAsync(OfflineDevicePackOptions options, CancellationToken ct = default)
    {
        var body = new JsonObject
        {
            ["externalUsername"] = options.ExternalUsername,
            ["scope"] = new JsonObject { ["id"] = options.Scope.Id, ["name"] = options.Scope.Name },
            ["account"] = options.Account,
        };
        body.Put("count", options.Count).Put("validDays", options.ValidDays);
        return _http.PostAsync<OfflineDevicePack>("/offline/device-packs", body, ct);
    }

    /// <summary>
    /// A device's offline sign-ins stop (lost, stolen, reinstalled): it gets no more packs, and the
    /// person's phone refuses its codes once it has the list. Without <paramref name="externalUsername"/>,
    /// every person's packs on that device. <paramref name="reason"/>: up to 64 characters (default
    /// "revoked"). A reinstalled device needs a new scope id.
    /// </summary>
    public Task<OfflineDeviceRevokeResult> RevokeDeviceScopeAsync(string scopeId, string? externalUsername = null, string? reason = null, CancellationToken ct = default)
    {
        var body = new JsonObject { ["scopeId"] = scopeId };
        body.Put("externalUsername", externalUsername).Put("reason", reason);
        return _http.PostAsync<OfflineDeviceRevokeResult>("/offline/device-packs/revoke", body, ct);
    }

    /// <summary>
    /// The slots a device accepted while it had no network (1-100, each within the last 60 days), sent
    /// once it is back online: Touchque writes one log row per slot with the time it happened. An index
    /// never issued or repeated, or a time out of range, is ignored; 404 unknown_scope when the device
    /// has no pack for that person.
    /// </summary>
    public Task<OfflineDeviceReportResult> ReportDevicePackUseAsync(string scopeId, string externalUsername, IEnumerable<OfflineDeviceUse> used, CancellationToken ct = default)
    {
        var entries = new JsonArray(used.Select(u => (JsonNode)new JsonObject
        {
            ["index"] = u.Index,
            ["at"] = u.At.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture),
        }).ToArray());
        var body = new JsonObject { ["scopeId"] = scopeId, ["externalUsername"] = externalUsername, ["used"] = entries };
        return _http.PostAsync<OfflineDeviceReportResult>("/offline/device-packs/report", body, ct);
    }

    /// <summary>
    /// A typed offline sign-in code in its canonical form: upper case, without spaces or dashes. Null
    /// unless it is exactly 10 characters of the codes' alphabet (A-Z and 2-9 without I and O).
    /// </summary>
    public static string? NormalizeDeviceCode(string? code)
    {
        if (code is null) return null;
        var given = new StringBuilder(DeviceCodeLength);
        foreach (var ch in code)
        {
            if (ch is ' ' or '\t' or '\n' or '\r' or '\f' or '\v' or '-') continue;
            var c = ch is >= 'a' and <= 'z' ? (char)(ch - 'a' + 'A') : ch;
            if (given.Length == DeviceCodeLength || CodeAlphabet.IndexOf(c) < 0) return null;
            given.Append(c);
        }
        return given.Length == DeviceCodeLength ? given.ToString() : null;
    }

    /// <summary>An offline sign-in code the way the phone shows it, <c>XXXXX-XXXXX</c>; null unless <see cref="NormalizeDeviceCode"/> accepts it.</summary>
    public static string? FormatDeviceCode(string? code)
    {
        var given = NormalizeDeviceCode(code);
        return given is null ? null : given[..5] + "-" + given[5..];
    }

    /// <summary>
    /// Checks the code a person typed against one slot of an offline sign-in pack (the pack's
    /// <c>Kdf</c> and one of its <c>Slots</c>), on the device and with no network:
    /// PBKDF2-SHA256(code, salt || ":" || index, kdf iterations, kdf length) compared in constant time
    /// with the slot's digest. Case, spaces and dashes are ignored; anything that is not 10 characters
    /// of the codes' alphabet is false without computing the digest, and so is a KDF other than
    /// pbkdf2-sha256. Check the lowest unused slot only. The digest takes a moment by design (600,000
    /// iterations).
    /// </summary>
    public static bool VerifyDeviceCode(OfflineDeviceKdf kdf, OfflineDeviceSlot slot, string code)
    {
        var given = NormalizeDeviceCode(code);
        if (given is null || kdf is null || slot is null) return false;
        if (!string.IsNullOrEmpty(kdf.Name) && kdf.Name != "pbkdf2-sha256") return false;
        if (kdf.Iterations < 1 || kdf.Length < 1 || slot.Index < 1 || slot.Salt is null || slot.Digest is null) return false;
        byte[] salt, digest;
        try
        {
            salt = Convert.FromBase64String(slot.Salt);
            digest = Convert.FromBase64String(slot.Digest);
        }
        catch (FormatException)
        {
            return false;
        }
        if (digest.Length != kdf.Length) return false;
        var s = salt.Concat(Encoding.ASCII.GetBytes(":" + slot.Index.ToString(CultureInfo.InvariantCulture))).ToArray();
        var got = Rfc2898DeriveBytes.Pbkdf2(Encoding.ASCII.GetBytes(given), s, kdf.Iterations, HashAlgorithmName.SHA256, kdf.Length);
        return CryptographicOperations.FixedTimeEquals(got, digest);
    }

    private static async Task<OfflineVerifyResult> NotApprovedAsResult(Func<Task<OfflineVerifyResult>> call)
    {
        try
        {
            return await call().ConfigureAwait(false);
        }
        catch (TouchqueApiException e) when (e.Status < 500)
        {
            return new OfflineVerifyResult { Approved = false, Reason = e.Reason ?? e.Code ?? e.Error, AttemptsLeft = e.AttemptsLeft };
        }
    }
}

public sealed record OfflineChallengeOptions
{
    public required string ExternalUsername { get; init; }
    public string Type { get; init; } = "LOGIN";
    public IReadOnlyList<LoginDetail>? Details { get; init; }
    public string? ClientIp { get; init; }
    public string? UserAgent { get; init; }
    /// <summary>30-300 (default 120).</summary>
    public int? TtlSeconds { get; init; }
    /// <summary>False: no <c>QrDataUrl</c> image, only the <c>Qr</c> text.</summary>
    public bool IncludeQrImage { get; init; } = true;
    /// <summary>The push this QR is a fallback for.</summary>
    public string? RequestId { get; init; }
    public bool RequireNumberMatch { get; init; }
    /// <summary>
    /// "compact": a smaller QR (<c>Qr</c> starts with <c>TQ3:</c>) for terminals and small screens,
    /// the same challenge and the same 7-character code. It carries no location block, so put what
    /// the phone should show in <see cref="Details"/>. Null: "standard" (<c>TQ2.</c>).
    /// </summary>
    public string? QrFormat { get; init; }
    /// <summary>True: the answer also has <c>QrTerminal</c>, the QR drawn with Unicode half blocks for a terminal.</summary>
    public bool IncludeQrTerminal { get; init; }
}

public sealed record OfflineChallenge : TouchqueObject
{
    public string ChallengeId { get; init; } = "";
    public string? Qr { get; init; }
    /// <summary>The format of <c>Qr</c>: "standard" or "compact".</summary>
    public string? QrFormat { get; init; }
    public string? QrDataUrl { get; init; }
    /// <summary>
    /// Only with <see cref="OfflineChallengeOptions.IncludeQrTerminal"/>: the QR drawn with Unicode
    /// half blocks (lines separated by "\n"), ready to print in a terminal; null when it could not be drawn.
    /// </summary>
    public string? QrTerminal { get; init; }
    public string? ExpiresAt { get; init; }
    public int? ExpiresInSeconds { get; init; }
    public bool TotpAvailable { get; init; }
    /// <summary>Number matching: print it under the QR.</summary>
    public string? ChallengeCode { get; init; }
}

public sealed record OfflineVerifyResult : TouchqueObject
{
    public bool Approved { get; init; }
    public string? Reason { get; init; }
    public int? AttemptsLeft { get; init; }
    public string? ChallengeId { get; init; }
    /// <summary>The user the code belongs to (trust this, never a name the browser sent).</summary>
    public string? ExternalUsername { get; init; }
    public string? Type { get; init; }
}

/// <summary>
/// What outage codes are for: one organization, or your own outage server(s). Each scope has
/// its own codes, so digests fetched for one scope are worthless for any other, and
/// <c>VerifyTotpAsync</c> never accepts an outage code.
/// </summary>
public sealed record OfflineOutageScope : TouchqueObject
{
    /// <summary>1-64 characters of a-z, 0-9, ".", "_", "-" (compared in lower case). Keep it stable.</summary>
    public string Id { get; init; } = "";
    /// <summary>1-80 characters, shown on the user's phone under the normal time-based code: "&lt;name&gt;: code for when Touchque can't be reached".</summary>
    public string Name { get; init; } = "";
}

public sealed record OfflineTotpVerifierUser : TouchqueObject
{
    public string ExternalUsername { get; init; } = "";
    public long FromStep { get; init; }
    /// <summary>base64, 16 bytes.</summary>
    public string Salt { get; init; } = "";
    /// <summary>base64, Kdf.Length bytes per digest, DigestsPerStep digests a step from FromStep.</summary>
    public string Digests { get; init; } = "";
}

public sealed record OfflineTotpKdf : TouchqueObject
{
    public string Name { get; init; } = "";
    public int Iterations { get; init; }
    public int Length { get; init; }
}

public sealed record OfflineTotpVerifiers : TouchqueObject
{
    public long StepSeconds { get; init; }
    public long FromStep { get; init; }
    public int Steps { get; init; }
    public long NotAfterStep { get; init; }
    /// <summary>The scope as Touchque stored it (id in lower case, name cleaned).</summary>
    public OfflineOutageScope? Scope { get; init; }
    /// <summary>Digests per step: 1, the scope's outage code (answers without it, null or 0, had 2).</summary>
    public int? DigestsPerStep { get; init; }
    public OfflineTotpKdf Kdf { get; init; } = new();
    /// <summary>Only users who can use time-based codes now and whose phone shows this scope.</summary>
    public IReadOnlyList<OfflineTotpVerifierUser> Users { get; init; } = Array.Empty<OfflineTotpVerifierUser>();
}

/// <summary>The device an offline sign-in pack is for (a laptop, a kiosk, a field tablet).</summary>
public sealed record OfflineDeviceScope : TouchqueObject
{
    /// <summary>
    /// 1-64 characters of a-z, 0-9, ".", "_", "-", starting with a letter or a digit (compared in lower
    /// case). One id per device for as long as it is installed; a reinstalled device gets a new one.
    /// </summary>
    public string Id { get; init; } = "";
    /// <summary>1-80 characters: the device's name, shown on the person's phone.</summary>
    public string Name { get; init; } = "";
    /// <summary>In answers only: random per person and device (never sent).</summary>
    public string? Epoch { get; init; }
}

public sealed record OfflineDevicePackOptions
{
    public required string ExternalUsername { get; init; }
    /// <summary>The device (its Id and Name).</summary>
    public required OfflineDeviceScope Scope { get; init; }
    /// <summary>The account the person signs in to on that device (<c>ACME\jane</c>), 1-255 characters, shown on the phone.</summary>
    public required string Account { get; init; }
    /// <summary>How many new slots (offline sign-ins), 1-20 (null: 10).</summary>
    public int? Count { get; init; }
    /// <summary>How long the slots are valid for, from now: 1-30 days (null: 14).</summary>
    public int? ValidDays { get; init; }
}

/// <summary>How the slot digests were made: PBKDF2-SHA256 with this many iterations and bytes.</summary>
public sealed record OfflineDeviceKdf : TouchqueObject
{
    public string Name { get; init; } = "";
    public int Iterations { get; init; }
    public int Length { get; init; }
}

/// <summary>One offline sign-in: the slow digest of its 10-character code and the QR only the person's phone opens.</summary>
public sealed record OfflineDeviceSlot : TouchqueObject
{
    /// <summary>The slot number; Touchque never issues an index twice.</summary>
    public long Index { get; init; }
    /// <summary>Base64.</summary>
    public string Salt { get; init; } = "";
    /// <summary>Base64: PBKDF2-SHA256(code, salt || ":" || index, Kdf.Iterations, Kdf.Length).</summary>
    public string Digest { get; init; } = "";
    /// <summary>The slot QR (<c>TQ4:</c>): show it on the device's screen; only the person's phone can open it.</summary>
    public string? Qr { get; init; }
    /// <summary>The same QR drawn with Unicode half blocks (lines separated by "\n"), for a terminal; null when it could not be drawn.</summary>
    public string? QrTerminal { get; init; }
}

/// <summary>A device's next offline sign-ins for one person. Nothing in it can produce a code.</summary>
public sealed record OfflineDevicePack : TouchqueObject
{
    /// <summary>The scope as Touchque stored it (id in lower case, name cleaned) with its epoch.</summary>
    public OfflineDeviceScope Scope { get; init; } = new();
    public string Account { get; init; } = "";
    /// <summary>The slots are not valid after this time.</summary>
    public DateTimeOffset ValidUntil { get; init; }
    /// <summary>Characters of a slot's code (10).</summary>
    public int CodeLength { get; init; }
    public OfflineDeviceKdf Kdf { get; init; } = new();
    public IReadOnlyList<OfflineDeviceSlot> Slots { get; init; } = Array.Empty<OfflineDeviceSlot>();
}

/// <summary>A slot the device accepted while it had no network, and when (sent in UTC).</summary>
public sealed record OfflineDeviceUse(long Index, DateTimeOffset At);

/// <summary>How many packs (one per person on the device) were revoked.</summary>
public sealed record OfflineDeviceRevokeResult : TouchqueObject
{
    public int Revoked { get; init; }
}

/// <summary>Slots recorded, and slots ignored (an index never issued or repeated, or a time out of range).</summary>
public sealed record OfflineDeviceReportResult : TouchqueObject
{
    public int Recorded { get; init; }
    public int Ignored { get; init; }
}
