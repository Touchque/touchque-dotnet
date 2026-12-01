using System.Text.Json.Nodes;
using Touchque.Internal;

namespace Touchque;

/// <summary>
/// The end user's evidence that every assessing call sends the same way: <c>Login.RequestAsync</c>,
/// <c>Risk.CheckAsync</c>, the offline QR and code, passkey sign-in and <c>Recovery.StartAsync</c>.
/// </summary>
internal static class RiskEvidence
{
    /// <summary>The longest Device risk identification Touchque reads (a dre_ id is 26 characters).</summary>
    internal const int DeviceRiskRequestIdMax = 64;

    /// <summary>
    /// The page's Device risk identification as it goes to the API: null stays out; any string goes,
    /// <c>""</c> included (the page runs the tag and carried none: device_identification_missing,
    /// measured only), cut to 64 characters (never inside a surrogate pair).
    /// </summary>
    internal static string? DeviceRiskRequestId(string? id)
    {
        if (id is null) return null;
        var count = 0;
        for (var i = 0; i < id.Length; i++)
        {
            if (count == DeviceRiskRequestIdMax) return id[..i];
            if (char.IsHighSurrogate(id[i]) && i + 1 < id.Length && char.IsLowSurrogate(id[i + 1])) i++;
            count++;
        }
        return id;
    }

    /// <summary>Adds the page's identification under the rule above.</summary>
    internal static JsonObject PutDeviceRiskRequestId(this JsonObject body, string? id)
    {
        if (DeviceRiskRequestId(id) is { } value) body["deviceRiskRequestId"] = value;
        return body;
    }

    /// <summary>Adds each evidence field that is given.</summary>
    internal static JsonObject PutEvidence(this JsonObject body, string? deviceRiskRequestId, string? deviceRisk, string? clientSignals,
        SecurityChanges? securityChanges, IReadOnlyDictionary<string, object?>? context)
    {
        body.Put("clientSignals", clientSignals).Put("deviceRisk", deviceRisk).PutDeviceRiskRequestId(deviceRiskRequestId);
        if (context is { Count: > 0 }) body["context"] = Json.ToNode(context);
        body.PutNode("securityChanges", securityChanges?.ToJson());
        return body;
    }
}
