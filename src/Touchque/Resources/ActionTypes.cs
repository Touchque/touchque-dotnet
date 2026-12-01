using System.Text.Json.Nodes;
using Touchque.Internal;

namespace Touchque;

/// <summary>
/// Action types (LOGIN, SEND_MONEY…): what a user is asked to approve. Define them
/// from code at start-up instead of clicking them into the dashboard.
/// </summary>
public sealed class ActionTypesResource
{
    /// <summary>The Second Thought questions an action type can ask (at most two).</summary>
    public static readonly IReadOnlyList<string> SecondThoughtQuestions = new[]
    {
        "someone_guiding", "safe_account", "remote_access", "asked_for_code", "support_call",
        "met_online", "promised_return", "know_recipient", "sim_in_hand",
    };

    /// <summary>
    /// The categories an action type can have: a fixed list, so statistics group the
    /// same way in every workspace. The API matches them case-insensitively and
    /// stores them lower-case.
    /// </summary>
    public static readonly IReadOnlyList<string> Categories = new[]
    {
        "sign_in", "payment", "transfer", "account", "security", "data_access", "admin", "other",
    };

    private readonly TouchqueHttp _http;

    internal ActionTypesResource(TouchqueHttp http) => _http = http;

    /// <summary>
    /// Creates the action type, or updates its name, description, critical flag,
    /// Second Thought questions and category. Safe on every start-up: it never
    /// re-enables a type an admin disabled. <paramref name="secondThought"/>: at most
    /// two of <see cref="SecondThoughtQuestions"/>, asked on the phone before Approve
    /// (a risky answer makes the approval provisional); an empty list turns them off,
    /// null keeps what the dashboard has. <paramref name="category"/>: one of
    /// <see cref="Categories"/>, for the statistics; an empty string clears it (sent
    /// as null), null keeps what the dashboard has. Any other value is refused by the
    /// API with a <see cref="TouchqueApiException"/> (400 <c>invalid_request</c>,
    /// <c>field</c> <c>category</c> in <see cref="TouchqueApiException.Body"/>).
    /// </summary>
    public Task<ActionTypeInfo> DefineAsync(string type, string? name = null, string? description = null, bool? critical = null, SecondThought? secondThought = null, string? category = null, CancellationToken ct = default)
    {
        var body = new JsonObject { ["type"] = type, ["name"] = name ?? type };
        if (description is not null) body["description"] = description;
        body.Put("critical", critical);
        if (secondThought is not null) body["secondThought"] = Json.ToNode(secondThought);
        if (category is not null) body["category"] = category.Length == 0 ? null : category;
        return _http.PostAsync<ActionTypeInfo>("/action-types", body, ct);
    }

    public Task<List<ActionTypeInfo>> ListAsync(CancellationToken ct = default) =>
        _http.GetAsync<List<ActionTypeInfo>>("/action-types", null, ct);
}

/// <summary>Second Thought questions of an action type.</summary>
public sealed record SecondThought
{
    public IReadOnlyList<string> Questions { get; init; } = Array.Empty<string>();
    /// <summary><c>tr</c> or <c>en</c>.</summary>
    public string? Locale { get; init; }
}

public sealed record ActionTypeInfo : TouchqueObject
{
    public string? Id { get; init; }
    public string Type { get; init; } = "";
    public string? Name { get; init; }
    public string? Description { get; init; }
    public bool Critical { get; init; }
    public bool? Active { get; init; }
    public SecondThought? SecondThought { get; init; }
    /// <summary>One of <see cref="ActionTypesResource.Categories"/>, or null when it has none.</summary>
    public string? Category { get; init; }
}
