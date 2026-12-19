using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Mesh.Shared;

/// <summary>
/// Mesh Admin's signed HTTPS API on the Relay, under <see cref="BasePath"/> and separate from the user
/// hub. An admin is a Mesh Admin install's key fingerprint on the Relay's admin list. Every request is
/// signed by that install's P-256 key over <see cref="SigningMessage"/>; the Relay accepts it within
/// <see cref="MaxSkew"/> of its own clock and only once.
/// </summary>
public static class RelayAdminApi
{
    /// <summary>The API level this build speaks. A Relay that needs a newer Mesh Admin answers 426.</summary>
    public const int Version = 1;

    public const string BasePath = "/admin/v1";
    public const string PublicKeyHeader = "X-Mesh-Admin-Public-Key";
    public const string TimeHeader = "X-Mesh-Request-Time";
    public const string SignatureHeader = "X-Mesh-Signature";
    public const string VersionHeader = "X-Mesh-Admin-Version";
    public static readonly TimeSpan MaxSkew = TimeSpan.FromMinutes(5);

    public const int PageSize = 50;
    public const int MaxPageSize = 100;
    public const int MaxBatch = 100;
    public const int MaxScopeHandles = 1000;
    public const int MaxScopeMonths = 120;
    public const int FingerprintLength = 64;
    public const string ReleasesUrl = "https://github.com/MeshRelayAI/Mesh-Admin/releases";

    public const string SyncSetAction = "sync.set";
    public const string SyncResetAction = "sync.reset";
    public const string MediaSetAction = "media.set";
    public const string MediaResetAction = "media.reset";
    public const string InboxEnableAction = "inbox.enable";
    public const string InboxDisableAction = "inbox.disable";
    public const string DeleteAction = "account.delete";
    public const string AdminAddAction = "admin.add";
    public const string AdminRemoveAction = "admin.remove";

    /// <summary>Cosmos DB serverless price per million request units (North Europe).</summary>
    public const double DefaultCostPerMillionRequestUnits = 0.283;

    private const string P256Oid = "1.2.840.10045.3.1.7";

    public static double EstimatedCostUsd(double requestUnits, double costPerMillion)
        => Math.Round(requestUnits / 1_000_000d * costPerMillion, 6);

    /// <summary>
    /// SHA-256 hex (64 lowercase characters) of the DER SubjectPublicKeyInfo of a P-256 public key.
    /// Null when <paramref name="publicKeyB64"/> is not a base64 P-256 public key.
    /// </summary>
    public static string? Fingerprint(string? publicKeyB64)
    {
        if (string.IsNullOrWhiteSpace(publicKeyB64)) return null;
        try
        {
            var der = Convert.FromBase64String(publicKeyB64.Trim());
            using var ec = ECDsa.Create();
            ec.ImportSubjectPublicKeyInfo(der, out var read);
            if (read != der.Length || !IsP256(ec)) return null;
            return Convert.ToHexStringLower(SHA256.HashData(ec.ExportSubjectPublicKeyInfo()));
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return null;
        }
    }

    public static string NormalizeFingerprint(string? value) => (value ?? "").Trim().ToLowerInvariant();

    public static bool IsFingerprint(string? value)
        => value is { Length: FingerprintLength } && value.All(static c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    /// <summary>The first characters of a fingerprint, as shown where no display name is set.</summary>
    public static string ShortFingerprint(string? fingerprint)
        => string.IsNullOrEmpty(fingerprint) ? "" : fingerprint.Length <= 12 ? fingerprint : fingerprint[..12];

    public static string BodyHash(ReadOnlySpan<byte> body) => Convert.ToHexStringLower(SHA256.HashData(body));

    /// <summary>What the admin key signs. <paramref name="pathAndQuery"/> is the request target as sent.</summary>
    public static string SigningMessage(string method, string pathAndQuery, string bodyHash, long unixMs)
        => string.Create(CultureInfo.InvariantCulture,
            $"mesh-admin-request|{method.ToUpperInvariant()}|{pathAndQuery}|{bodyHash}|{unixMs}");

    public static string MonthOf(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM", CultureInfo.InvariantCulture);

    public static bool IsMonth(string? value) => TryParseMonth(value, out _);

    public static bool TryParseMonth(string? value, out DateTime start)
        => DateTime.TryParseExact(value, "yyyy-MM", CultureInfo.InvariantCulture,
            DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out start);

    /// <summary>Every month from <paramref name="from"/> to <paramref name="to"/>, oldest first.</summary>
    public static IReadOnlyList<string> MonthsBetween(string from, string to)
    {
        if (!TryParseMonth(from, out var start) || !TryParseMonth(to, out var end)) return Array.Empty<string>();
        if (end < start) (start, end) = (end, start);
        var months = new List<string>();
        for (var month = start; month <= end && months.Count < MaxScopeMonths; month = month.AddMonths(1))
            months.Add(month.ToString("yyyy-MM", CultureInfo.InvariantCulture));
        return months;
    }

    /// <summary>Start of the month (UTC).</summary>
    public static DateTimeOffset MonthStart(string month)
        => TryParseMonth(month, out var start) ? new DateTimeOffset(start, TimeSpan.Zero) : DateTimeOffset.MinValue;

    private static bool IsP256(ECDsa ec)
    {
        var curve = ec.ExportParameters(false).Curve;
        return curve.IsNamed
               && (curve.Oid.Value == P256Oid
                   || curve.Oid.FriendlyName is "nistP256" or "ECDSA_P256" or "secp256r1" or "prime256v1");
    }
}

/// <summary>Answer to <c>GET status</c>: who you are on this Relay and what it offers.</summary>
public sealed record RelayAdminStatus(
    int Version,
    string Fingerprint,
    bool Owner,
    double CostPerMillionRequestUnits,
    int InboxTtlHours,
    string Month,
    bool Announcements,
    bool MediaBandwidth = false,
    bool SyncBandwidth = false);

/// <summary>
/// The accounts and months an admin works on. No handles means all accounts. No months means all time;
/// otherwise the timeframe runs from <see cref="From"/> to <see cref="To"/> (UTC months "yyyy-MM").
/// </summary>
public sealed record RelayAdminScope(IReadOnlyList<string>? Handles = null, string? From = null, string? To = null)
{
    public bool AllAccounts => Handles is null || Handles.Count == 0;
    public bool AllTime => string.IsNullOrWhiteSpace(From) && string.IsNullOrWhiteSpace(To);
}

public sealed record RelayAdminAccountsRequest(
    RelayAdminScope Scope,
    string? Search = null,
    string? Cursor = null,
    int Max = RelayAdminApi.PageSize,
    bool HandlesOnly = false);

/// <summary>
/// One account. Usage covers the scope's months. Waiting messages, inbox state and last online are
/// current. <see cref="LastOnline"/> is null when the Relay has no time for the account.
/// </summary>
public sealed record RelayAdminAccount(
    string Handle,
    string? DisplayName,
    DateTimeOffset RegisteredAt,
    int Devices,
    bool InboxEnabled,
    int WaitingMessages,
    long WaitingBytes,
    long InboxWrites,
    long InboxReads,
    long InboxDeletes,
    long BytesWritten,
    double RequestUnits,
    double EstimatedCostUsd,
    bool Online,
    DateTimeOffset? LastOnline,
    RelayAdminMediaPolicy? Media = null,
    RelayAdminSyncPolicy? Sync = null);

public sealed record RelayAdminSyncPolicy(long? SyncBytesPerSecond, long DefaultBytesPerSecond, string Revision)
{
    public long EffectiveBytesPerSecond => SyncBytesPerSecond ?? DefaultBytesPerSecond;
    public string Source => SyncBytesPerSecond.HasValue ? "Custom" : "Relay default";
}

public sealed record RelayAdminSyncRequest(
    string OperationId,
    string Handle,
    string Revision,
    [property: System.Text.Json.Serialization.JsonRequired] long? SyncBytesPerSecond);

public sealed record RelayAdminMediaPolicy(long? MediaBytesPerSecond)
{
    public const long Default = 8 * 1024 * 1024;
    public const long MaxRate = (1L << 53) - 1; // Largest exact JSON integer in Cosmos.
    public long EffectiveBytesPerSecond => MediaBytesPerSecond ?? Default;
}

public sealed record RelayAdminMediaRequest(
    string OperationId,
    string Handle,
    [property: System.Text.Json.Serialization.JsonRequired] long? MediaBytesPerSecond);

/// <summary>A page of accounts with how many match. <see cref="Handles"/> lists every match when asked for handles only.</summary>
public sealed record RelayAdminAccountPage(
    IReadOnlyList<RelayAdminAccount> Accounts,
    string? NextCursor,
    int Total,
    IReadOnlyList<string>? Handles = null);

public sealed record RelayAdminTotalsRequest(RelayAdminScope Scope);

public sealed record RelayAdminMonthTotals(
    string Month,
    long InboxWrites,
    long InboxReads,
    long InboxDeletes,
    long BytesWritten,
    double RequestUnits,
    double EstimatedCostUsd);

public sealed record RelayAdminTotals(
    int Accounts,
    int InboxOn,
    int WaitingMessages,
    long WaitingBytes,
    long InboxWrites,
    long InboxReads,
    long InboxDeletes,
    long BytesWritten,
    double RequestUnits,
    double EstimatedCostUsd,
    IReadOnlyList<RelayAdminMonthTotals> Months);

public sealed record RelayAdminInboxRequest(string OperationId, IReadOnlyList<string> Handles, bool Enabled);

public sealed record RelayAdminDeleteRequest(string OperationId, IReadOnlyList<string> Handles);

/// <summary>What happened to one account in a bulk call.</summary>
public static class RelayAdminOutcomes
{
    public const string Changed = "changed";
    public const string Unchanged = "unchanged";
    public const string Skipped = "skipped";
    public const string Failed = "failed";
}

public sealed record RelayAdminItemResult(string Handle, string Outcome, string? Reason = null, bool? InboxEnabled = null);

public sealed record RelayAdminBatchResult(string OperationId, IReadOnlyList<RelayAdminItemResult> Results);

public sealed record RelayAdminAuditRequest(RelayAdminScope Scope, string? Cursor = null, int Max = RelayAdminApi.PageSize);

/// <summary>
/// One audit entry. Changes made in Mesh Admin carry the admin key's fingerprint and the operation id;
/// entries written before Mesh Admin carry the admin's handle instead.
/// </summary>
public sealed record RelayAdminAuditEntry(
    string Id,
    DateTimeOffset At,
    string? AdminFingerprint,
    string? AdminHandle,
    string Action,
    string Target,
    string Before,
    string After,
    string? OperationId);

public sealed record RelayAdminAuditPage(IReadOnlyList<RelayAdminAuditEntry> Entries, string? NextCursor);

/// <summary>An admin on the Relay's admin list. Owner admins are set by hand in the database.</summary>
public sealed record RelayAdminListEntry(string Fingerprint, bool Owner, DateTimeOffset? AddedAt);

public sealed record RelayAdminAddRequest(string OperationId, string Fingerprint);

public sealed record RelayAdminChangeResult(bool Ok, string? Error = null);

/// <summary>An error answer from the admin endpoint.</summary>
public sealed record RelayAdminError(string Error);
