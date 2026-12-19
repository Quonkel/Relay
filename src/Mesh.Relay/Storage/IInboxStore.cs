namespace Mesh.Relay.Storage;

/// <summary>
/// One encrypted Messages v2 envelope waiting for a recipient device. The relay cannot read it: it
/// holds the opaque ciphertext, the stamped sender and the device ids that have a key slot.
/// </summary>
public sealed record StoredInboxItem(
    string Id,
    string Handle,
    string FromHandle,
    string FromDevice,
    IReadOnlyList<string> ToDevices,
    string Class,
    string Ciphertext,
    DateTimeOffset AcceptedAt,
    DateTimeOffset ExpiresAt,
    int Bytes);

/// <summary>Per-recipient inbox caps applied atomically with a store.</summary>
public sealed record InboxLimits(int MaxItems, long MaxBytes, int MaxItemsPerSender);

public enum InboxPutOutcome
{
    Stored = 0,
    /// <summary>The same envelope id is already waiting; a retry is accepted without a second copy.</summary>
    Duplicate = 1,
    /// <summary>The recipient's inbox reached its item or byte cap.</summary>
    Full = 2,
    /// <summary>This sender already has its maximum waiting in the recipient's inbox.</summary>
    SenderFull = 3
}

/// <summary>Request units are what the store charged (Cosmos) or an estimate (in memory).</summary>
public sealed record InboxPutResult(InboxPutOutcome Outcome, double RequestUnits);

public sealed record InboxReadResult(IReadOnlyList<StoredInboxItem> Items, bool More, double RequestUnits);

public sealed record InboxDeleteResult(int Deleted, double RequestUnits);

public sealed record InboxStats(int Count, long Bytes);

/// <summary>
/// The Messages v2 inbox. Items expire after their TTL and are deleted when a recipient device
/// collects them. Nothing is stored for an account whose inbox an admin switched off.
/// </summary>
public interface IInboxStore
{
    Task<InboxPutResult> PutAsync(StoredInboxItem item, InboxLimits limits, CancellationToken ct = default);

    /// <summary>Unexpired items addressed to one device, oldest first.</summary>
    Task<InboxReadResult> ReadAsync(string handle, string deviceId, int max, DateTimeOffset now, CancellationToken ct = default);

    /// <summary>
    /// One unexpired item by its <see cref="Mesh.Shared.MessagePushProtocol.InboxRef"/>, only if it is addressed to
    /// <paramref name="deviceId"/>. Reading does not collect or delete it.
    /// </summary>
    Task<(StoredInboxItem? Item, double RequestUnits)> PeekAsync(
        string handle, string deviceId, string inboxRef, DateTimeOffset now, CancellationToken ct = default);

    /// <summary>Deletes items by id, but only those addressed to the calling device.</summary>
    Task<InboxDeleteResult> DeleteAsync(string handle, string deviceId, IReadOnlyCollection<string> ids, CancellationToken ct = default);

    Task<InboxStats> GetStatsAsync(string handle, DateTimeOffset now, CancellationToken ct = default);

    /// <summary>Unexpired waiting items per account, for every account that has any.</summary>
    Task<IReadOnlyDictionary<string, InboxStats>> GetAllStatsAsync(DateTimeOffset now, CancellationToken ct = default);

    /// <summary>Removes every item for a handle (account deletion). Returns how many were removed.</summary>
    Task<int> DeleteAllAsync(string handle, CancellationToken ct = default);
}

/// <summary>Monthly usage for one account, as shown in the admin center.</summary>
public sealed record RelayUsage(long InboxWrites, long InboxReads, long InboxDeletes, long BytesWritten, double RequestUnits)
{
    public static readonly RelayUsage Zero = new(0, 0, 0, 0, 0);

    public RelayUsage Add(RelayUsage other)
        => new(InboxWrites + other.InboxWrites, InboxReads + other.InboxReads, InboxDeletes + other.InboxDeletes,
            BytesWritten + other.BytesWritten, RequestUnits + other.RequestUnits);

    public bool IsZero => InboxWrites == 0 && InboxReads == 0 && InboxDeletes == 0 && BytesWritten == 0 && RequestUnits == 0;
}

/// <summary>
/// One admin change. <see cref="Admin"/> is the admin key's fingerprint and <see cref="AdminDevice"/> is
/// empty; entries written before Mesh Admin hold the admin's handle and device instead.
/// </summary>
public sealed record StoredAuditEntry(
    string Id,
    DateTimeOffset At,
    string Admin,
    string AdminDevice,
    string Action,
    string Target,
    string Before,
    string After,
    string? OperationId = null);

/// <summary>Newest-first audit entries, optionally for some targets and a time range [From, Until).</summary>
public sealed record AuditQuery(
    IReadOnlyCollection<string>? Targets,
    DateTimeOffset? From,
    DateTimeOffset? Until,
    string? Cursor,
    int Max);

public sealed record AuditPage(IReadOnlyList<StoredAuditEntry> Entries, string? NextCursor);

/// <summary>One account's usage in one month. <see cref="Online"/> marks a month the account was seen online.</summary>
public sealed record RelayUsageRecord(string Month, string Handle, RelayUsage Usage, bool Online);

/// <summary>
/// An admin on the Relay's admin list: a Mesh Admin key fingerprint. Owner admins are set by hand in
/// the database and can't be removed in Mesh Admin.
/// </summary>
public sealed record StoredAdmin(string Fingerprint, bool Owner, DateTimeOffset? AddedAt);

public enum AdminRemoveOutcome
{
    Removed = 0,
    NotFound = 1,
    Owner = 2
}

/// <summary>
/// Admin persistence: monthly usage counters with online months, last-online times, the audit log and
/// the admin list.
/// </summary>
public interface IRelayAdminStore
{
    /// <summary>Adds a usage delta for one account and month ("yyyy-MM").</summary>
    Task AddUsageAsync(string month, string handle, RelayUsage delta, CancellationToken ct = default);

    Task<IReadOnlyDictionary<string, RelayUsage>> GetUsageAsync(
        string month, IReadOnlyCollection<string> handles, CancellationToken ct = default);

    /// <summary>Every account's usage in <paramref name="months"/>, or in every month when null.</summary>
    Task<IReadOnlyList<RelayUsageRecord>> ListUsageAsync(IReadOnlyCollection<string>? months, CancellationToken ct = default);

    /// <summary>Marks a month in which the account was online (its usage record is created if needed).</summary>
    Task MarkOnlineAsync(string month, string handle, CancellationToken ct = default);

    Task<StoredAuditEntry?> FindAuditAsync(string id, CancellationToken ct = default);

    Task AppendAuditAsync(StoredAuditEntry entry, CancellationToken ct = default);

    Task<AuditPage> ListAuditAsync(AuditQuery query, CancellationToken ct = default);

    /// <summary>Saves when an account was last online (one small record per account).</summary>
    Task SetLastOnlineAsync(string handle, DateTimeOffset at, CancellationToken ct = default);

    Task<IReadOnlyDictionary<string, DateTimeOffset>> GetLastOnlineAsync(
        IReadOnlyCollection<string> handles, CancellationToken ct = default);

    /// <summary>Removes an account's last-online record (account deletion).</summary>
    Task DeleteLastOnlineAsync(string handle, CancellationToken ct = default);

    /// <summary>The admin list, read on every admin request so changes apply at once on every instance.</summary>
    Task<IReadOnlyList<StoredAdmin>> ListAdminsAsync(CancellationToken ct = default);

    /// <summary>Adds an admin that is never an owner. False when the fingerprint is already an admin.</summary>
    Task<bool> AddAdminAsync(string fingerprint, DateTimeOffset addedAt, CancellationToken ct = default);

    /// <summary>Removes an admin. Owner admins are refused.</summary>
    Task<AdminRemoveOutcome> RemoveAdminAsync(string fingerprint, CancellationToken ct = default);
}


/// <summary>What Mesh Admin lists for an account, without its keys or push tokens.</summary>
public sealed record StoredHandleSummary(
    string Handle,
    string? DisplayName,
    DateTimeOffset RegisteredAt,
    int Devices,
    bool InboxEnabled);
