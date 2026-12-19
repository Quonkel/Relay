using System.Collections.Concurrent;
using System.Globalization;

namespace Mesh.Relay.Storage;

/// <summary>
/// In-memory Messages v2 inbox, usage counters with online months, last-online times, audit log and
/// admin list for a single relay instance without Cosmos. State is lost on restart. Request units are
/// estimates of what Cosmos would charge. The admin list starts empty: without Cosmos no one is an
/// admin, and only tests add admins, in code.
/// </summary>
public sealed class InMemoryMessagingStore(TimeProvider? clock = null) : IInboxStore, IRelayAdminStore
{
    public const double EstimatedWriteRequestUnits = 10;
    public const double EstimatedQueryRequestUnits = 3;
    public const double EstimatedDeleteRequestUnits = 6;
    private const int MaxAuditEntries = 2000;

    private readonly TimeProvider time = clock ?? TimeProvider.System;
    private readonly ConcurrentDictionary<string, List<StoredInboxItem>> inboxes = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<(string Month, string Handle), RelayUsage> usage = new();
    private readonly ConcurrentDictionary<(string Month, string Handle), bool> onlineMonths = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> lastOnline = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, StoredAdmin> admins = new(StringComparer.Ordinal);
    private readonly List<StoredAuditEntry> audit = new();

    public Task<InboxPutResult> PutAsync(StoredInboxItem item, InboxLimits limits, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(limits);
        var list = inboxes.GetOrAdd(item.Handle, static _ => new List<StoredInboxItem>());
        lock (list)
        {
            Purge(list, time.GetUtcNow());
            if (list.Any(existing => string.Equals(existing.Id, item.Id, StringComparison.Ordinal)
                                     && string.Equals(existing.FromHandle, item.FromHandle, StringComparison.Ordinal)))
                return Task.FromResult(new InboxPutResult(InboxPutOutcome.Duplicate, EstimatedQueryRequestUnits));
            if (list.Count >= limits.MaxItems || list.Sum(existing => (long)existing.Bytes) + item.Bytes > limits.MaxBytes)
                return Task.FromResult(new InboxPutResult(InboxPutOutcome.Full, EstimatedQueryRequestUnits));
            if (list.Count(existing => string.Equals(existing.FromHandle, item.FromHandle, StringComparison.Ordinal))
                >= limits.MaxItemsPerSender)
                return Task.FromResult(new InboxPutResult(InboxPutOutcome.SenderFull, EstimatedQueryRequestUnits));
            list.Add(item);
            return Task.FromResult(new InboxPutResult(
                InboxPutOutcome.Stored, EstimatedQueryRequestUnits + EstimatedWriteRequestUnits));
        }
    }

    public Task<InboxReadResult> ReadAsync(
        string handle, string deviceId, int max, DateTimeOffset now, CancellationToken ct = default)
    {
        if (!inboxes.TryGetValue(handle, out var list))
            return Task.FromResult(new InboxReadResult(Array.Empty<StoredInboxItem>(), false, EstimatedQueryRequestUnits));
        lock (list)
        {
            Purge(list, now);
            var addressed = list
                .Where(item => item.ToDevices.Contains(deviceId, StringComparer.Ordinal))
                .OrderBy(item => item.AcceptedAt)
                .ThenBy(item => item.Id, StringComparer.Ordinal)
                .ToList();
            var page = addressed.Take(Math.Max(1, max)).ToArray();
            return Task.FromResult(new InboxReadResult(page, addressed.Count > page.Length, EstimatedQueryRequestUnits));
        }
    }

    public Task<(StoredInboxItem? Item, double RequestUnits)> PeekAsync(
        string handle, string deviceId, string inboxRef, DateTimeOffset now, CancellationToken ct = default)
    {
        if (!inboxes.TryGetValue(handle, out var list))
            return Task.FromResult<(StoredInboxItem?, double)>((null, EstimatedQueryRequestUnits));
        lock (list)
        {
            Purge(list, now);
            var item = list.FirstOrDefault(candidate =>
                string.Equals(Mesh.Shared.MessagePushProtocol.InboxRef(candidate.FromHandle, candidate.Id), inboxRef, StringComparison.Ordinal)
                && candidate.ToDevices.Contains(deviceId, StringComparer.Ordinal));
            return Task.FromResult<(StoredInboxItem?, double)>((item, 1));
        }
    }

    public Task<InboxDeleteResult> DeleteAsync(
        string handle, string deviceId, IReadOnlyCollection<string> ids, CancellationToken ct = default)
    {
        if (!inboxes.TryGetValue(handle, out var list)) return Task.FromResult(new InboxDeleteResult(0, 0));
        var wanted = ids.ToHashSet(StringComparer.Ordinal);
        lock (list)
        {
            var removed = list.RemoveAll(item =>
                wanted.Contains(item.Id) && item.ToDevices.Contains(deviceId, StringComparer.Ordinal));
            return Task.FromResult(new InboxDeleteResult(removed, removed * EstimatedDeleteRequestUnits));
        }
    }

    public Task<InboxStats> GetStatsAsync(string handle, DateTimeOffset now, CancellationToken ct = default)
    {
        if (!inboxes.TryGetValue(handle, out var list)) return Task.FromResult(new InboxStats(0, 0));
        lock (list)
        {
            Purge(list, now);
            return Task.FromResult(new InboxStats(list.Count, list.Sum(item => (long)item.Bytes)));
        }
    }

    public Task<IReadOnlyDictionary<string, InboxStats>> GetAllStatsAsync(DateTimeOffset now, CancellationToken ct = default)
    {
        var result = new Dictionary<string, InboxStats>(StringComparer.Ordinal);
        foreach (var (handle, list) in inboxes)
        {
            lock (list)
            {
                Purge(list, now);
                if (list.Count > 0) result[handle] = new InboxStats(list.Count, list.Sum(item => (long)item.Bytes));
            }
        }
        return Task.FromResult<IReadOnlyDictionary<string, InboxStats>>(result);
    }

    public Task<int> DeleteAllAsync(string handle, CancellationToken ct = default)
    {
        if (!inboxes.TryRemove(handle, out var list)) return Task.FromResult(0);
        lock (list) return Task.FromResult(list.Count);
    }

    public Task AddUsageAsync(string month, string handle, RelayUsage delta, CancellationToken ct = default)
    {
        if (delta.IsZero) return Task.CompletedTask;
        usage.AddOrUpdate((month, handle), delta, (_, existing) => existing.Add(delta));
        return Task.CompletedTask;
    }

    public Task<IReadOnlyDictionary<string, RelayUsage>> GetUsageAsync(
        string month, IReadOnlyCollection<string> handles, CancellationToken ct = default)
    {
        var result = new Dictionary<string, RelayUsage>(StringComparer.Ordinal);
        foreach (var handle in handles)
            if (usage.TryGetValue((month, handle), out var value)) result[handle] = value;
        return Task.FromResult<IReadOnlyDictionary<string, RelayUsage>>(result);
    }

    public Task<IReadOnlyList<RelayUsageRecord>> ListUsageAsync(
        IReadOnlyCollection<string>? months, CancellationToken ct = default)
    {
        var wanted = months?.ToHashSet(StringComparer.Ordinal);
        var keys = usage.Keys.Concat(onlineMonths.Keys).Distinct()
            .Where(key => wanted is null || wanted.Contains(key.Month));
        var records = keys
            .Select(key => new RelayUsageRecord(key.Month, key.Handle,
                usage.TryGetValue(key, out var value) ? value : RelayUsage.Zero, onlineMonths.ContainsKey(key)))
            .ToArray();
        return Task.FromResult<IReadOnlyList<RelayUsageRecord>>(records);
    }

    public Task MarkOnlineAsync(string month, string handle, CancellationToken ct = default)
    {
        onlineMonths[(month, handle)] = true;
        return Task.CompletedTask;
    }

    public Task<StoredAuditEntry?> FindAuditAsync(string id, CancellationToken ct = default)
    {
        lock (audit) return Task.FromResult(audit.FirstOrDefault(row => row.Id == id));
    }

    public Task AppendAuditAsync(StoredAuditEntry entry, CancellationToken ct = default)
    {
        lock (audit)
        {
            audit.Add(entry);
            if (audit.Count > MaxAuditEntries) audit.RemoveRange(0, audit.Count - MaxAuditEntries);
        }
        return Task.CompletedTask;
    }

    public Task<AuditPage> ListAuditAsync(AuditQuery query, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        var targets = query.Targets is { Count: > 0 } ? query.Targets.ToHashSet(StringComparer.Ordinal) : null;
        var skip = 0;
        if (!string.IsNullOrWhiteSpace(query.Cursor)
            && (!int.TryParse(query.Cursor, NumberStyles.None, CultureInfo.InvariantCulture, out skip) || skip < 0))
            throw new ArgumentException("Invalid cursor.", nameof(query));
        StoredAuditEntry[] matching;
        lock (audit)
            matching = audit
                .Select((entry, index) => (Entry: entry, Index: index))
                .Where(item => (query.From is null || item.Entry.At >= query.From)
                               && (query.Until is null || item.Entry.At < query.Until)
                               && (targets is null || targets.Contains(item.Entry.Target)))
                .OrderByDescending(item => item.Entry.At)
                .ThenByDescending(item => item.Index)
                .Select(item => item.Entry)
                .ToArray();
        var take = Math.Max(1, query.Max);
        var page = matching.Skip(skip).Take(take).ToArray();
        var next = skip + page.Length < matching.Length ? (skip + page.Length).ToString(CultureInfo.InvariantCulture) : null;
        return Task.FromResult(new AuditPage(page, next));
    }

    public Task SetLastOnlineAsync(string handle, DateTimeOffset at, CancellationToken ct = default)
    {
        lastOnline[handle] = at;
        return Task.CompletedTask;
    }

    public Task<IReadOnlyDictionary<string, DateTimeOffset>> GetLastOnlineAsync(
        IReadOnlyCollection<string> handles, CancellationToken ct = default)
    {
        var result = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
        foreach (var handle in handles)
            if (lastOnline.TryGetValue(handle, out var at)) result[handle] = at;
        return Task.FromResult<IReadOnlyDictionary<string, DateTimeOffset>>(result);
    }

    public Task DeleteLastOnlineAsync(string handle, CancellationToken ct = default)
    {
        lastOnline.TryRemove(handle, out _);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<StoredAdmin>> ListAdminsAsync(CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<StoredAdmin>>(admins.Values.ToArray());

    public Task<bool> AddAdminAsync(string fingerprint, DateTimeOffset addedAt, CancellationToken ct = default)
        => Task.FromResult(admins.TryAdd(fingerprint, new StoredAdmin(fingerprint, false, addedAt)));

    public Task<AdminRemoveOutcome> RemoveAdminAsync(string fingerprint, CancellationToken ct = default)
    {
        if (!admins.TryGetValue(fingerprint, out var admin)) return Task.FromResult(AdminRemoveOutcome.NotFound);
        if (admin.Owner) return Task.FromResult(AdminRemoveOutcome.Owner);
        return Task.FromResult(admins.TryRemove(new KeyValuePair<string, StoredAdmin>(fingerprint, admin))
            ? AdminRemoveOutcome.Removed
            : AdminRemoveOutcome.NotFound);
    }

    /// <summary>
    /// Tests only: puts an admin record on the list as a Relay owner would by hand, including owner admins.
    /// </summary>
    public void PutAdminRecord(StoredAdmin admin)
    {
        ArgumentNullException.ThrowIfNull(admin);
        admins[admin.Fingerprint] = admin;
    }

    private static void Purge(List<StoredInboxItem> list, DateTimeOffset now)
        => list.RemoveAll(item => item.ExpiresAt <= now);
}
