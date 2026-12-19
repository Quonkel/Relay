using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Mesh.Shared;
using Microsoft.Azure.Cosmos;

namespace Mesh.Relay.Storage;

/// <summary>
/// Messages v2 inbox, and in "relay-admin": monthly usage with online months, last-online times, the
/// audit log and the admin list (partition "admins", one item per Mesh Admin key fingerprint).
/// </summary>
public sealed partial class CosmosRelayStore : IInboxStore, IRelayAdminStore
{
    public const string InboxContainerName = "inbox";
    public const string AdminContainerName = "relay-admin";
    public const string AdminsPartition = "admins";
    private const string AuditPartition = "audit";
    private const string LastOnlinePartition = "lastonline";
    private const string UsagePartitionPrefix = "usage.";

    public async Task<bool> SetInboxEnabledAsync(string handle, bool enabled, CancellationToken ct = default)
    {
        var key = NormalizeHandle(handle);
        if (await GetHandleAsync(key, ct).ConfigureAwait(false) is null) return false;
        await MutateHandleAsync(key, doc => doc.InboxDisabled = !enabled, ct).ConfigureAwait(false);
        return true;
    }

    public async Task<IReadOnlyList<StoredHandleSummary>> ListHandleSummariesAsync(CancellationToken ct = default)
    {
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var definition = new QueryDefinition(
            "SELECT c.handle, c.displayName, c.registeredAt, ARRAY_LENGTH(c.devicePublicKeys) AS devices, c.inboxDisabled " +
            "FROM c WHERE NOT IS_DEFINED(c.deleting) OR c.deleting = false");
        var accounts = new List<StoredHandleSummary>();
        using var iterator = handlesContainer.GetItemQueryIterator<HandleSummaryDoc>(definition);
        while (iterator.HasMoreResults)
            foreach (var doc in await iterator.ReadNextAsync(ct).ConfigureAwait(false))
                if (!string.IsNullOrWhiteSpace(doc.Handle))
                    accounts.Add(ToSummary(doc));
        return accounts;
    }

    public async Task<InboxPutResult> PutAsync(StoredInboxItem item, InboxLimits limits, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(item);
        ArgumentNullException.ThrowIfNull(limits);
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var partition = new PartitionKey(item.Handle);
        var counts = new QueryDefinition(
                "SELECT COUNT(1) AS n, SUM(c.bytes) AS b, SUM(c.fromHandle = @from ? 1 : 0) AS s FROM c WHERE c.expiresAtMs > @now")
            .WithParameter("@from", item.FromHandle)
            .WithParameter("@now", item.AcceptedAt.ToUnixTimeMilliseconds());
        double charge = 0;
        InboxCounts? totals = null;
        using (var iterator = inboxContainer.GetItemQueryIterator<InboxCounts>(
                   counts, requestOptions: new QueryRequestOptions { PartitionKey = partition }))
        {
            while (iterator.HasMoreResults)
            {
                var page = await iterator.ReadNextAsync(ct).ConfigureAwait(false);
                charge += page.RequestCharge;
                totals ??= page.FirstOrDefault();
            }
        }

        var count = totals?.N ?? 0;
        var bytes = totals?.B ?? 0;
        var fromSender = totals?.S ?? 0;
        if (count >= limits.MaxItems || bytes + item.Bytes > limits.MaxBytes)
            return new InboxPutResult(InboxPutOutcome.Full, charge);
        if (fromSender >= limits.MaxItemsPerSender)
            return new InboxPutResult(InboxPutOutcome.SenderFull, charge);

        var ttl = Math.Max(1, (int)Math.Ceiling((item.ExpiresAt - item.AcceptedAt).TotalSeconds));
        var doc = new InboxDoc
        {
            Id = ItemKey(item.FromHandle, item.Id),
            Handle = item.Handle,
            EnvelopeId = item.Id,
            FromHandle = item.FromHandle,
            FromDevice = item.FromDevice,
            ToDevices = item.ToDevices.ToList(),
            Class = item.Class,
            Ciphertext = item.Ciphertext,
            AcceptedAtMs = item.AcceptedAt.ToUnixTimeMilliseconds(),
            ExpiresAtMs = item.ExpiresAt.ToUnixTimeMilliseconds(),
            Bytes = item.Bytes,
            Ttl = ttl
        };
        try
        {
            var created = await inboxContainer.CreateItemAsync(doc, partition, cancellationToken: ct).ConfigureAwait(false);
            return new InboxPutResult(InboxPutOutcome.Stored, charge + created.RequestCharge);
        }
        catch (CosmosException ex) when (ex.StatusCode == HttpStatusCode.Conflict)
        {
            return new InboxPutResult(InboxPutOutcome.Duplicate, charge + ex.RequestCharge);
        }
    }

    public async Task<InboxReadResult> ReadAsync(
        string handle, string deviceId, int max, DateTimeOffset now, CancellationToken ct = default)
    {
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var take = Math.Max(1, max);
        var definition = new QueryDefinition(
                "SELECT * FROM c WHERE ARRAY_CONTAINS(c.toDevices, @device) AND c.expiresAtMs > @now " +
                "ORDER BY c.acceptedAtMs OFFSET 0 LIMIT @take")
            .WithParameter("@device", deviceId)
            .WithParameter("@now", now.ToUnixTimeMilliseconds())
            .WithParameter("@take", take + 1);
        var docs = new List<InboxDoc>();
        double charge = 0;
        using var iterator = inboxContainer.GetItemQueryIterator<InboxDoc>(
            definition, requestOptions: new QueryRequestOptions { PartitionKey = new PartitionKey(handle) });
        while (iterator.HasMoreResults && docs.Count <= take)
        {
            var page = await iterator.ReadNextAsync(ct).ConfigureAwait(false);
            charge += page.RequestCharge;
            docs.AddRange(page);
        }
        var items = docs.Take(take).Select(doc => new StoredInboxItem(
            doc.EnvelopeId, doc.Handle, doc.FromHandle, doc.FromDevice, doc.ToDevices, doc.Class, doc.Ciphertext,
            DateTimeOffset.FromUnixTimeMilliseconds(doc.AcceptedAtMs),
            DateTimeOffset.FromUnixTimeMilliseconds(doc.ExpiresAtMs), doc.Bytes)).ToArray();
        return new InboxReadResult(items, docs.Count > take, charge);
    }

    public async Task<(StoredInboxItem? Item, double RequestUnits)> PeekAsync(
        string handle, string deviceId, string inboxRef, DateTimeOffset now, CancellationToken ct = default)
    {
        await EnsureInitAsync(ct).ConfigureAwait(false);
        try
        {
            var read = await inboxContainer.ReadItemAsync<InboxDoc>(inboxRef, new PartitionKey(handle), cancellationToken: ct)
                .ConfigureAwait(false);
            var doc = read.Resource;
            var item = doc.ExpiresAtMs > now.ToUnixTimeMilliseconds() && doc.ToDevices.Contains(deviceId, StringComparer.Ordinal)
                ? new StoredInboxItem(doc.EnvelopeId, doc.Handle, doc.FromHandle, doc.FromDevice, doc.ToDevices, doc.Class,
                    doc.Ciphertext, DateTimeOffset.FromUnixTimeMilliseconds(doc.AcceptedAtMs),
                    DateTimeOffset.FromUnixTimeMilliseconds(doc.ExpiresAtMs), doc.Bytes)
                : null;
            return (item, read.RequestCharge);
        }
        catch (CosmosException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
        {
            return (null, ex.RequestCharge);
        }
    }

    public async Task<InboxDeleteResult> DeleteAsync(
        string handle, string deviceId, IReadOnlyCollection<string> ids, CancellationToken ct = default)
    {
        if (ids.Count == 0) return new InboxDeleteResult(0, 0);
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var partition = new PartitionKey(handle);
        var definition = new QueryDefinition(
                "SELECT c.id FROM c WHERE ARRAY_CONTAINS(@ids, c.envelopeId) AND ARRAY_CONTAINS(c.toDevices, @device)")
            .WithParameter("@ids", ids.ToArray())
            .WithParameter("@device", deviceId);
        double charge = 0;
        var keys = new List<string>();
        using (var iterator = inboxContainer.GetItemQueryIterator<IdOnly>(
                   definition, requestOptions: new QueryRequestOptions { PartitionKey = partition }))
        {
            while (iterator.HasMoreResults)
            {
                var page = await iterator.ReadNextAsync(ct).ConfigureAwait(false);
                charge += page.RequestCharge;
                keys.AddRange(page.Select(item => item.Id));
            }
        }

        var deleted = 0;
        foreach (var key in keys)
        {
            try
            {
                var response = await inboxContainer.DeleteItemAsync<InboxDoc>(key, partition, cancellationToken: ct)
                    .ConfigureAwait(false);
                charge += response.RequestCharge;
                deleted++;
            }
            catch (CosmosException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
            {
                charge += ex.RequestCharge;
            }
        }
        return new InboxDeleteResult(deleted, charge);
    }

    public async Task<InboxStats> GetStatsAsync(string handle, DateTimeOffset now, CancellationToken ct = default)
    {
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var definition = new QueryDefinition("SELECT COUNT(1) AS n, SUM(c.bytes) AS b FROM c WHERE c.expiresAtMs > @now")
            .WithParameter("@now", now.ToUnixTimeMilliseconds());
        using var iterator = inboxContainer.GetItemQueryIterator<InboxCounts>(
            definition, requestOptions: new QueryRequestOptions { PartitionKey = new PartitionKey(handle) });
        InboxCounts? totals = null;
        while (iterator.HasMoreResults)
            totals ??= (await iterator.ReadNextAsync(ct).ConfigureAwait(false)).FirstOrDefault();
        return new InboxStats(totals?.N ?? 0, totals?.B ?? 0);
    }

    public async Task<IReadOnlyDictionary<string, InboxStats>> GetAllStatsAsync(DateTimeOffset now, CancellationToken ct = default)
    {
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var definition = new QueryDefinition("SELECT c.handle, c.bytes FROM c WHERE c.expiresAtMs > @now")
            .WithParameter("@now", now.ToUnixTimeMilliseconds());
        var totals = new Dictionary<string, (int Count, long Bytes)>(StringComparer.Ordinal);
        using var iterator = inboxContainer.GetItemQueryIterator<InboxWaitingDoc>(definition);
        while (iterator.HasMoreResults)
            foreach (var doc in await iterator.ReadNextAsync(ct).ConfigureAwait(false))
            {
                var (count, bytes) = totals.GetValueOrDefault(doc.Handle);
                totals[doc.Handle] = (count + 1, bytes + doc.Bytes);
            }
        return totals.ToDictionary(entry => entry.Key, entry => new InboxStats(entry.Value.Count, entry.Value.Bytes),
            StringComparer.Ordinal);
    }

    public async Task<int> DeleteAllAsync(string handle, CancellationToken ct = default)
    {
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var before = await GetStatsAsync(handle, DateTimeOffset.MinValue, ct).ConfigureAwait(false);
        await DeletePartitionItemsAsync(inboxContainer, new PartitionKey(handle), "SELECT c.id FROM c", ct)
            .ConfigureAwait(false);
        return before.Count;
    }

    public async Task AddUsageAsync(string month, string handle, RelayUsage delta, CancellationToken ct = default)
    {
        if (delta.IsZero) return;
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var pk = UsagePartitionPrefix + month;
        var id = pk + "." + handle;
        var operations = new[]
        {
            PatchOperation.Increment("/inboxWrites", delta.InboxWrites),
            PatchOperation.Increment("/inboxReads", delta.InboxReads),
            PatchOperation.Increment("/inboxDeletes", delta.InboxDeletes),
            PatchOperation.Increment("/bytesWritten", delta.BytesWritten),
            PatchOperation.Increment("/requestUnits", delta.RequestUnits)
        };
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                await adminContainer.PatchItemAsync<UsageDoc>(id, new PartitionKey(pk), operations, cancellationToken: ct)
                    .ConfigureAwait(false);
                return;
            }
            catch (CosmosException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
            {
                try
                {
                    await adminContainer.CreateItemAsync(new UsageDoc
                    {
                        Id = id, Pk = pk, Handle = handle, Month = month,
                        InboxWrites = delta.InboxWrites, InboxReads = delta.InboxReads,
                        InboxDeletes = delta.InboxDeletes, BytesWritten = delta.BytesWritten,
                        RequestUnits = delta.RequestUnits
                    }, new PartitionKey(pk), cancellationToken: ct).ConfigureAwait(false);
                    return;
                }
                catch (CosmosException conflict) when (conflict.StatusCode == HttpStatusCode.Conflict)
                {
                    // Another instance created it first; patch again.
                }
            }
        }
    }

    public async Task<IReadOnlyDictionary<string, RelayUsage>> GetUsageAsync(
        string month, IReadOnlyCollection<string> handles, CancellationToken ct = default)
    {
        var result = new Dictionary<string, RelayUsage>(StringComparer.Ordinal);
        if (handles.Count == 0) return result;
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var definition = new QueryDefinition("SELECT * FROM c WHERE ARRAY_CONTAINS(@handles, c.handle)")
            .WithParameter("@handles", handles.ToArray());
        using var iterator = adminContainer.GetItemQueryIterator<UsageDoc>(
            definition, requestOptions: new QueryRequestOptions { PartitionKey = new PartitionKey(UsagePartitionPrefix + month) });
        while (iterator.HasMoreResults)
            foreach (var doc in await iterator.ReadNextAsync(ct).ConfigureAwait(false))
                result[doc.Handle] = new RelayUsage(
                    doc.InboxWrites, doc.InboxReads, doc.InboxDeletes, doc.BytesWritten, doc.RequestUnits);
        return result;
    }

    public async Task<IReadOnlyList<RelayUsageRecord>> ListUsageAsync(
        IReadOnlyCollection<string>? months, CancellationToken ct = default)
    {
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var records = new List<RelayUsageRecord>();
        if (months is null)
        {
            var all = new QueryDefinition("SELECT * FROM c WHERE STARTSWITH(c.pk, @prefix)")
                .WithParameter("@prefix", UsagePartitionPrefix);
            await ReadUsageAsync(adminContainer.GetItemQueryIterator<UsageDoc>(all), records, ct).ConfigureAwait(false);
            return records;
        }

        foreach (var month in months.Distinct(StringComparer.Ordinal))
            await ReadUsageAsync(adminContainer.GetItemQueryIterator<UsageDoc>(
                new QueryDefinition("SELECT * FROM c"),
                requestOptions: new QueryRequestOptions { PartitionKey = new PartitionKey(UsagePartitionPrefix + month) }),
                records, ct).ConfigureAwait(false);
        return records;
    }

    public async Task MarkOnlineAsync(string month, string handle, CancellationToken ct = default)
    {
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var pk = UsagePartitionPrefix + month;
        var id = pk + "." + handle;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                await adminContainer.PatchItemAsync<UsageDoc>(id, new PartitionKey(pk),
                    [PatchOperation.Set("/online", true)], cancellationToken: ct).ConfigureAwait(false);
                return;
            }
            catch (CosmosException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
            {
                try
                {
                    await adminContainer.CreateItemAsync(
                        new UsageDoc { Id = id, Pk = pk, Handle = handle, Month = month, Online = true },
                        new PartitionKey(pk), cancellationToken: ct).ConfigureAwait(false);
                    return;
                }
                catch (CosmosException conflict) when (conflict.StatusCode == HttpStatusCode.Conflict)
                {
                    // Usage for the month was counted at the same moment; mark it.
                }
            }
        }
    }

    public async Task<StoredAuditEntry?> FindAuditAsync(string id, CancellationToken ct = default)
    {
        await EnsureInitAsync(ct).ConfigureAwait(false);
        try
        {
            var result = await adminContainer.ReadItemAsync<AuditDoc>(
                id, new PartitionKey(AuditPartition), cancellationToken: ct).ConfigureAwait(false);
            return ToEntry(result.Resource);
        }
        catch (CosmosException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }
    }

    private static StoredAuditEntry ToEntry(AuditDoc doc)
        => new(doc.Id, DateTimeOffset.FromUnixTimeMilliseconds(doc.AtMs), doc.Admin, doc.AdminDevice,
            doc.Action, doc.Target, doc.Before, doc.After, doc.OperationId);

    public async Task AppendAuditAsync(StoredAuditEntry entry, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        await EnsureInitAsync(ct).ConfigureAwait(false);
        await adminContainer.CreateItemAsync(new AuditDoc
        {
            Id = entry.Id, Pk = AuditPartition, AtMs = entry.At.ToUnixTimeMilliseconds(), Admin = entry.Admin,
            AdminDevice = entry.AdminDevice, Action = entry.Action, Target = entry.Target,
            Before = entry.Before, After = entry.After, OperationId = entry.OperationId
        }, new PartitionKey(AuditPartition), cancellationToken: ct).ConfigureAwait(false);
    }

    public async Task<AuditPage> ListAuditAsync(AuditQuery query, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var sql = new StringBuilder("SELECT * FROM c WHERE c.atMs >= @from AND c.atMs < @until");
        if (query.Targets is { Count: > 0 }) sql.Append(" AND ARRAY_CONTAINS(@targets, c.target)");
        sql.Append(" ORDER BY c.atMs DESC");
        var definition = new QueryDefinition(sql.ToString())
            .WithParameter("@from", query.From?.ToUnixTimeMilliseconds() ?? 0)
            .WithParameter("@until", query.Until?.ToUnixTimeMilliseconds() ?? long.MaxValue);
        if (query.Targets is { Count: > 0 }) definition = definition.WithParameter("@targets", query.Targets.ToArray());
        var take = Math.Max(1, query.Max);
        var entries = new List<StoredAuditEntry>(take);
        var continuation = DecodeCursor(query.Cursor);
        using var iterator = adminContainer.GetItemQueryIterator<AuditDoc>(definition, continuation,
            new QueryRequestOptions { PartitionKey = new PartitionKey(AuditPartition), MaxItemCount = take });
        continuation = null;
        while (iterator.HasMoreResults && entries.Count == 0)
        {
            var page = await iterator.ReadNextAsync(ct).ConfigureAwait(false);
            entries.AddRange(page.Select(ToEntry));
            continuation = page.ContinuationToken;
        }
        return new AuditPage(entries, string.IsNullOrEmpty(continuation) ? null : EncodeCursor(continuation));
    }

    public async Task SetLastOnlineAsync(string handle, DateTimeOffset at, CancellationToken ct = default)
    {
        await EnsureInitAsync(ct).ConfigureAwait(false);
        await adminContainer.UpsertItemAsync(new LastOnlineDoc
        {
            Id = LastOnlinePartition + "." + handle, Pk = LastOnlinePartition, Handle = handle, AtMs = at.ToUnixTimeMilliseconds()
        }, new PartitionKey(LastOnlinePartition), cancellationToken: ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyDictionary<string, DateTimeOffset>> GetLastOnlineAsync(
        IReadOnlyCollection<string> handles, CancellationToken ct = default)
    {
        var result = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
        if (handles.Count == 0) return result;
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var definition = new QueryDefinition("SELECT * FROM c WHERE ARRAY_CONTAINS(@handles, c.handle)")
            .WithParameter("@handles", handles.ToArray());
        using var iterator = adminContainer.GetItemQueryIterator<LastOnlineDoc>(
            definition, requestOptions: new QueryRequestOptions { PartitionKey = new PartitionKey(LastOnlinePartition) });
        while (iterator.HasMoreResults)
            foreach (var doc in await iterator.ReadNextAsync(ct).ConfigureAwait(false))
                result[doc.Handle] = DateTimeOffset.FromUnixTimeMilliseconds(doc.AtMs);
        return result;
    }

    public async Task DeleteLastOnlineAsync(string handle, CancellationToken ct = default)
    {
        await EnsureInitAsync(ct).ConfigureAwait(false);
        try
        {
            await adminContainer.DeleteItemAsync<LastOnlineDoc>(
                LastOnlinePartition + "." + handle, new PartitionKey(LastOnlinePartition), cancellationToken: ct).ConfigureAwait(false);
        }
        catch (CosmosException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
        {
        }
    }

    public async Task<IReadOnlyList<StoredAdmin>> ListAdminsAsync(CancellationToken ct = default)
    {
        var admins = new Dictionary<string, StoredAdmin>(StringComparer.Ordinal);
        foreach (var (doc, _) in await ReadAdminDocsAsync(ct).ConfigureAwait(false))
        {
            // Relay owners write these by hand: tolerate case and spacing, and read owner only from a JSON true.
            var fingerprint = RelayAdminApi.NormalizeFingerprint(doc.Id);
            if (!RelayAdminApi.IsFingerprint(fingerprint)) continue;
            var admin = new StoredAdmin(fingerprint, doc.IsOwner,
                doc.AddedAtMs is { } ms ? DateTimeOffset.FromUnixTimeMilliseconds(ms) : null);
            if (!admins.TryGetValue(fingerprint, out var existing) || !existing.Owner) admins[fingerprint] = admin;
        }
        return admins.Values.ToArray();
    }

    public async Task<bool> AddAdminAsync(string fingerprint, DateTimeOffset addedAt, CancellationToken ct = default)
    {
        if ((await ListAdminsAsync(ct).ConfigureAwait(false)).Any(admin => admin.Fingerprint == fingerprint)) return false;
        try
        {
            await adminContainer.CreateItemAsync(
                new AdminDoc { Id = fingerprint, Pk = AdminsPartition, AddedAtMs = addedAt.ToUnixTimeMilliseconds() },
                new PartitionKey(AdminsPartition), cancellationToken: ct).ConfigureAwait(false);
            return true;
        }
        catch (CosmosException ex) when (ex.StatusCode == HttpStatusCode.Conflict)
        {
            return false;
        }
    }

    public async Task<AdminRemoveOutcome> RemoveAdminAsync(string fingerprint, CancellationToken ct = default)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            var matches = (await ReadAdminDocsAsync(ct).ConfigureAwait(false))
                .Where(item => RelayAdminApi.NormalizeFingerprint(item.Doc.Id) == fingerprint)
                .ToArray();
            if (matches.Length == 0) return AdminRemoveOutcome.NotFound;
            if (matches.Any(item => item.Doc.IsOwner)) return AdminRemoveOutcome.Owner;
            try
            {
                // The ETag check refuses the delete if a Relay owner made the record an owner in between.
                foreach (var (doc, etag) in matches)
                    await adminContainer.DeleteItemAsync<AdminDoc>(doc.Id, new PartitionKey(AdminsPartition),
                        new ItemRequestOptions { IfMatchEtag = etag }, ct).ConfigureAwait(false);
                return AdminRemoveOutcome.Removed;
            }
            catch (CosmosException ex) when (ex.StatusCode is HttpStatusCode.PreconditionFailed or HttpStatusCode.NotFound)
            {
                // Changed at the same moment: read it again.
            }
        }
        return AdminRemoveOutcome.NotFound;
    }

    private async Task<IReadOnlyList<(AdminDoc Doc, string? ETag)>> ReadAdminDocsAsync(CancellationToken ct)
    {
        await EnsureInitAsync(ct).ConfigureAwait(false);
        var docs = new List<(AdminDoc, string?)>();
        using var iterator = adminContainer.GetItemQueryIterator<AdminDoc>(new QueryDefinition("SELECT * FROM c"),
            requestOptions: new QueryRequestOptions { PartitionKey = new PartitionKey(AdminsPartition) });
        while (iterator.HasMoreResults)
            foreach (var doc in await iterator.ReadNextAsync(ct).ConfigureAwait(false))
                docs.Add((doc, doc.ETag));
        return docs;
    }

    private static async Task ReadUsageAsync(FeedIterator<UsageDoc> iterator, List<RelayUsageRecord> records, CancellationToken ct)
    {
        using (iterator)
        {
            while (iterator.HasMoreResults)
                foreach (var doc in await iterator.ReadNextAsync(ct).ConfigureAwait(false))
                    if (!string.IsNullOrWhiteSpace(doc.Handle) && !string.IsNullOrWhiteSpace(doc.Month))
                        records.Add(new RelayUsageRecord(doc.Month, doc.Handle,
                            new RelayUsage(doc.InboxWrites, doc.InboxReads, doc.InboxDeletes, doc.BytesWritten, doc.RequestUnits),
                            doc.Online));
        }
    }

    private static string EncodeCursor(string continuation)
        => Convert.ToBase64String(Encoding.UTF8.GetBytes(continuation)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string? DecodeCursor(string? cursor)
    {
        if (string.IsNullOrWhiteSpace(cursor)) return null;
        try
        {
            var text = cursor.Replace('-', '+').Replace('_', '/');
            text = text.PadRight(text.Length + (4 - text.Length % 4) % 4, '=');
            return Encoding.UTF8.GetString(Convert.FromBase64String(text));
        }
        catch (FormatException)
        {
            throw new ArgumentException("Invalid cursor.", nameof(cursor));
        }
    }

    /// <summary>Per-sender item key, so one sender cannot pre-empt another sender's envelope id.</summary>
    private static string ItemKey(string fromHandle, string envelopeId) => Mesh.Shared.MessagePushProtocol.InboxRef(fromHandle, envelopeId);

    private sealed class InboxCounts
    {
        [JsonPropertyName("n")] public int N { get; set; }
        [JsonPropertyName("b")] public long B { get; set; }
        [JsonPropertyName("s")] public int S { get; set; }
    }

    private sealed class InboxWaitingDoc
    {
        [JsonPropertyName("handle")] public string Handle { get; set; } = "";
        [JsonPropertyName("bytes")] public int Bytes { get; set; }
    }

    private sealed class InboxDoc
    {
        [JsonPropertyName("id")] public string Id { get; set; } = "";
        [JsonPropertyName("handle")] public string Handle { get; set; } = "";
        [JsonPropertyName("envelopeId")] public string EnvelopeId { get; set; } = "";
        [JsonPropertyName("fromHandle")] public string FromHandle { get; set; } = "";
        [JsonPropertyName("fromDevice")] public string FromDevice { get; set; } = "";
        [JsonPropertyName("toDevices")] public List<string> ToDevices { get; set; } = new();
        [JsonPropertyName("class")] public string Class { get; set; } = "";
        [JsonPropertyName("ciphertext")] public string Ciphertext { get; set; } = "";
        [JsonPropertyName("acceptedAtMs")] public long AcceptedAtMs { get; set; }
        [JsonPropertyName("expiresAtMs")] public long ExpiresAtMs { get; set; }
        [JsonPropertyName("bytes")] public int Bytes { get; set; }
        [JsonPropertyName("ttl")] public int Ttl { get; set; }
    }

    /// <summary>The inbox is on unless an admin switched it off, as in <see cref="ToStored"/>.</summary>
    internal static StoredHandleSummary ToSummary(HandleSummaryDoc doc)
        => new(doc.Handle, doc.DisplayName, doc.RegisteredAt, doc.Devices ?? 0, doc.InboxDisabled != true);

    internal sealed class HandleSummaryDoc
    {
        [JsonPropertyName("handle")] public string Handle { get; set; } = "";
        [JsonPropertyName("displayName")] public string? DisplayName { get; set; }
        [JsonPropertyName("registeredAt")] public DateTimeOffset RegisteredAt { get; set; }
        [JsonPropertyName("devices")] public int? Devices { get; set; }
        [JsonPropertyName("inboxDisabled")] public bool? InboxDisabled { get; set; }
    }

    private sealed class UsageDoc
    {
        [JsonPropertyName("id")] public string Id { get; set; } = "";
        [JsonPropertyName("pk")] public string Pk { get; set; } = "";
        [JsonPropertyName("handle")] public string Handle { get; set; } = "";
        [JsonPropertyName("month")] public string Month { get; set; } = "";
        [JsonPropertyName("inboxWrites")] public long InboxWrites { get; set; }
        [JsonPropertyName("inboxReads")] public long InboxReads { get; set; }
        [JsonPropertyName("inboxDeletes")] public long InboxDeletes { get; set; }
        [JsonPropertyName("bytesWritten")] public long BytesWritten { get; set; }
        [JsonPropertyName("requestUnits")] public double RequestUnits { get; set; }
        [JsonPropertyName("online")] public bool Online { get; set; }
    }

    private sealed class LastOnlineDoc
    {
        [JsonPropertyName("id")] public string Id { get; set; } = "";
        [JsonPropertyName("pk")] public string Pk { get; set; } = "";
        [JsonPropertyName("handle")] public string Handle { get; set; } = "";
        [JsonPropertyName("atMs")] public long AtMs { get; set; }
    }

    private sealed class AuditDoc
    {
        [JsonPropertyName("id")] public string Id { get; set; } = "";
        [JsonPropertyName("pk")] public string Pk { get; set; } = "";
        [JsonPropertyName("atMs")] public long AtMs { get; set; }
        [JsonPropertyName("admin")] public string Admin { get; set; } = "";
        [JsonPropertyName("adminDevice")] public string AdminDevice { get; set; } = "";
        [JsonPropertyName("action")] public string Action { get; set; } = "";
        [JsonPropertyName("target")] public string Target { get; set; } = "";
        [JsonPropertyName("before")] public string Before { get; set; } = "";
        [JsonPropertyName("after")] public string After { get; set; } = "";

        [JsonPropertyName("operationId")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? OperationId { get; set; }
    }

    /// <summary>
    /// <c>{ "id": "&lt;fingerprint&gt;", "pk": "admins", "owner": true }</c>. Relay owners write these by
    /// hand; Mesh Admin adds <c>addedAtMs</c> and never writes <c>owner</c>.
    /// </summary>
    private sealed class AdminDoc
    {
        [JsonPropertyName("id")] public string Id { get; set; } = "";
        [JsonPropertyName("pk")] public string Pk { get; set; } = "";

        [JsonPropertyName("owner")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public JsonElement? Owner { get; set; }

        [JsonPropertyName("addedAtMs")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public long? AddedAtMs { get; set; }

        [JsonPropertyName("_etag")]
        [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        public string? ETag { get; set; }

        [JsonIgnore] public bool IsOwner => Owner is { ValueKind: JsonValueKind.True };
    }
}
