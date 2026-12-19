using Mesh.Relay.Backplane;
using Mesh.Relay.Hub;
using Mesh.Relay.Storage;
using Mesh.Relay.RateLimiting;
using Mesh.Shared;

namespace Mesh.Relay.Messages;

/// <summary>
/// What Mesh Admin does on the Relay. Admins are Mesh Admin key fingerprints on the admin list, which
/// the admin endpoint checks on every request. For a scope of accounts and UTC months, admins see
/// accounts with usage and estimated inbox cost, switch inboxes, delete accounts and manage the admin
/// list. Every change is audited with the admin's fingerprint and the operation id.
/// </summary>
public sealed class RelayAdminCenter(
    IRelayStore store,
    IInboxStore inbox,
    IRelayAdminStore adminStore,
    RelayUsageMeter usage,
    RelayLastOnline lastOnline,
    ConnectionRegistry registry,
    IBackplane backplane,
    RelayMessagingOptions options,
    TimeProvider clock,
    ILogger<RelayAdminCenter> logger,
    MediaBandwidth? media = null,
    SyncBandwidth? sync = null)
{
    private int InboxTtlHours => (int)Math.Round(options.InboxTtl.TotalHours);

    /// <summary>The admin with this fingerprint, or null. The list is read every time, so changes apply at once.</summary>
    public async Task<StoredAdmin?> FindAdminAsync(string fingerprint, CancellationToken ct)
        => (await adminStore.ListAdminsAsync(ct).ConfigureAwait(false))
            .FirstOrDefault(admin => string.Equals(admin.Fingerprint, fingerprint, StringComparison.Ordinal));

    public RelayAdminStatus Status(StoredAdmin admin)
    {
        ArgumentNullException.ThrowIfNull(admin);
        return new RelayAdminStatus(RelayAdminApi.Version, admin.Fingerprint, admin.Owner,
            options.CostPerMillionRequestUnits, InboxTtlHours, usage.CurrentMonth, Announcements: false, MediaBandwidth: media is not null,
            SyncBandwidth: sync is not null);
    }

    /// <summary>The caller's own inbox switch, for the Inbox row in Mesh Settings.</summary>
    public MessageV2InboxStatus InboxStatus(StoredHandle caller)
    {
        ArgumentNullException.ThrowIfNull(caller);
        return new MessageV2InboxStatus(caller.InboxEnabled, InboxTtlHours);
    }

    public Task<RelayAdminMediaPolicy> SetMediaBandwidthAsync(
        StoredAdmin admin, RelayAdminMediaRequest request, CancellationToken ct)
    {
        RequireOperationId(request.OperationId);
        if (media is null) throw new ArgumentException("Media bandwidth is unavailable on this Relay.");
        return media.SetAsync(admin, request, ct);
    }

    public Task<RelayAdminSyncPolicy> SetSyncBandwidthAsync(
        StoredAdmin admin, RelayAdminSyncRequest request, CancellationToken ct)
    {
        RequireOperationId(request.OperationId);
        if (sync is null) throw new ArgumentException("Sync bandwidth is unavailable on this Relay.");
        return sync.SetAsync(admin, request, ct);
    }

    // ---- Accounts and totals -------------------------------------------------------------------

    public async Task<RelayAdminAccountPage> AccountsAsync(RelayAdminAccountsRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var view = await LoadScopeAsync(request.Scope, ct).ConfigureAwait(false);
        var matches = Search(view.Accounts, request.Search);
        if (request.HandlesOnly)
            return new RelayAdminAccountPage(Array.Empty<RelayAdminAccount>(), null, matches.Count,
                matches.Select(account => account.Handle).ToArray());

        var take = Math.Clamp(request.Max, 1, RelayAdminApi.MaxPageSize);
        var after = request.Cursor ?? "";
        var page = matches.Where(account => string.CompareOrdinal(account.Handle, after) > 0).Take(take + 1).ToList();
        var more = page.Count > take;
        if (more) page.RemoveAt(page.Count - 1);
        var saved = await adminStore.GetLastOnlineAsync(page.Select(account => account.Handle).ToArray(), ct)
            .ConfigureAwait(false);
        var rows = new List<RelayAdminAccount>(page.Count);
        foreach (var account in page)
            rows.Add(await ToRowAsync(account, view, saved.TryGetValue(account.Handle, out var at) ? at : null, ct)
                .ConfigureAwait(false));
        return new RelayAdminAccountPage(rows, more ? page[^1].Handle : null, matches.Count);
    }

    /// <summary>Totals for the scope; they equal the sum of its account rows.</summary>
    public async Task<RelayAdminTotals> TotalsAsync(RelayAdminScope? scope, CancellationToken ct)
    {
        var view = await LoadScopeAsync(scope, ct).ConfigureAwait(false);
        long writes = 0, reads = 0, deletes = 0, bytes = 0, waitingBytes = 0;
        int inboxOn = 0, waitingCount = 0;
        double requestUnits = 0, cost = 0;
        foreach (var account in view.Accounts)
        {
            var total = view.UsageByAccount.GetValueOrDefault(account.Handle, RelayUsage.Zero);
            writes += total.InboxWrites;
            reads += total.InboxReads;
            deletes += total.InboxDeletes;
            bytes += total.BytesWritten;
            requestUnits += Math.Round(total.RequestUnits, 2);
            cost += RelayAdminApi.EstimatedCostUsd(total.RequestUnits, options.CostPerMillionRequestUnits);
            if (account.InboxEnabled) inboxOn++;
            if (view.Waiting.TryGetValue(account.Handle, out var waiting))
            {
                waitingCount += waiting.Count;
                waitingBytes += waiting.Bytes;
            }
        }

        var months = view.UsageByMonth
            .Select(entry => new RelayAdminMonthTotals(entry.Key, entry.Value.InboxWrites, entry.Value.InboxReads,
                entry.Value.InboxDeletes, entry.Value.BytesWritten, Math.Round(entry.Value.RequestUnits, 2),
                RelayAdminApi.EstimatedCostUsd(entry.Value.RequestUnits, options.CostPerMillionRequestUnits)))
            .ToArray();
        return new RelayAdminTotals(view.Accounts.Count, inboxOn, waitingCount, waitingBytes, writes, reads, deletes, bytes,
            Math.Round(requestUnits, 2), Math.Round(cost, 6), months);
    }

    // ---- Changes ---------------------------------------------------------------------------------

    public async Task<RelayAdminBatchResult> SetInboxAsync(StoredAdmin admin, RelayAdminInboxRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(request);
        var handles = Batch(request.OperationId, request.Handles);
        var results = new List<RelayAdminItemResult>(handles.Count);
        foreach (var key in handles)
        {
            try
            {
                var account = await store.GetHandleAsync(key, ct).ConfigureAwait(false);
                if (account is null)
                {
                    results.Add(new RelayAdminItemResult(key, RelayAdminOutcomes.Failed, "Account not found."));
                    continue;
                }
                if (account.InboxEnabled == request.Enabled)
                {
                    results.Add(new RelayAdminItemResult(key, RelayAdminOutcomes.Unchanged, null, request.Enabled));
                    continue;
                }
                if (!await store.SetInboxEnabledAsync(key, request.Enabled, ct).ConfigureAwait(false))
                {
                    results.Add(new RelayAdminItemResult(key, RelayAdminOutcomes.Failed, "Account not found."));
                    continue;
                }
                await AuditAsync(admin, request.OperationId,
                    request.Enabled ? RelayAdminApi.InboxEnableAction : RelayAdminApi.InboxDisableAction, key,
                    request.Enabled ? "off" : "on", request.Enabled ? "on" : "off", ct).ConfigureAwait(false);
                logger.LogInformation("admin {Admin} switched the inbox of {Handle} {State}",
                    RelayAdminApi.ShortFingerprint(admin.Fingerprint), key, request.Enabled ? "on" : "off");
                results.Add(new RelayAdminItemResult(key, RelayAdminOutcomes.Changed, null, request.Enabled));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "admin inbox switch failed for {Handle}", key);
                results.Add(new RelayAdminItemResult(key, RelayAdminOutcomes.Failed, "The Relay could not change it."));
            }
        }
        return new RelayAdminBatchResult(request.OperationId, results);
    }

    /// <summary>
    /// Deletes accounts from the relay: each registration with its devices and push tokens, invites, rate
    /// policy, waiting messages, published services and last-online time. Open sockets stop acting as the
    /// account at once. Reserved system accounts are skipped. A device that still holds an account's keys
    /// can register the name again: it is not a ban.
    /// </summary>
    public async Task<RelayAdminBatchResult> DeleteAsync(StoredAdmin admin, RelayAdminDeleteRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(request);
        var handles = Batch(request.OperationId, request.Handles);
        IReadOnlyList<StoredService>? services = null;
        var results = new List<RelayAdminItemResult>(handles.Count);
        foreach (var key in handles)
        {
            if (ReservedHandles.IsReserved(key))
            {
                results.Add(new RelayAdminItemResult(key, RelayAdminOutcomes.Skipped, "System account."));
                continue;
            }
            try
            {
                var account = await store.GetHandleAsync(key, ct).ConfigureAwait(false);
                if (account is null || !await store.DeleteHandleAsync(key, ct).ConfigureAwait(false))
                {
                    results.Add(new RelayAdminItemResult(key, RelayAdminOutcomes.Unchanged, "Already deleted."));
                    continue;
                }

                var waiting = await inbox.DeleteAllAsync(key, ct).ConfigureAwait(false);
                services ??= await store.ListServicesAsync(null, ct).ConfigureAwait(false);
                var removedServices = 0;
                foreach (var service in services)
                    if (string.Equals(MessagesV2Protocol.NormalizeHandle(service.Handle), key, StringComparison.Ordinal)
                        && await store.RemoveServiceAsync(service.Handle, service.ServiceId, ct).ConfigureAwait(false))
                        removedServices++;
                await ForgetDeletedAccountAsync(key, ct).ConfigureAwait(false);
                await AuditAsync(admin, request.OperationId, RelayAdminApi.DeleteAction, key,
                    account.DevicePublicKeys.Count == 1 ? "1 device" : $"{account.DevicePublicKeys.Count} devices", "deleted", ct)
                    .ConfigureAwait(false);
                logger.LogInformation("admin {Admin} deleted {Handle} ({Waiting} waiting messages, {Services} services)",
                    RelayAdminApi.ShortFingerprint(admin.Fingerprint), key, waiting, removedServices);
                results.Add(new RelayAdminItemResult(key, RelayAdminOutcomes.Changed));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                logger.LogWarning(ex, "admin delete failed for {Handle}", key);
                results.Add(new RelayAdminItemResult(key, RelayAdminOutcomes.Failed, "The Relay could not delete it."));
            }
        }
        return new RelayAdminBatchResult(request.OperationId, results);
    }

    /// <summary>
    /// After an account is deleted: its open sockets on this instance stop acting as it, so they cannot
    /// mark it online again, and its last-online time is removed.
    /// </summary>
    public async Task ForgetDeletedAccountAsync(string key, CancellationToken ct = default)
    {
        await MeshRouter.ForgetPresenceAsync(registry, backplane, key).ConfigureAwait(false);
        lastOnline.Forget(key);
        media?.Forget(key);
        sync?.Forget(key);
        await adminStore.DeleteLastOnlineAsync(key, ct).ConfigureAwait(false);
    }

    // ---- Audit -----------------------------------------------------------------------------------

    /// <summary>Newest first, for the scope's accounts (all targets when it has none) and months.</summary>
    public async Task<RelayAdminAuditPage> AuditAsync(RelayAdminAuditRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(request);
        var scope = request.Scope ?? new RelayAdminScope();
        var (months, allTime) = Timeframe(scope);
        var targets = scope.AllAccounts ? null : ScopeHandles(scope);
        var page = await adminStore.ListAuditAsync(new AuditQuery(
            targets,
            allTime ? null : RelayAdminApi.MonthStart(months[0]),
            allTime ? null : RelayAdminApi.MonthStart(months[^1]).AddMonths(1),
            request.Cursor,
            Math.Clamp(request.Max, 1, RelayAdminApi.MaxPageSize)), ct).ConfigureAwait(false);
        return new RelayAdminAuditPage(page.Entries.Select(ToApi).ToArray(), page.NextCursor);
    }

    // ---- Admin list ------------------------------------------------------------------------------

    public async Task<IReadOnlyList<RelayAdminListEntry>> ListAdminsAsync(CancellationToken ct)
        => (await adminStore.ListAdminsAsync(ct).ConfigureAwait(false))
            .OrderByDescending(admin => admin.Owner)
            .ThenBy(admin => admin.AddedAt ?? DateTimeOffset.MinValue)
            .ThenBy(admin => admin.Fingerprint, StringComparer.Ordinal)
            .Select(admin => new RelayAdminListEntry(admin.Fingerprint, admin.Owner, admin.AddedAt))
            .ToArray();

    /// <summary>Adds an admin by fingerprint. Admins added here are never owners.</summary>
    public async Task<RelayAdminChangeResult> AddAdminAsync(StoredAdmin admin, RelayAdminAddRequest request, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(admin);
        ArgumentNullException.ThrowIfNull(request);
        RequireOperationId(request.OperationId);
        var fingerprint = RelayAdminApi.NormalizeFingerprint(request.Fingerprint);
        if (!RelayAdminApi.IsFingerprint(fingerprint))
            return new RelayAdminChangeResult(false, "A fingerprint is 64 hex characters.");
        if (!await adminStore.AddAdminAsync(fingerprint, clock.GetUtcNow(), ct).ConfigureAwait(false))
            return new RelayAdminChangeResult(false, "Already an admin.");
        await AuditAsync(admin, request.OperationId, RelayAdminApi.AdminAddAction, fingerprint, "", "admin", ct)
            .ConfigureAwait(false);
        logger.LogInformation("admin {Admin} added admin {Fingerprint}",
            RelayAdminApi.ShortFingerprint(admin.Fingerprint), RelayAdminApi.ShortFingerprint(fingerprint));
        return new RelayAdminChangeResult(true);
    }

    /// <summary>Removes an admin. Owner admins are refused; only Relay owners remove them, by hand.</summary>
    public async Task<RelayAdminChangeResult> RemoveAdminAsync(
        StoredAdmin admin, string? operationId, string? fingerprint, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(admin);
        RequireOperationId(operationId);
        var key = RelayAdminApi.NormalizeFingerprint(fingerprint);
        if (!RelayAdminApi.IsFingerprint(key)) return new RelayAdminChangeResult(false, "Not an admin.");
        switch (await adminStore.RemoveAdminAsync(key, ct).ConfigureAwait(false))
        {
            case AdminRemoveOutcome.NotFound:
                return new RelayAdminChangeResult(false, "Not an admin.");
            case AdminRemoveOutcome.Owner:
                return new RelayAdminChangeResult(false, "Owner admins can't be removed.");
        }
        await AuditAsync(admin, operationId!, RelayAdminApi.AdminRemoveAction, key, "admin", "", ct).ConfigureAwait(false);
        logger.LogInformation("admin {Admin} removed admin {Fingerprint}",
            RelayAdminApi.ShortFingerprint(admin.Fingerprint), RelayAdminApi.ShortFingerprint(key));
        return new RelayAdminChangeResult(true);
    }

    // ---- Scope -----------------------------------------------------------------------------------

    /// <summary>The accounts in a scope with their usage over its months, current waiting messages and monthly totals.</summary>
    private sealed record ScopeView(
        IReadOnlyList<StoredHandleSummary> Accounts,
        IReadOnlyDictionary<string, RelayUsage> UsageByAccount,
        IReadOnlyDictionary<string, RelayUsage> UsageByMonth,
        IReadOnlyDictionary<string, InboxStats> Waiting);

    private async Task<ScopeView> LoadScopeAsync(RelayAdminScope? scope, CancellationToken ct)
    {
        scope ??= new RelayAdminScope();
        var (months, allTime) = Timeframe(scope);
        IEnumerable<StoredHandleSummary> accounts = await store.ListHandleSummariesAsync(ct).ConfigureAwait(false);
        if (!scope.AllAccounts)
        {
            var wanted = ScopeHandles(scope).ToHashSet(StringComparer.Ordinal);
            accounts = accounts.Where(account => wanted.Contains(account.Handle));
        }

        // Usage saved in the store plus what this instance has not flushed yet. An account is in a
        // timeframe when it was online or used the inbox in at least one of its months.
        var monthSet = allTime ? null : months.ToHashSet(StringComparer.Ordinal);
        var usageByKey = new Dictionary<(string Month, string Handle), RelayUsage>();
        var active = new HashSet<string>(StringComparer.Ordinal);
        void Add(string month, string handle, RelayUsage value, bool online)
        {
            if (monthSet is not null && !monthSet.Contains(month)) return;
            usageByKey[(month, handle)] = usageByKey.GetValueOrDefault((month, handle), RelayUsage.Zero).Add(value);
            if (online || !value.IsZero) active.Add(handle);
        }
        foreach (var record in await adminStore.ListUsageAsync(allTime ? null : months, ct).ConfigureAwait(false))
            Add(record.Month, record.Handle, record.Usage, record.Online);
        foreach (var (month, handle, value) in usage.PendingAll()) Add(month, handle, value, false);
        foreach (var (month, handle) in lastOnline.PendingOnlineMonths()) Add(month, handle, RelayUsage.Zero, true);
        if (!allTime) accounts = accounts.Where(account => active.Contains(account.Handle));

        var inScope = accounts.OrderBy(account => account.Handle, StringComparer.Ordinal).ToArray();
        var inScopeHandles = inScope.Select(account => account.Handle).ToHashSet(StringComparer.Ordinal);
        var byAccount = new Dictionary<string, RelayUsage>(StringComparer.Ordinal);
        var byMonth = new SortedDictionary<string, RelayUsage>(StringComparer.Ordinal);
        foreach (var month in months) byMonth[month] = RelayUsage.Zero;
        foreach (var ((month, handle), value) in usageByKey)
        {
            if (!inScopeHandles.Contains(handle)) continue;
            byAccount[handle] = byAccount.GetValueOrDefault(handle, RelayUsage.Zero).Add(value);
            byMonth[month] = byMonth.GetValueOrDefault(month, RelayUsage.Zero).Add(value);
        }
        var waiting = await inbox.GetAllStatsAsync(clock.GetUtcNow(), ct).ConfigureAwait(false);
        return new ScopeView(inScope, byAccount, byMonth, waiting);
    }

    /// <summary>The scope's months, oldest first, or all time.</summary>
    private static (IReadOnlyList<string> Months, bool AllTime) Timeframe(RelayAdminScope scope)
    {
        if (scope.AllTime) return (Array.Empty<string>(), true);
        var from = string.IsNullOrWhiteSpace(scope.From) ? scope.To!.Trim() : scope.From.Trim();
        var to = string.IsNullOrWhiteSpace(scope.To) ? from : scope.To.Trim();
        if (!RelayAdminApi.TryParseMonth(from, out var start) || !RelayAdminApi.TryParseMonth(to, out var end))
            throw new ArgumentException("Months are written yyyy-MM.");
        if (end < start) (from, to, start, end) = (to, from, end, start);
        if ((end.Year - start.Year) * 12 + end.Month - start.Month >= RelayAdminApi.MaxScopeMonths)
            throw new ArgumentException($"A timeframe is at most {RelayAdminApi.MaxScopeMonths} months.");
        return (RelayAdminApi.MonthsBetween(from, to), false);
    }

    private static IReadOnlyList<string> ScopeHandles(RelayAdminScope scope)
    {
        if (scope.Handles!.Count > RelayAdminApi.MaxScopeHandles)
            throw new ArgumentException($"A scope has at most {RelayAdminApi.MaxScopeHandles} accounts.");
        return scope.Handles.Select(MessagesV2Protocol.NormalizeHandle)
            .Where(handle => handle.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
    }

    private static List<StoredHandleSummary> Search(IReadOnlyList<StoredHandleSummary> accounts, string? search)
    {
        var needle = (search ?? "").Trim().TrimStart('@');
        return needle.Length == 0
            ? accounts.ToList()
            : accounts.Where(account => account.Handle.Contains(needle, StringComparison.OrdinalIgnoreCase)
                                        || account.DisplayName?.Contains(needle, StringComparison.OrdinalIgnoreCase) == true)
                .ToList();
    }

    private async Task<RelayAdminAccount> ToRowAsync(
        StoredHandleSummary account, ScopeView view, DateTimeOffset? savedLastOnline, CancellationToken ct)
    {
        var total = view.UsageByAccount.GetValueOrDefault(account.Handle, RelayUsage.Zero);
        var waiting = view.Waiting.TryGetValue(account.Handle, out var stats) ? stats : new InboxStats(0, 0);
        var online = registry.ConnectionsFor(account.Handle).Count > 0
                     || await backplane.GetInstanceForAsync(account.Handle, ct).ConfigureAwait(false) is not null;
        return new RelayAdminAccount(
            account.Handle,
            account.DisplayName,
            account.RegisteredAt,
            account.Devices,
            account.InboxEnabled,
            waiting.Count,
            waiting.Bytes,
            total.InboxWrites,
            total.InboxReads,
            total.InboxDeletes,
            total.BytesWritten,
            Math.Round(total.RequestUnits, 2),
            RelayAdminApi.EstimatedCostUsd(total.RequestUnits, options.CostPerMillionRequestUnits),
            online,
            Latest(savedLastOnline, lastOnline.Pending(account.Handle)),
            media is null ? null : (await media.ForAsync(account.Handle, ct).ConfigureAwait(false)).Policy,
            sync is null ? null : (await sync.ForAsync(account.Handle, ct).ConfigureAwait(false)).Policy);
    }

    private static IReadOnlyList<string> Batch(string? operationId, IReadOnlyList<string>? handles)
    {
        RequireOperationId(operationId);
        if (handles is null || handles.Count == 0) throw new ArgumentException("No accounts.");
        if (handles.Count > RelayAdminApi.MaxBatch)
            throw new ArgumentException($"At most {RelayAdminApi.MaxBatch} accounts per call.");
        return handles.Select(MessagesV2Protocol.NormalizeHandle)
            .Where(handle => handle.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
    }

    private static void RequireOperationId(string? operationId)
    {
        if (!MessagesV2Protocol.IsValidId(operationId)) throw new ArgumentException("An operation id is required.");
    }

    private Task AuditAsync(StoredAdmin admin, string operationId, string action, string target, string before,
        string after, CancellationToken ct)
        => adminStore.AppendAuditAsync(new StoredAuditEntry(Guid.NewGuid().ToString("n"), clock.GetUtcNow(),
            admin.Fingerprint, "", action, target, before, after, operationId), ct);

    private static RelayAdminAuditEntry ToApi(StoredAuditEntry entry)
    {
        // Entries written before Mesh Admin name an admin handle and its device.
        var legacy = !string.IsNullOrEmpty(entry.AdminDevice);
        return new RelayAdminAuditEntry(entry.Id, entry.At, legacy ? null : entry.Admin, legacy ? entry.Admin : null,
            entry.Action, entry.Target, entry.Before, entry.After, entry.OperationId);
    }

    private static DateTimeOffset? Latest(DateTimeOffset? saved, DateTimeOffset? pending)
        => saved is null || pending > saved ? pending : saved;
}
