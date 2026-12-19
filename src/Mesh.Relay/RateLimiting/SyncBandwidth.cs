using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Mesh.Relay.Storage;
using Mesh.Shared;

namespace Mesh.Relay.RateLimiting;

public sealed record SyncRate(long BytesPerSecond)
{
    public const long DefaultBytesPerSecond = 4 * 1024 * 1024;

    public static SyncRate FromConfiguration(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return new(DefaultBytesPerSecond);
        if (!long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var rate)
            || rate is <= 0 or > RelayAdminMediaPolicy.MaxRate)
            throw new InvalidOperationException($"MESH_SYNC_BYTES_PER_SECOND must be a whole number from 1 to {RelayAdminMediaPolicy.MaxRate} bytes per second.");
        return new(rate);
    }
}

/// <summary>One live allowance per account on this Relay. No allowance or revision belongs to a socket.</summary>
public sealed class SyncBandwidth(IRelayStore store, IRelayAdminStore audit, TimeProvider clock, SyncRate defaults)
{
    private readonly ConcurrentDictionary<string, SyncBudget> accounts = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim load = new(1, 1);
    private readonly SemaphoreSlim edits = new(1, 1);

    public async ValueTask<SyncBudget> ForAsync(string handle, CancellationToken ct)
    {
        var key = MessagesV2Protocol.NormalizeHandle(handle);
        if (accounts.TryGetValue(key, out var budget)) return budget;
        await load.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (accounts.TryGetValue(key, out budget)) return budget;
            var rate = await store.GetSyncBytesPerSecondAsync(key, ct).ConfigureAwait(false);
            return accounts[key] = new SyncBudget(clock, rate, defaults.BytesPerSecond);
        }
        finally { load.Release(); }
    }

    public void Forget(string handle) => accounts.TryRemove(MessagesV2Protocol.NormalizeHandle(handle), out _);

    public async Task<RelayAdminSyncPolicy> SetAsync(StoredAdmin admin, RelayAdminSyncRequest request, CancellationToken ct)
    {
        var handle = MessagesV2Protocol.NormalizeHandle(request.Handle);
        var rate = request.SyncBytesPerSecond;
        if (handle.Length == 0 || string.IsNullOrWhiteSpace(request.Revision))
            throw new ArgumentException("An account and its sync policy revision are required.");
        if (rate is <= 0 or > RelayAdminMediaPolicy.MaxRate)
            throw new ArgumentException("Choose a positive sync bandwidth in whole bytes per second.");
        var id = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
            $"sync|{admin.Fingerprint}|{request.OperationId}")));
        var action = rate.HasValue ? RelayAdminApi.SyncSetAction : RelayAdminApi.SyncResetAction;
        await edits.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            // The signed response cache expires. Consult the durable operation before comparing revisions.
            if (await audit.FindAuditAsync(id, ct).ConfigureAwait(false) is { } previous)
            {
                if (previous.Target != handle || previous.Action != action || previous.After != Setting(rate))
                    throw new ArgumentException("This operation id was used for another change.");
                return new RelayAdminSyncPolicy(rate, defaults.BytesPerSecond, id);
            }
            if (await store.GetHandleAsync(handle, ct).ConfigureAwait(false) is null)
                throw new ArgumentException("Account not found.");
            var budget = await ForAsync(handle, ct).ConfigureAwait(false);
            var before = budget.Policy;
            if (before.Revision != request.Revision)
                throw new ArgumentException("Sync bandwidth changed. Review the current value and try again.");
            var entry = new StoredAuditEntry(id, clock.GetUtcNow(), admin.Fingerprint, "", action,
                handle, Setting(before.SyncBytesPerSecond), Setting(rate), request.OperationId);
            ct.ThrowIfCancellationRequested();
            await store.SetSyncBytesPerSecondAsync(handle, rate).ConfigureAwait(false);
            try { await audit.AppendAuditAsync(entry).ConfigureAwait(false); }
            catch
            {
                if (await audit.FindAuditAsync(id).ConfigureAwait(false) is null)
                {
                    await store.SetSyncBytesPerSecondAsync(handle, before.SyncBytesPerSecond).ConfigureAwait(false);
                    throw;
                }
            }
            budget.Change(rate, id);
            return budget.Policy;
        }
        finally { edits.Release(); }
    }

    private static string Setting(long? rate) => rate is { } bytes
        ? bytes.ToString(CultureInfo.InvariantCulture) + " B/s" : "Relay default";
}

public sealed class SyncBudget : ByteBudget<RelayAdminSyncPolicy>
{
    private readonly TimeProvider time;
    private readonly Queue<(string Device, long Start, int Wait)> waiting = new();
    private long forwarded;
    public long ForwardedBytes => Interlocked.Read(ref forwarded);
    public int WriteBytes => (int)Math.Clamp(Policy.EffectiveBytesPerSecond / 8, 1, OnlineReplicationLimits.SyncWriteBytes);

    public SyncBudget(TimeProvider clock, long? rate, long inherited)
        : base(clock, new(rate, inherited, Guid.NewGuid().ToString("N")), static policy => policy.EffectiveBytesPerSecond)
        => time = clock;

    public void Change(long? rate, string revision) => ChangePolicy(Policy with { SyncBytesPerSecond = rate, Revision = revision });

    // Do not hold SignalR's invocation lane while waiting for credit. Only a device and a short
    // turn deadline are retained, never a payload. A disconnected sender cannot block the queue.
    public OnlineRelaySendResult? Reserve(string device, int bytes)
    {
        lock (Gate)
        {
            var rate = Policy.EffectiveBytesPerSecond;
            var quantum = WriteBytes;
            if (bytes > rate)
                return new(false, OnlineRelaySendCodes.RateLimited, 1, quantum);
            while (waiting.TryPeek(out var first) && time.GetElapsedTime(first.Start).TotalMilliseconds > first.Wait + 250)
                waiting.Dequeue();
            if (waiting.TryPeek(out var head) && head.Device != device)
            {
                var delay = Math.Clamp(head.Wait - (int)time.GetElapsedTime(head.Start).TotalMilliseconds, 2, 125);
                if (!waiting.Any(w => w.Device == device)) waiting.Enqueue((device, time.GetTimestamp(), delay));
                return new(false, OnlineRelaySendCodes.RateLimited, delay, quantum);
            }
            if (TryTake(bytes, out _, out var wait) == bytes)
            {
                if (waiting.Count > 0) waiting.Dequeue();
                return null;
            }
            var ms = Math.Clamp((int)Math.Ceiling(wait.TotalMilliseconds), 1, 1000);
            if (waiting.Count == 0) waiting.Enqueue((device, time.GetTimestamp(), ms));
            return new(false, OnlineRelaySendCodes.RateLimited, bytes > quantum ? 1 : ms, quantum);
        }
    }

    internal void Delivered(int bytes) => Interlocked.Add(ref forwarded, bytes);
}
