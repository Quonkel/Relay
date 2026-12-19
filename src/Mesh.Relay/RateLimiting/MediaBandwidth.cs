using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Mesh.Relay.Storage;
using Mesh.Shared;

namespace Mesh.Relay.RateLimiting;

/// <summary>One budget per account, never per socket, direction, device or transfer.</summary>
public sealed class MediaBandwidth(IRelayStore store, IRelayAdminStore audit, TimeProvider clock)
{
    private sealed class Account
    {
        public readonly SemaphoreSlim Load = new(1, 1);
        public volatile MediaBudget? Budget;
    }

    private readonly ConcurrentDictionary<string, Account> accounts = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim edits = new(1, 1);

    public async Task<MediaBudget> ForAsync(string handle, CancellationToken ct)
    {
        var key = MessagesV2Protocol.NormalizeHandle(handle);
        var account = accounts.GetOrAdd(key, static _ => new Account());
        if (account.Budget is { } loaded) return loaded;
        await account.Load.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return account.Budget ??= new MediaBudget(clock, await store.GetMediaBytesPerSecondAsync(key, ct).ConfigureAwait(false));
        }
        finally { account.Load.Release(); }
    }

    public void Forget(string handle) => accounts.TryRemove(MessagesV2Protocol.NormalizeHandle(handle), out _);

    public async Task<RelayAdminMediaPolicy> SetAsync(StoredAdmin admin, RelayAdminMediaRequest request, CancellationToken ct)
    {
        var handle = MessagesV2Protocol.NormalizeHandle(request.Handle);
        if (handle.Length == 0) throw new ArgumentException("An account is required.");
        var rate = request.MediaBytesPerSecond;
        if (rate is <= 0 or > RelayAdminMediaPolicy.MaxRate)
            throw new ArgumentException("Choose a positive media bandwidth in whole bytes per second.");

        // The standard signed-operation cache is short-lived. The audit ID also protects concurrent
        // retries and retries after a restart, even if a more recent operation changed the rate.
        var id = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
            $"media|{admin.Fingerprint}|{request.OperationId}")));
        var action = rate.HasValue ? RelayAdminApi.MediaSetAction : RelayAdminApi.MediaResetAction;
        await edits.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (await audit.FindAuditAsync(id, ct).ConfigureAwait(false) is { } previous)
            {
                if (previous.Target != handle || previous.Action != action || previous.After != Setting(rate))
                    throw new ArgumentException("This operation id was used for another change.");
                return new RelayAdminMediaPolicy(rate);
            }
            if (await store.GetHandleAsync(handle, ct).ConfigureAwait(false) is null)
                throw new ArgumentException("Account not found.");
            var budget = await ForAsync(handle, ct).ConfigureAwait(false);
            var before = budget.Policy.MediaBytesPerSecond;
            var entry = new StoredAuditEntry(id, clock.GetUtcNow(), admin.Fingerprint, "", action,
                handle, Setting(before), Setting(rate), request.OperationId);
            ct.ThrowIfCancellationRequested();
            // Once writing starts, finish the audit even if the HTTP client disconnects.
            await store.SetMediaBytesPerSecondAsync(handle, rate).ConfigureAwait(false);
            try
            {
                await audit.AppendAuditAsync(entry).ConfigureAwait(false);
            }
            catch
            {
                if (await audit.FindAuditAsync(id).ConfigureAwait(false) is null)
                {
                    await store.SetMediaBytesPerSecondAsync(handle, before).ConfigureAwait(false);
                    throw;
                }
            }
            budget.Change(rate);
            return budget.Policy;
        }
        finally { edits.Release(); }
    }

    private static string Setting(long? rate) => rate is { } bytes
        ? bytes.ToString(CultureInfo.InvariantCulture) + " B/s" : "Relay default";
}

public sealed class MediaBudget(TimeProvider clock, long? rate)
    : ByteBudget<RelayAdminMediaPolicy>(clock, new(rate), static policy => policy.EffectiveBytesPerSecond)
{
    public void Change(long? rate) => ChangePolicy(new(rate));
}

public abstract class ByteBudget<TPolicy>
{
    private readonly TimeProvider clock;
    private readonly Func<TPolicy, long> effective;
    protected object Gate { get; } = new();
    private long last;
    private double credit;
    private TPolicy policy;
    private TaskCompletionSource changed = new(TaskCreationOptions.RunContinuationsAsynchronously);

    protected ByteBudget(TimeProvider clock, TPolicy initial, Func<TPolicy, long> effective)
    {
        this.clock = clock;
        this.effective = effective;
        policy = Validated(initial);
        last = clock.GetTimestamp();
        credit = effective(policy);
    }

    public TPolicy Policy { get { lock (Gate) return policy; } }

    private TPolicy Validated(TPolicy value)
        => effective(value) is <= 0 or > RelayAdminMediaPolicy.MaxRate
            ? throw new InvalidDataException("Invalid bandwidth policy.") : value;

    internal void Refund(int bytes)
    {
        lock (Gate)
        {
            Refill();
            credit = Math.Min(effective(policy), credit + bytes);
        }
    }

    private void Refill()
    {
        var now = clock.GetTimestamp();
        var rate = effective(policy);
        credit = Math.Min(rate, credit + clock.GetElapsedTime(last, now).TotalSeconds * rate);
        last = now;
    }

    protected void ChangePolicy(TPolicy rate)
    {
        lock (Gate)
        {
            Refill(); // Time since the last slice accrued at the old rate, not the new one.
            policy = Validated(rate);
            credit = Math.Min(credit, effective(policy));
            changed.TrySetResult();
            changed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
    }

    public int TryTake(int requested, out Task edited, out TimeSpan wait)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(requested);
        lock (Gate)
        {
            Refill();
            edited = changed.Task;
            var rate = effective(policy);
            var slice = (int)Math.Min(requested, rate);
            if (credit < slice)
            {
                wait = TimeSpan.FromSeconds(Math.Max(0.001, (slice - credit) / rate));
                return 0;
            }
            credit -= slice;
            wait = TimeSpan.Zero;
            return slice;
        }
    }

    internal async ValueTask<int> TakeAsync(int requested, CancellationToken ct)
    {
        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var bytes = TryTake(requested, out var edited, out var wait);
            if (bytes > 0) return bytes;
            await Task.WhenAny(edited, Task.Delay(wait, clock, ct)).ConfigureAwait(false);
        }
    }
}
