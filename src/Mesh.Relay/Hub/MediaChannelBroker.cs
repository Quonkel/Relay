using System.Buffers;
using System.Net.WebSockets;
using System.Security.Cryptography;
using Mesh.Relay.RateLimiting;
using Mesh.Relay.Storage;
using Mesh.Shared;
using Microsoft.AspNetCore.SignalR;

namespace Mesh.Relay.Hub;

/// <summary>Ephemeral rendezvous for two local, authenticated event connections. No event delivery or presence.</summary>
public sealed class MediaChannelBroker(ConnectionRegistry registry, IHubContext<MeshHub> hub,
    MediaBandwidth bandwidth, IRelayStore store, ILogger<MediaChannelBroker> log)
{
    private readonly record struct Key(string Handle, string First, string Second);
    private sealed class Side(string connectionId, ConnectionRegistry.ConnState owner)
    {
        public string ConnectionId { get; } = connectionId;
        public ConnectionRegistry.ConnState Owner { get; } = owner;
        public string Ticket { get; } = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        public TaskCompletionSource<WebSocket> Socket { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private sealed class Pair(Key key, Side a, Side b)
    {
        public readonly Key Key = key;
        public readonly Guid Id = Guid.NewGuid();
        public readonly Side A = a, B = b;
        public readonly CancellationTokenSource Stop = CancellationTokenSource.CreateLinkedTokenSource(
            a.Owner.Disconnected, b.Owner.Disconnected);
        public readonly TaskCompletionSource Finished = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void Close()
        {
            lock (Finished) if (!Finished.Task.IsCompleted) Stop.Cancel();
        }
    }

    private readonly object gate = new();
    private readonly Dictionary<Key, Pair> pairs = [];
    private readonly Dictionary<string, (Pair Pair, Side Side)> tickets = new(StringComparer.Ordinal);
    private long forwarded;
    public long ForwardedBytes => Interlocked.Read(ref forwarded);
    public int ActiveCount { get { lock (gate) return pairs.Count; } }

    private static bool Authorized(ConnectionRegistry.ConnState? connection, StoredHandle account)
        => connection is { Authenticated: true, PublicKey: not null, DeviceId: not null }
            && connection.Handle == account.Handle && connection.ProtocolVersion == MeshProtocol.Version
            && !connection.Disconnected.IsCancellationRequested
            && account.DevicePublicKeys.Contains(connection.PublicKey)
            && DeviceProtocol.DeviceId(connection.PublicKey) == connection.DeviceId;

    internal async Task<bool> OpenAsync(string callerId, ConnectionRegistry.ConnState caller,
        StoredHandle account, string device, CancellationToken ct)
    {
        if (!Authorized(caller, account)) return false;
        var handle = account.Handle;
        var peerId = registry.ConnectionsForDevice(handle, device).FirstOrDefault();
        if (peerId is null || registry.Get(peerId) is not { } peer || !Authorized(peer, account)) return false;
        var key = string.CompareOrdinal(caller.DeviceId, device) < 0
            ? new Key(handle, caller.DeviceId!, device) : new Key(handle, device, caller.DeviceId!);
        Pair pair;
        lock (gate)
        {
            if (pairs.TryGetValue(key, out var existing))
                return !existing.Stop.IsCancellationRequested
                    && (existing.A.ConnectionId == callerId || existing.B.ConnectionId == callerId);
            pair = new Pair(key, new Side(callerId, caller), new Side(peerId, peer));
            pairs.Add(key, pair);
            tickets.Add(pair.A.Ticket, (pair, pair.A));
            tickets.Add(pair.B.Ticket, (pair, pair.B));
        }
        _ = RunPairAsync(pair);
        try
        {
            await Task.WhenAll(Offer(pair.A, pair.B), Offer(pair.B, pair.A)).ConfigureAwait(false);
            return true;
        }
        catch
        {
            pair.Close();
            throw;
        }

        Task Offer(Side own, Side other) => hub.Clients.Client(own.ConnectionId).SendAsync(
            MediaChannelProtocol.Offered,
            new MediaChannelOffer(pair.Id, other.Owner.DeviceId!, own.Ticket, MediaChannelProtocol.TicketHash(other.Ticket)), ct);
    }

    public async Task AcceptAsync(HttpContext context)
    {
        var ticket = context.Request.Headers[MediaChannelProtocol.TicketHeader].ToString();
        (Pair Pair, Side Side) entry;
        lock (gate)
        {
            if (!context.WebSockets.IsWebSocketRequest || ticket.Length != 64 || !tickets.Remove(ticket, out entry)
                || entry.Pair.Stop.IsCancellationRequested)
            {
                context.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }
        }
        try
        {
            using var socket = await context.WebSockets.AcceptWebSocketAsync().ConfigureAwait(false);
            using var aborted = context.RequestAborted.Register(entry.Pair.Close);
            entry.Side.Socket.TrySetResult(socket);
            await entry.Pair.Finished.Task.ConfigureAwait(false);
        }
        finally { entry.Pair.Close(); }
    }

    private async Task RunPairAsync(Pair pair)
    {
        var ct = pair.Stop.Token;
        try
        {
            pair.Stop.CancelAfter(MediaChannelProtocol.PairTimeout);
            var a = await pair.A.Socket.Task.WaitAsync(ct).ConfigureAwait(false);
            var b = await pair.B.Socket.Task.WaitAsync(ct).ConfigureAwait(false);
            var account = await store.GetHandleAsync(pair.Key.Handle, ct).ConfigureAwait(false);
            if (account is null || !Authorized(pair.A.Owner, account) || !Authorized(pair.B.Owner, account)) return;
            var budget = await bandwidth.ForAsync(pair.Key.Handle, ct).ConfigureAwait(false);
            pair.Stop.CancelAfter(MediaChannelProtocol.IdleTimeout);
            await Task.WhenAll(ForwardAsync(a, b, budget, pair), ForwardAsync(b, a, budget, pair)).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (WebSocketException ex) when (ex.WebSocketErrorCode == WebSocketError.ConnectionClosedPrematurely) { }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            log.LogWarning("Media channel stopped: {Failure}", ex.GetType().Name);
        }
        finally
        {
            lock (gate)
            {
                pairs.Remove(pair.Key);
                tickets.Remove(pair.A.Ticket);
                tickets.Remove(pair.B.Ticket);
            }
            lock (pair.Finished)
            {
                pair.Finished.TrySetResult();
                pair.Stop.Dispose();
            }
        }
    }

    private async Task ForwardAsync(WebSocket from, WebSocket to, MediaBudget budget, Pair pair)
    {
        const int sliceBytes = 16 * 1024;
        var buffer = ArrayPool<byte>.Shared.Rent(sliceBytes);
        var ct = pair.Stop.Token;
        try
        {
            var length = 0;
            while (true)
            {
                var part = await from.ReceiveAsync(buffer.AsMemory(0, sliceBytes), ct).ConfigureAwait(false);
                if (part.MessageType == WebSocketMessageType.Close) return;
                length += part.Count;
                if (part.MessageType != WebSocketMessageType.Binary || part.Count == 0 || length > MediaChannelProtocol.MaxRecordBytes)
                    throw new InvalidDataException("Invalid media record.");
                var offset = 0;
                while (offset < part.Count)
                {
                    var count = await budget.TakeAsync(part.Count - offset, ct).ConfigureAwait(false);
                    var last = part.EndOfMessage && offset + count == part.Count;
                    await to.SendAsync(buffer.AsMemory(offset, count), WebSocketMessageType.Binary, last, ct).ConfigureAwait(false);
                    Interlocked.Add(ref forwarded, count);
                    pair.Stop.CancelAfter(MediaChannelProtocol.IdleTimeout);
                    offset += count;
                }
                if (part.EndOfMessage) length = 0;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            pair.Close();
        }
    }
}
