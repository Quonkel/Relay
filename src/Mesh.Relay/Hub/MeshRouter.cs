using System.Text;
using System.Text.Json;
using Mesh.Relay.RateLimiting;
using Microsoft.AspNetCore.SignalR;
using Mesh.Relay.Backplane;
using Mesh.Relay.Push;
#if MESH_TEST_RELAY_FAULTS
using Mesh.Relay.LiveFaults;
#endif
using Mesh.Relay.Observability;
using Mesh.Shared;

namespace Mesh.Relay.Hub;

/// <summary>
/// Online-only opaque frame forwarder. The router never persists, queues, leases or acknowledges
/// anything: it delivers a stamped <see cref="OnlineRelayDelivery"/> to the live socket(s) that own
/// the target, either on THIS instance or, when the socket lives elsewhere, via a single directed
/// backplane forward to the owning instance. A target that is not online yields NotDelivered.
///
/// This is the deliberate alternative to a broadcast backplane: presence lookup plus a per-node
/// forward keeps Redis load proportional to delivered frames, so the relay scales by adding replicas.
/// </summary>
public sealed partial class MeshRouter(
    IHubContext<MeshHub> hub,
    ConnectionRegistry registry,
    IBackplane backplane,
    RelayMetrics metrics,
    SyncBandwidth sync,
    ILogger<MeshRouter> logger
#if MESH_TEST_RELAY_FAULTS
    ,
    LiveFaultStore liveFaults,
#else
    ,
#endif
    TimeProvider? timeProvider = null)
{
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private sealed record ControlBackplanePayload(MeshEnvelope ControlEnvelope);
    private sealed record MessageBackplanePayload(MessageV2Delivery MessageV2, string ToDevice);
    private sealed record PreviewBackplanePayload(
        NotificationWakeRoute PreviewRoute, NotificationPreviewRequest PreviewRequest);

    public string InstanceId => backplane.InstanceId;

    /// <summary>
    /// Delivers a stamped <see cref="OnlineRelayDelivery"/> to the authenticated local sockets of a
    /// handle as a typed hub argument (never a JSON string), so the client's typed
    /// <c>On&lt;OnlineRelayDelivery&gt;(Deliver, ...)</c> handler binds exactly. When
    /// <paramref name="toDevice"/> is set, delivery is restricted to that one device. Each send is
    /// gated by the connection's bounded outbound buffer so a slow consumer cannot grow unbounded.
    /// Returns a pacing hint when the account has insufficient credit to forward a copy.
    /// </summary>
    private async Task<OnlineRelaySendResult> DeliverLocalAsync(
        string handle,
        OnlineRelayDelivery delivery,
        string? toDevice = null,
        string? excludeConnectionId = null,
        CancellationToken ct = default,
        bool streaming = false)
    {
        var normalized = Normalize(handle);
#if MESH_TEST_RELAY_FAULTS
        var fault = liveFaults.TryApply(
            LiveFaultDirection.Inbound,
            delivery.FromHandle,
            delivery.FromDevice,
            normalized,
            delivery.ToDevice ?? "",
            LiveFaultStore.OnlineFrameKind,
            delivery.FrameId);
        if (fault is not null)
            return fault.Mode == LiveFaultMode.SuccessDropBeforeDestination
                ? new(true, OnlineRelaySendCodes.Delivered) : new(false, OnlineRelaySendCodes.NotOnline);
#endif

        var conns = toDevice is not null
            ? registry.ConnectionsForDevice(normalized, toDevice)
            : registry.ConnectionsFor(normalized);
        if (excludeConnectionId is not null)
            conns = conns.Where(c => !string.Equals(c, excludeConnectionId, StringComparison.Ordinal)).ToArray();
        if (conns.Count == 0) return new(false, OnlineRelaySendCodes.NotOnline);
        var budget = await sync.ForAsync(normalized, ct).ConfigureAwait(false);
        var bytes = Encoding.UTF8.GetByteCount(delivery.Ciphertext);
        OnlineRelaySendResult? throttled = null;

        var delivered = 0;
        foreach (var connectionId in conns)
        {
            var state = registry.Get(connectionId);
            if (state is not { Authenticated: true }) continue;
            if (!state.TryReserveOutbound()) continue; // bounded buffer full: drop, sender may retry
            try
            {
                while (budget.Reserve(delivery.FromDevice, bytes) is { } retry)
                {
                    if (!streaming || bytes > budget.Policy.EffectiveBytesPerSecond)
                    {
                        throttled = retry;
                        break;
                    }
                    await Task.Delay(retry.RetryAfterMs!.Value, ct);
                }
                if (throttled is not null) break;
                try
                {
                    await hub.Clients.Client(connectionId).SendAsync(OnlineRelayMethods.Deliver, delivery, ct);
                }
                catch
                {
                    budget.Refund(bytes);
                    throw;
                }
                budget.Delivered(bytes);
                delivered++;
            }
            finally
            {
                state.ReleaseOutbound();
            }
        }
        return delivered > 0 ? new(true, OnlineRelaySendCodes.Delivered, WriteBytes: budget.WriteBytes)
            : throttled ?? new(false, OnlineRelaySendCodes.NotOnline);
    }

    // SignalR can queue calls well past its socket buffers. This marker runs in order on the
    // destination's dispatch queue; it says nothing about decryption, event IDs or storage.
    internal async Task<bool> HasSyncCapacityAsync(string handle, string device, string sender, CancellationToken ct)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(15));
        var available = false;
        foreach (var id in registry.ConnectionsForDevice(handle, device))
        {
            try
            {
                available |= await hub.Clients.Client(id).InvokeAsync<bool>(
                    OnlineRelayMethods.SyncCapacity, sender, deadline.Token);
            }
            catch (Exception ex) when (ex is IOException or HubException or OperationCanceledException)
            {
                logger.LogDebug(ex, "Sync receiver unavailable during flow control");
                if (deadline.IsCancellationRequested) return false;
            }
        }
        return available;
    }

    /// <summary>Delivers one opaque online-only control envelope to authenticated local sockets.</summary>
    public async Task<int> DeliverControlLocalAsync(
        string handle,
        MeshEnvelope envelope,
        string? toDevice = null,
        string? excludeConnectionId = null)
    {
        var normalized = Normalize(handle);
#if MESH_TEST_RELAY_FAULTS
        var fault = liveFaults.TryApply(
            LiveFaultDirection.Inbound,
            envelope.From,
            envelope.FromDevice ?? "",
            normalized,
            envelope.ToDevice ?? "",
            envelope.Kind,
            envelope.Id);
        if (fault is not null)
            return fault.Mode == LiveFaultMode.SuccessDropBeforeDestination ? 1 : 0;
#endif

        var conns = toDevice is not null
            ? registry.ConnectionsForDevice(normalized, toDevice)
            : registry.ConnectionsFor(normalized);
        if (excludeConnectionId is not null)
            conns = conns.Where(c => !string.Equals(c, excludeConnectionId, StringComparison.Ordinal)).ToArray();
        if (conns.Count == 0) return 0;

        var payload = JsonSerializer.Serialize(envelope, Json);
        var delivered = 0;
        foreach (var connectionId in conns)
        {
            var state = registry.Get(connectionId);
            if (state is not { Authenticated: true }) continue;
            if (!state.TryReserveOutbound()) continue;
            try
            {
                await hub.Clients.Client(connectionId).SendAsync(MeshHubProtocol.Receive, payload);
                delivered++;
            }
            finally
            {
                state.ReleaseOutbound();
            }
        }
        return delivered;
    }

    /// <summary>
    /// Backplane entry point: another instance forwarded an in-flight frame to us as opaque JSON.
    /// The delivery is deserialized back into a typed <see cref="OnlineRelayDelivery"/> exactly once
    /// here at the destination, then handed to the local sockets as a typed hub argument. Reports
    /// whether a live socket received it.
    /// </summary>
    public async Task<BackplaneDeliveryReceipt> DeliverFromBackplaneAsync(string handle, string deliveryJson)
    {
        try
        {
            var message = JsonSerializer.Deserialize<MessageBackplanePayload>(deliveryJson, Json);
            if (message?.MessageV2 is not null && !string.IsNullOrWhiteSpace(message.ToDevice))
                return await DeliverMessageLocalAsync(handle, message.ToDevice, message.MessageV2) > 0
                    ? BackplaneDeliveryReceipt.Delivered
                    : BackplaneDeliveryReceipt.NotDelivered;
        }
        catch (JsonException)
        {
            return BackplaneDeliveryReceipt.NotDelivered;
        }

        PreviewBackplanePayload? preview;
        try { preview = JsonSerializer.Deserialize<PreviewBackplanePayload>(deliveryJson, Json); }
        catch (JsonException) { return BackplaneDeliveryReceipt.NotDelivered; }
        if (preview?.PreviewRoute is not null && preview.PreviewRequest is not null)
        {
            if (Normalize(handle) != preview.PreviewRoute.SenderHandle
                || preview.PreviewRoute.ExpiresAt <= clock.GetUtcNow())
                return BackplaneDeliveryReceipt.NotDelivered;
            using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            var reply = await ReadNotificationPreviewLocalAsync(preview.PreviewRoute, preview.PreviewRequest, budget.Token);
            return reply is null ? BackplaneDeliveryReceipt.NotDelivered
                : new BackplaneDeliveryReceipt(BackplaneDeliveryOutcome.Delivered, JsonSerializer.Serialize(reply, Json));
        }
        try
        {
            var control = JsonSerializer.Deserialize<ControlBackplanePayload>(deliveryJson, Json);
            if (control?.ControlEnvelope is not null)
            {
                var controlDevice = string.IsNullOrWhiteSpace(control.ControlEnvelope.ToDevice)
                    ? null
                    : control.ControlEnvelope.ToDevice;
                var controlDelivered = await DeliverControlLocalAsync(
                    handle, control.ControlEnvelope, controlDevice);
                return controlDelivered > 0
                    ? BackplaneDeliveryReceipt.Delivered
                    : BackplaneDeliveryReceipt.NotDelivered;
            }
        }
        catch (JsonException)
        {
            return BackplaneDeliveryReceipt.NotDelivered;
        }

        OnlineRelayDelivery? delivery;
        try
        {
            delivery = JsonSerializer.Deserialize<OnlineRelayDelivery>(deliveryJson, Json);
        }
        catch (JsonException)
        {
            return BackplaneDeliveryReceipt.NotDelivered;
        }
        if (delivery is null) return BackplaneDeliveryReceipt.NotDelivered;

        var toDevice = string.IsNullOrWhiteSpace(delivery.ToDevice) ? null : delivery.ToDevice;
        var delivered = await DeliverLocalAsync(handle, delivery, toDevice);
        return delivered.Accepted ? BackplaneDeliveryReceipt.Delivered
            : new(BackplaneDeliveryOutcome.NotDelivered, SyncRetry: delivered.Code == OnlineRelaySendCodes.RateLimited ? delivered : null);
    }

    /// <summary>
    /// Forwards a typed delivery to exactly one device: local sockets first (typed hub argument),
    /// then a single directed backplane forward to the instance that currently owns that device's
    /// socket. Only the cross-instance hop serializes the delivery to opaque JSON; the destination
    /// instance deserializes once and delivers the typed object. Never queues.
    /// </summary>
    public async Task<OnlineRelaySendResult> ForwardToDeviceAsync(
        string handle,
        string deviceId,
        OnlineRelayDelivery delivery,
        string? excludeConnectionId = null,
        CancellationToken ct = default,
        bool streaming = false)
    {
        var normalized = Normalize(handle);
        var local = await DeliverLocalAsync(normalized, delivery, deviceId, excludeConnectionId, ct, streaming);
        if (local.Accepted || local.Code == OnlineRelaySendCodes.RateLimited) return local;

        var owner = await backplane.GetInstanceForDeviceAsync(normalized, deviceId, ct);
        if (owner is null || string.Equals(owner, backplane.InstanceId, StringComparison.Ordinal))
            return local;

        var deliveryJson = JsonSerializer.Serialize(delivery, Json);
        while (true)
        {
            var reply = await backplane.PublishToOwnerAsync(owner, normalized, deliveryJson, ct);
            if (reply.SyncRetry is { } retry)
            {
                if (!streaming || retry.RetryAfterMs is not > 0 || retry.WriteBytes is not > 0
                    || retry.WriteBytes < Encoding.UTF8.GetByteCount(delivery.Ciphertext)) return retry;
                await Task.Delay(retry.RetryAfterMs.Value, ct);
                continue;
            }
            if (reply.Outcome != BackplaneDeliveryOutcome.Delivered) return local;
            metrics.BackplaneForwarded();
            return new(true, OnlineRelaySendCodes.Delivered);
        }
    }

    /// <summary>Delivers a Messages v2 envelope to one device's authenticated local sockets.</summary>
    public async Task<int> DeliverMessageLocalAsync(string handle, string deviceId, MessageV2Delivery delivery)
    {
        var delivered = 0;
        foreach (var connectionId in registry.ConnectionsForDevice(Normalize(handle), deviceId))
        {
            var state = registry.Get(connectionId);
            if (state is not { Authenticated: true }) continue;
            if (!state.TryReserveOutbound()) continue;
            try
            {
                await hub.Clients.Client(connectionId).SendAsync(MessagesV2Protocol.Deliver, delivery);
                delivered++;
            }
            finally
            {
                state.ReleaseOutbound();
            }
        }
        return delivered;
    }

    /// <summary>
    /// Forwards a Messages v2 envelope to one device right now: local sockets first, then the instance
    /// that owns the device's socket. Returns NotDelivered when the device is offline; the caller decides
    /// whether the recipient's inbox keeps a copy.
    /// </summary>
    public async Task<BackplaneDeliveryOutcome> ForwardMessageToDeviceAsync(
        string handle, string deviceId, MessageV2Delivery delivery, CancellationToken ct = default)
    {
        var normalized = Normalize(handle);
        if (await DeliverMessageLocalAsync(normalized, deviceId, delivery) > 0)
            return BackplaneDeliveryOutcome.Delivered;

        var owner = await backplane.GetInstanceForDeviceAsync(normalized, deviceId, ct);
        if (owner is null || string.Equals(owner, backplane.InstanceId, StringComparison.Ordinal))
            return BackplaneDeliveryOutcome.NotDelivered;

        var payload = JsonSerializer.Serialize(new MessageBackplanePayload(delivery, deviceId), Json);
        var outcome = (await backplane.PublishToOwnerAsync(owner, normalized, payload, ct)).Outcome;
        if (outcome == BackplaneDeliveryOutcome.Delivered)
            metrics.BackplaneForwarded();
        return outcome;
    }

    /// <summary>Forwards an online-only control envelope to one device without persistence.</summary>
    public async Task<BackplaneDeliveryOutcome> ForwardControlToDeviceAsync(
        string handle,
        string deviceId,
        MeshEnvelope envelope,
        string? excludeConnectionId = null,
        CancellationToken ct = default)
    {
        var normalized = Normalize(handle);
        if (await DeliverControlLocalAsync(normalized, envelope, deviceId, excludeConnectionId) > 0)
            return BackplaneDeliveryOutcome.Delivered;

        var owner = await backplane.GetInstanceForDeviceAsync(normalized, deviceId, ct);
        if (owner is null || string.Equals(owner, backplane.InstanceId, StringComparison.Ordinal))
            return BackplaneDeliveryOutcome.NotDelivered;

        var deliveryJson = JsonSerializer.Serialize(new ControlBackplanePayload(envelope), Json);
        var outcome = (await backplane.PublishToOwnerAsync(owner, normalized, deliveryJson, ct)).Outcome;
        if (outcome == BackplaneDeliveryOutcome.Delivered)
            metrics.BackplaneForwarded();
        return outcome;
    }

    public async Task<NotificationPreviewResponse?> ReadNotificationPreviewAsync(
        NotificationWakeRoute route, NotificationPreviewRequest request, CancellationToken ct)
    {
        var local = await ReadNotificationPreviewLocalAsync(route, request, ct);
        if (local is not null) return local;
        var owner = await backplane.GetInstanceForDeviceAsync(route.SenderHandle, route.SenderDevice, ct);
        if (owner is null || owner == backplane.InstanceId) return null;
        var receipt = await backplane.PublishToOwnerAsync(owner, route.SenderHandle,
            JsonSerializer.Serialize(new PreviewBackplanePayload(route, request), Json), ct);
        return receipt.PreviewReply is { Length: > 0 and <= NotificationPreviewProtocol.MaxResponseBytes }
            ? JsonSerializer.Deserialize<NotificationPreviewResponse>(receipt.PreviewReply, Json) : null;
    }

    private async Task<NotificationPreviewResponse?> ReadNotificationPreviewLocalAsync(
        NotificationWakeRoute route, NotificationPreviewRequest request, CancellationToken ct)
    {
        if (!NotificationPreviewProtocol.IsValidRequest(request, clock.GetUtcNow())
            || request.Handle != route.RecipientHandle || request.WakeId != route.WakeId
            || DeviceProtocol.DeviceId(request.PublicKey) != route.RecipientDevice)
            throw new HubException("Invalid notification preview route.");
        foreach (var id in registry.ConnectionsForDevice(route.SenderHandle, route.SenderDevice))
        {
            var connection = registry.Get(id);
            if (connection is not { Authenticated: true } || !connection.TryReserveOutbound()) continue;
            try
            {
                return await hub.Clients.Client(id).InvokeAsync<NotificationPreviewResponse?>(
                    NotificationPreviewProtocol.ClientMethod, request, ct);
            }
            catch (IOException ex)
            {
                // SignalR can remove the socket before the registry's disconnect callback runs.
                ct.ThrowIfCancellationRequested();
                logger.LogDebug(ex, "Notification preview peer disconnected during retrieval.");
            }
            finally
            {
                connection.ReleaseOutbound();
            }
        }
        return null;
    }

    private static string Normalize(string handle) => handle.Trim().TrimStart('@').ToLowerInvariant();
}
