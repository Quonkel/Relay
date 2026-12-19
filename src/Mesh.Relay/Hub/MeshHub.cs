using System.Runtime.CompilerServices;
using System.Text;
using System.Threading.Channels;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.Logging;
using Mesh.Relay.Backplane;
#if MESH_TEST_RELAY_FAULTS
using Mesh.Relay.LiveFaults;
#endif
using Mesh.Relay.Messages;
using Mesh.Relay.Observability;
using Mesh.Relay.Push;
using Mesh.Relay.RateLimiting;
using Mesh.Relay.Storage;
using Mesh.Shared;

namespace Mesh.Relay.Hub;

/// <summary>
/// The Protocol 11 online-only relay hub: an authenticated opaque switchboard. SignalR owns the
/// socket, framing, keepalive and reconnection; this hub adds device-key authentication and
/// forwards opaque encrypted frames to the live sockets that own the target.
///
/// The relay NEVER persists a message, sync, attachment or agent payload. It does not queue, lease,
/// acknowledge, or store frames. A frame is either delivered to at least one online socket right now
/// (locally or via the transient backplane) or answered not_online, optionally after emitting a
/// contentless push wake so a backgrounded device reconnects and pulls. Custody stays with the
/// sender until an online socket receives the frame, so a wake is never delivery.
///
/// Auth: the connect query carries handle, deviceId, protocolVersion, fileTransport, syncTransport,
/// authGeneration and custodyHead. The hub rejects an unknown handle, a device that is not
/// authorized, incompatible protocol or file transport, or stale authority (auth generation / custody head that do
/// not match the store) BEFORE any presence is set. It then issues a fresh nonce; the client signs
/// the canonical connect challenge (see <see cref="RelayConnectChallenge"/>) with its device private
/// key and calls <see cref="Authenticate"/>. Only after the signature verifies is presence set.
///
/// Sender identity on every delivery is stamped by the hub from the authenticated connection; any
/// sender metadata a caller might try to supply is ignored.
/// </summary>
public sealed class MeshHub(
    ConnectionRegistry registry,
    MeshRouter router,
    IRelayStore store,
    IBackplane backplane,
    IMessageRateLimiter rateLimiter,
    RelayFrameDedup dedup,
    PushDispatcher push,
    RelayMetrics metrics,
    TimeProvider clock,
    RelayMessaging messaging,
    RelayAdminCenter adminCenter,
    RelayLastOnline lastOnline,
#if MESH_TEST_RELAY_FAULTS
    LiveFaultStore liveFaults,
    LiveFaultHandshakeObserver handshakeObserver,
    LiveFaultTransportObserver transportObserver,
#endif
    ILogger<MeshHub> logger,
    MediaChannelBroker? media = null) : Microsoft.AspNetCore.SignalR.Hub
{
    private static readonly TimeSpan PresenceTtl = TimeSpan.FromSeconds(30);
    private static readonly IReadOnlySet<string> OnlineControlKinds = MeshKinds.OnlineControl;

    public override async Task OnConnectedAsync()
    {
        var http = Context.GetHttpContext();
        var handle = Normalize(http?.Request.Query["handle"].ToString() ?? "");
        var deviceId = http?.Request.Query["deviceId"].ToString() ?? "";
        var protocolVersion = int.TryParse(http?.Request.Query["protocolVersion"].ToString(), out var pv) ? pv : 0;
        var authGeneration = long.TryParse(http?.Request.Query["authGeneration"].ToString(), out var ag) ? ag : -1;
        var custodyHead = http?.Request.Query["custodyHead"].ToString() ?? "";

        if (!MeshProtocol.Accepts(protocolVersion, http?.Request.Query["fileTransport"].ToString(),
                http?.Request.Query["syncTransport"].ToString()))
        {
            await Clients.Caller.SendAsync(
                MeshHubProtocol.Handshake,
                new HandshakeResponse(
                    MeshProtocol.Version,
                    HandshakeResult.VersionMismatch,
                    $"Relay protocol {MeshProtocol.Version}, {ReplicationFeatures.Files} and {ReplicationFeatures.Sync} are required. Client sent {protocolVersion}."));
            Context.Abort();
            return;
        }

        if (string.IsNullOrWhiteSpace(handle) || !DeviceProtocol.IsValidDeviceId(deviceId))
        {
            Context.Abort();
            return;
        }

        // Reject an unregistered handle, an unauthorized/revoked device, or stale authority
        // BEFORE any presence is set. The client registers over REST and syncs custody first.
        var record = await store.GetHandleAsync(handle);
        if (record is null
            || !AuthorizedDeviceIds(record).Contains(deviceId)
            || record.AuthGeneration != authGeneration
            || !string.Equals(record.CustodyHead, custodyHead, StringComparison.Ordinal))
        {
#if MESH_TEST_RELAY_FAULTS
            handshakeObserver.Record(new LiveFaultHandshakeEvent(
                "rejected-before-challenge",
                handle,
                deviceId,
                authGeneration,
                custodyHead));
#endif
            Context.Abort();
            return;
        }

        var nonce = MeshCrypto.NewNonce();
#if MESH_TEST_RELAY_FAULTS
        handshakeObserver.Record(new LiveFaultHandshakeEvent(
            "challenge",
            handle,
            deviceId,
            authGeneration,
            custodyHead,
            nonce));
#endif
        registry.Add(Context.ConnectionId, handle, nonce, protocolVersion, authGeneration, custodyHead);
        var state = registry.Get(Context.ConnectionId);
        if (state is not null) state.DeviceId = deviceId; // claimed device, proven at Authenticate
        metrics.ConnectionOpened();
        logger.LogInformation("hub connection opened: handle={Handle} device={Device}", handle, deviceId);

        await Clients.Caller.SendAsync(
            MeshHubProtocol.Handshake,
            new HandshakeResponse(MeshProtocol.Version, HandshakeResult.Accepted));
        await Clients.Caller.SendAsync(MeshHubProtocol.Challenge, nonce);
        await base.OnConnectedAsync();
    }

    /// <summary>
    /// Completes the connect challenge. Verifies the signature over the canonical connect string
    /// against a device public key registered under the handle whose derived device id matches the
    /// device claimed at connect, and re-checks current authority. Only then is presence set.
    /// </summary>
    public async Task Authenticate(string publicKey, string signature)
    {
        var state = registry.Get(Context.ConnectionId);
        if (state?.Handle is null || string.IsNullOrWhiteSpace(state.DeviceId))
        {
            Context.Abort();
            return;
        }

        using var lease = await registry.EnterPresenceAsync(state.Handle, Context.ConnectionAborted);
        if (state.Authenticated || registry.Get(Context.ConnectionId) != state) return;
        var record = await store.GetHandleAsync(state.Handle, Context.ConnectionAborted);
        var canonical = RelayConnectChallenge.Canonical(
            state.Nonce, state.Handle, state.DeviceId, state.ProtocolVersion, state.AuthGeneration, state.CustodyHead);

        var accepted = record is not null
            && record.DevicePublicKeys.Contains(publicKey)
            && string.Equals(DeviceProtocol.DeviceId(publicKey), state.DeviceId, StringComparison.Ordinal)
            && record.AuthGeneration == state.AuthGeneration
            && string.Equals(record.CustodyHead, state.CustodyHead, StringComparison.Ordinal)
            && MeshCrypto.Verify(publicKey, canonical, signature);
#if MESH_TEST_RELAY_FAULTS
        handshakeObserver.Record(new LiveFaultHandshakeEvent(
            "authenticate",
            state.Handle,
            state.DeviceId,
            state.AuthGeneration,
            state.CustodyHead,
            state.Nonce,
            canonical,
            signature,
            accepted));
#endif
        if (!accepted)
        {
            Context.Abort();
            return;
        }

        state.AbortConnection = Context.Abort;
        registry.MarkAuthenticated(Context.ConnectionId, publicKey);
        lastOnline.Seen(state.Handle);
        try
        {
            await router.ConfirmPresenceAsync(Context.ConnectionId, state, clock.GetUtcNow(), PresenceTtl);
        }
        finally
        {
            if (state.LastPresence is null) Context.Abort();
        }
        logger.LogInformation("hub authenticated: handle={Handle} device={Device}", state.Handle, state.DeviceId);
    }

    /// <summary>
    /// Online-only opaque forward. Stamps sender identity from the authenticated connection,
    /// validates the route and write size, rate limits, de-duplicates, then delivers to the target's
    /// live socket(s) or answers not_online. Waking an offline device is a separate request.
    /// </summary>
    public async Task<OnlineRelaySendResult> Relay(OnlineRelayFrame frame)
    {
        var (connection, target, revoked) = await GetAuthorizedConnectionAsync();
        if (revoked)
            return new OnlineRelaySendResult(false, OnlineRelaySendCodes.DeviceRevoked);
        if (connection?.Handle is null || connection.DeviceId is null)
        {
            Context.Abort();
            return new OnlineRelaySendResult(false, OnlineRelaySendCodes.NotOnline);
        }

        return await ForwardFrameAsync(frame, connection, target, Context.ConnectionAborted);
    }

    public async IAsyncEnumerable<SyncStreamReply> RelayStream(string device, ChannelReader<OnlineRelayFrame> writes,
        [EnumeratorCancellation] CancellationToken ct)
    {
        var (source, account, revoked) = await GetAuthorizedConnectionAsync();
        if (source?.Handle is null || source.DeviceId is null || account is null || revoked)
        {
            yield return new(0, new(false, OnlineRelaySendCodes.DeviceRevoked));
            yield break;
        }
        var authorized = AuthorizedDeviceIds(account);
        if (device == source.DeviceId || !authorized.Contains(device))
        {
            yield return new(0, new(false, OnlineRelaySendCodes.TargetDeviceUnknown));
            yield break;
        }
        if (!source.SyncUploads.TryAdd(device, 0))
        {
            yield return new(0, new(false, OnlineRelaySendCodes.RateLimited, 100));
            yield break;
        }
        try
        {
            var destination = registry.WatchDevice(source.Handle, device);
            var owner = destination is null ? await backplane.GetInstanceForDeviceAsync(source.Handle, device, ct) : null;
            if (destination is null && (owner is null || owner == backplane.InstanceId))
            {
                yield return new(0, new(false, OnlineRelaySendCodes.NotOnline));
                yield break;
            }
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct, Context.ConnectionAborted,
                source.Disconnected, destination ?? CancellationToken.None);
            var released = 0;
            Task<bool>? capacity = null;
            OnlineRelaySendResult result = new(true, OnlineRelaySendCodes.Delivered);
            while (true)
            {
                try
                {
                    if (!await writes.WaitToReadAsync(stop.Token)) break;
                    stop.Token.ThrowIfCancellationRequested();
                    if (!writes.TryRead(out var write)) continue;
                    if (write is null || write.ToDevice != device)
                    {
                        result = new(false, OnlineRelaySendCodes.TargetDeviceUnknown);
                        break;
                    }
                    result = await ForwardFrameAsync(write, source, account, stop.Token, authorized);
                    if (!result.Accepted) break;
                    released += SyncStreamReply.Cost(write.Ciphertext.Length);
                }
                catch (OperationCanceledException) when (stop.IsCancellationRequested && !ct.IsCancellationRequested)
                {
                    result = new(false, source.Authenticated ? OnlineRelaySendCodes.NotOnline : OnlineRelaySendCodes.DeviceRevoked);
                    break;
                }
                if (released < SyncStreamReply.Window / 4) continue;
                // Overlap one window with the receiver's dispatch. Never wait for an event receipt.
                if (destination is not null)
                {
                    if (capacity is not null && !await capacity)
                    {
                        result = new(false, OnlineRelaySendCodes.NotOnline);
                        break;
                    }
                    capacity = router.HasSyncCapacityAsync(source.Handle, device, source.DeviceId, stop.Token);
                }
                yield return new(released);
                released = 0;
            }
            if (capacity is not null && result.Accepted && !await capacity)
                result = new(false, OnlineRelaySendCodes.NotOnline);
            await stop.CancelAsync();
            yield return new(0, result);
        }
        finally { source.SyncUploads.TryRemove(device, out _); }
    }

    private async Task<OnlineRelaySendResult> ForwardFrameAsync(OnlineRelayFrame frame,
        ConnectionRegistry.ConnState connection, StoredHandle? target, CancellationToken ct,
        IReadOnlySet<string>? streamDevices = null)
    {
        if (!connection.Authenticated || connection.Handle is null || connection.DeviceId is null)
            return new(false, OnlineRelaySendCodes.DeviceRevoked);
        if (frame is null
            || string.IsNullOrWhiteSpace(frame.ToHandle)
            || string.IsNullOrWhiteSpace(frame.FrameId) || frame.FrameId.Length > 128
            || string.IsNullOrEmpty(frame.Ciphertext))
            return new OnlineRelaySendResult(false, OnlineRelaySendCodes.NotOnline);

        var ceiling = streamDevices is null ? OnlineReplicationLimits.MaxTransportBytes : OnlineReplicationLimits.SyncWriteBytes;
        if (Encoding.UTF8.GetByteCount(frame.Ciphertext) > ceiling)
        {
            metrics.FrameRejectedTooLarge();
            return new OnlineRelaySendResult(false, OnlineRelaySendCodes.TooLarge);
        }

        var toHandle = Normalize(frame.ToHandle);
        // Messages v2: Protocol 11 replication runs only between one account's own devices.
        if (!string.Equals(toHandle, connection.Handle, StringComparison.Ordinal))
            return new OnlineRelaySendResult(false, OnlineRelaySendCodes.CrossAccount);
        var directed = !string.IsNullOrWhiteSpace(frame.ToDevice);
#if MESH_TEST_RELAY_FAULTS
        if (directed)
        {
            var faultResult = ApplyOnlineFrameFault(
                connection.Handle,
                connection.DeviceId,
                toHandle,
                frame.ToDevice!,
                frame.FrameId);
            if (faultResult is not null) return faultResult;
        }
#endif

        var id = OnlineReplicationProtocol.HashText(
            $"{connection.Handle}:{connection.DeviceId}:{frame.ToDevice}:{frame.FrameId}");
        var admission = dedup.TryBegin(id);
        if (admission == RelayFrameDedup.Admission.Delivered)
            return new OnlineRelaySendResult(true, OnlineRelaySendCodes.Delivered);
        if (admission == RelayFrameDedup.Admission.InFlight)
            return new OnlineRelaySendResult(false, OnlineRelaySendCodes.RateLimited, 100);

        try
        {
            HandleRatePolicy? policy = null;
            if (!directed)
            {
                var group = await rateLimiter.TryAcquireAsync(connection.Handle, MessageRateBucket.Group, Context.ConnectionAborted);
                if (!group.Decision.Allowed)
                {
                    metrics.RateLimitRejected();
                    dedup.Release(id);
                    return new(false, OnlineRelaySendCodes.RateLimited, group.Decision.RetryAfterMs);
                }
                policy = group.Policy;
            }

            if (target is null)
            {
                metrics.OfflineNack();
                dedup.Release(id);
                return new OnlineRelaySendResult(false, OnlineRelaySendCodes.NotOnline);
            }

            var authorizedDevices = streamDevices ?? AuthorizedDeviceIds(target);
            var excludeSelf = string.Equals(toHandle, connection.Handle, StringComparison.Ordinal)
                ? Context.ConnectionId
                : null;

            var result = directed
                ? await RelayDirectedAsync(
                    connection,
                    toHandle,
                    frame.ToDevice!,
                    frame,
                    authorizedDevices,
                    excludeSelf, ct, streamDevices is not null)
                : await RelayAccountAsync(
                    connection,
                    toHandle,
                    frame,
                    authorizedDevices,
                    policy!,
                    excludeSelf);
            if (result.Code == OnlineRelaySendCodes.RateLimited) metrics.RateLimitRejected();
            if (result.Accepted)
                dedup.Commit(id);
            else
                dedup.Release(id);
            return result;
        }
        catch
        {
            dedup.Release(id);
            throw;
        }
    }
    public async Task<bool> OpenMedia(string peerDevice)
    {
        if (media is null || !DeviceProtocol.IsValidDeviceId(peerDevice)) return false;
        var (caller, registration, _) = await GetAuthorizedConnectionAsync();
        if (caller is null || registration is null || caller.DeviceId == peerDevice) return false;
        return await media.OpenAsync(Context.ConnectionId, caller, registration, peerDevice, Context.ConnectionAborted);
    }

    /// <summary>Authenticates and emits an ephemeral contentless wake for one authorized device.</summary>
    public async Task<OnlineWakeResult> Wake(OnlineWakeRequest request)
    {
        var (connection, _, revoked) = await GetAuthorizedConnectionAsync();
        if (revoked) return new OnlineWakeResult(false, OnlineWakeCodes.DeviceRevoked);
        if (connection?.Handle is null || connection.DeviceId is null)
        {
            Context.Abort();
            return new OnlineWakeResult(false, OnlineWakeCodes.Invalid);
        }
        if (request is null
            || string.IsNullOrWhiteSpace(request.ToHandle)
            || !DeviceProtocol.IsValidDeviceId(request.ToDevice)
            || string.IsNullOrWhiteSpace(request.WakeId)
            || request.WakeId.Length > 128)
            return new OnlineWakeResult(false, OnlineWakeCodes.Invalid);
        // Contacts are woken only when the relay holds or tries a v2 message for them.
        if (!string.Equals(Normalize(request.ToHandle), connection.Handle, StringComparison.Ordinal))
            return new OnlineWakeResult(false, OnlineWakeCodes.CrossAccount);

        var (decision, policy) = await rateLimiter.TryAcquireAsync(
            connection.Handle, MessageRateBucket.Direct, Context.ConnectionAborted);
        if (!policy.Enabled || !decision.Allowed)
        {
            metrics.RateLimitRejected();
            return new OnlineWakeResult(
                false, OnlineWakeCodes.RateLimited, decision.RetryAfterMs);
        }

        var toHandle = Normalize(request.ToHandle);
        var target = await store.GetHandleAsync(toHandle, Context.ConnectionAborted);
        if (target is null || !AuthorizedDeviceIds(target).Contains(request.ToDevice))
            return new OnlineWakeResult(false, OnlineWakeCodes.TargetDeviceUnknown);
        if (registry.ConnectionsForDevice(toHandle, request.ToDevice).Count > 0
            || await backplane.GetInstanceForDeviceAsync(
                toHandle,
                request.ToDevice,
                Context.ConnectionAborted) is not null)
            return new OnlineWakeResult(true, OnlineWakeCodes.Accepted);


        if (request.NotificationWorthy && NotificationPreviewProtocol.IsWakeId(request.WakeId))
        {
            await backplane.RememberNotificationWakeAsync(new NotificationWakeRoute(
                connection.Handle, connection.DeviceId, toHandle, request.ToDevice, request.WakeId,
                clock.GetUtcNow() + NotificationPreviewProtocol.RouteLifetime), Context.ConnectionAborted);
        }

        var outcome = await push.RequestWakeAsync(
            toHandle,
            request.ToDevice,
            request.WakeId,
            request.NotificationWorthy,
            Context.ConnectionAborted);
        if (outcome == PushDispatchOutcome.Sent) metrics.PushWake();
        return outcome switch
        {
            PushDispatchOutcome.Sent or PushDispatchOutcome.Coalesced
                => new OnlineWakeResult(true, OnlineWakeCodes.Accepted),
            PushDispatchOutcome.Throttled
                => new OnlineWakeResult(
                    false, OnlineWakeCodes.RateLimited,
                    request.NotificationWorthy ? 5_000 : 30_000),
            PushDispatchOutcome.NoTarget
                => new OnlineWakeResult(false, OnlineWakeCodes.TargetUnavailable),
            _ => new OnlineWakeResult(false, OnlineWakeCodes.DeliveryFailed)
        };
    }


    /// <summary>
    /// Routes an encrypted control envelope only while the target is online. This is not a message
    /// queue: the relay never stores the envelope and returns not_online when no target socket exists.
    /// Messages between accounts use SendMessage (Messages v2); one account's history uses direct sync.
    /// </summary>
    public async Task<MeshSendResult> SendEnvelope(MeshEnvelope env)
    {
        var (connection, registration, revoked) = await GetAuthorizedConnectionAsync();
        if (revoked) return MeshSendResult.Reject(OnlineRelaySendCodes.DeviceRevoked);
        if (connection?.Handle is null || connection.DeviceId is null || registration is null)
            return MeshSendResult.Reject("unauthenticated");
        if (env is null
            || !OnlineControlKinds.Contains(env.Kind)
            || string.IsNullOrWhiteSpace(env.To)
            || string.IsNullOrWhiteSpace(env.Id)
            || string.IsNullOrEmpty(env.Body))
            return MeshSendResult.Reject("unsupported_control");
        if (!MeshCrypto.Verify(connection.PublicKey!, env.Body, env.Signature ?? ""))
            return MeshSendResult.Reject("invalid_signature");
        if (Encoding.UTF8.GetByteCount(env.Body) > MessageLimits.MaxEnvelopeBodyBytes)
            return MeshSendResult.Reject("message_too_large");

        var (decision, policy) = await rateLimiter.TryAcquireAsync(
            connection.Handle, MessageRateBucket.Direct, Context.ConnectionAborted);
        if (!policy.Enabled) return MeshSendResult.Reject("disabled");
        if (!decision.Allowed)
        {
            metrics.RateLimitRejected();
            return MeshSendResult.Reject(OnlineRelaySendCodes.RateLimited, decision.RetryAfterMs);
        }

        var toHandle = Normalize(env.To);
        var target = await store.GetHandleAsync(toHandle, Context.ConnectionAborted);
        if (target is null) return MeshSendResult.Reject(OnlineRelaySendCodes.NotOnline);

        var stamped = env with
        {
            From = connection.Handle,
            FromDevice = connection.DeviceId,
            To = toHandle
        };
        var authorized = AuthorizedDeviceIds(target);
        string? directedDevice = string.IsNullOrWhiteSpace(stamped.ToDevice) ? null : stamped.ToDevice;
        if (stamped.Kind is MeshKinds.AtomicAgentRequest or MeshKinds.ServiceRequest)
        {
            var online = new HashSet<string>(StringComparer.Ordinal);
            foreach (var device in authorized)
            {
                if (registry.ConnectionsForDevice(toHandle, device).Count > 0
                    || await backplane.GetInstanceForDeviceAsync(toHandle, device, Context.ConnectionAborted) is not null)
                    online.Add(device);
            }
            directedDevice = AgentRoutingPolicy.ChooseOnlineDevice(target, online);
            if (directedDevice is null)
                return MeshSendResult.Reject("agent_unavailable");
            stamped = stamped with { ToDevice = directedDevice };
        }

        if (directedDevice is not null)
        {
            if (!authorized.Contains(directedDevice))
                return MeshSendResult.Reject(OnlineRelaySendCodes.TargetDeviceUnknown);
#if MESH_TEST_RELAY_FAULTS
            var faultResult = ApplyControlFault(
                connection.Handle,
                connection.DeviceId,
                toHandle,
                directedDevice,
                stamped.Kind,
                stamped.Id);
            if (faultResult is not null) return faultResult;
#endif
            var outcome = await router.ForwardControlToDeviceAsync(
                toHandle,
                directedDevice,
                stamped,
                string.Equals(toHandle, connection.Handle, StringComparison.Ordinal)
                    ? Context.ConnectionId
                    : null,
                Context.ConnectionAborted);
            if (outcome != BackplaneDeliveryOutcome.Delivered)
                return MeshSendResult.Reject(OnlineRelaySendCodes.NotOnline);
            metrics.OnlineDelivered();
            return MeshSendResult.Ok();
        }

        var delivered = 0;
        foreach (var device in authorized)
        {
#if MESH_TEST_RELAY_FAULTS
            var faultResult = ApplyControlFault(
                connection.Handle,
                connection.DeviceId,
                toHandle,
                device,
                stamped.Kind,
                stamped.Id);
            if (faultResult is { Accepted: true })
            {
                delivered++;
                continue;
            }
            if (faultResult is not null) continue;
#endif

            var outcome = await router.ForwardControlToDeviceAsync(
                toHandle,
                device,
                stamped with { ToDevice = device },
                string.Equals(toHandle, connection.Handle, StringComparison.Ordinal)
                    ? Context.ConnectionId
                    : null,
                Context.ConnectionAborted);
            if (outcome == BackplaneDeliveryOutcome.Delivered) delivered++;
        }
        if (delivered == 0) return MeshSendResult.Reject(OnlineRelaySendCodes.NotOnline);
        metrics.OnlineDelivered(delivered);
        return MeshSendResult.Ok(delivered);
    }

    public Task<MeshSendResult> SendEphemeralEnvelope(MeshEnvelope env) => SendEnvelope(env);

    // ---- Messages v2 ------------------------------------------------------------------------------

    /// <summary>Sends a v2 envelope to another account: live, into its inbox, or not_online.</summary>
    public async Task<MessageV2SendResult> SendMessage(MessageV2Envelope envelope)
    {
        var (connection, _, revoked) = await GetAuthorizedConnectionAsync();
        if (revoked) return MessageV2SendResult.Reject(MessageV2SendCodes.DeviceRevoked);
        if (connection?.Handle is null || connection.DeviceId is null)
            return MessageV2SendResult.Reject(MessageV2SendCodes.Unauthenticated);
        return await messaging.SendAsync(connection.Handle, connection.DeviceId, envelope, Context.ConnectionAborted);
    }

    /// <summary>Returns inbox items addressed to the calling device. They stay until acknowledged.</summary>
    public async Task<MessageV2InboxBatch> CollectInbox(int max)
    {
        var (connection, _, _) = await GetAuthorizedConnectionAsync();
        if (connection?.Handle is null || connection.DeviceId is null)
            return new MessageV2InboxBatch(Array.Empty<MessageV2Delivery>(), false);
        return await messaging.CollectAsync(connection.Handle, connection.DeviceId, max, Context.ConnectionAborted);
    }

    /// <summary>Deletes collected inbox items addressed to the calling device.</summary>
    public async Task<int> AckInbox(string[] ids)
    {
        var (connection, _, _) = await GetAuthorizedConnectionAsync();
        if (connection?.Handle is null || connection.DeviceId is null) return 0;
        return await messaging.AckAsync(connection.Handle, connection.DeviceId, ids, Context.ConnectionAborted);
    }

    // ---- Own inbox ---------------------------------------------------------------------------------

    /// <summary>
    /// Your own inbox switch, for the Inbox row in Mesh Settings. Admin calls are not on this hub:
    /// Mesh Admin uses the Relay's admin endpoint.
    /// </summary>
    public async Task<MessageV2InboxStatus> InboxStatus()
    {
        var (_, registration, _) = await GetAuthorizedConnectionAsync();
        if (registration is null) throw new HubException("Not signed in.");
        return adminCenter.InboxStatus(registration);
    }

#if MESH_TEST_RELAY_FAULTS
    private OnlineRelaySendResult? ApplyOnlineFrameFault(
        string sourceAccount,
        string sourceDevice,
        string targetAccount,
        string targetDevice,
        string stableId)
    {
        var decision = liveFaults.TryApply(
            LiveFaultDirection.Outbound,
            sourceAccount,
            sourceDevice,
            targetAccount,
            targetDevice,
            LiveFaultStore.OnlineFrameKind,
            stableId);
        if (decision is null) return null;
        logger.LogWarning(
            "live fault consumed: rule={RuleId} mode={Mode} source={Source} sourceDevice={SourceDevice} target={Target} targetDevice={TargetDevice} kind={Kind} idHash={StableIdHash}",
            decision.RuleId, decision.Mode, sourceAccount, sourceDevice, targetAccount, targetDevice,
            LiveFaultStore.OnlineFrameKind, LiveFaultIds.Hash(stableId));
        return decision.Mode switch
        {
            LiveFaultMode.RejectBeforeForwarding
                => new OnlineRelaySendResult(false, LiveFaultStore.RejectedCode),
            LiveFaultMode.DropBeforeForwarding
                => new OnlineRelaySendResult(false, OnlineRelaySendCodes.NotOnline),
            _ => new OnlineRelaySendResult(true, OnlineRelaySendCodes.Delivered)
        };
    }

    private MeshSendResult? ApplyControlFault(
        string sourceAccount,
        string sourceDevice,
        string targetAccount,
        string targetDevice,
        string kind,
        string stableId)
    {
        transportObserver.RecordAttempt(stableId);
        var decision = liveFaults.TryApply(
            LiveFaultDirection.Outbound,
            sourceAccount,
            sourceDevice,
            targetAccount,
            targetDevice,
            kind,
            stableId);
        if (decision is null) return null;
        logger.LogWarning(
            "live fault consumed: rule={RuleId} mode={Mode} source={Source} sourceDevice={SourceDevice} target={Target} targetDevice={TargetDevice} kind={Kind} idHash={StableIdHash}",
            decision.RuleId, decision.Mode, sourceAccount, sourceDevice, targetAccount, targetDevice,
            kind, LiveFaultIds.Hash(stableId));
        return decision.Mode switch
        {
            LiveFaultMode.RejectBeforeForwarding
                => MeshSendResult.Reject(LiveFaultStore.RejectedCode),
            LiveFaultMode.DropBeforeForwarding
                => MeshSendResult.Reject(OnlineRelaySendCodes.NotOnline),
            _ => MeshSendResult.Ok()
        };
    }
#endif

    private async Task<OnlineRelaySendResult> RelayDirectedAsync(
        ConnectionRegistry.ConnState connection,
        string toHandle,
        string toDevice,
        OnlineRelayFrame frame,
        IReadOnlySet<string> authorizedDevices,
        string? excludeSelf, CancellationToken ct, bool streaming)
    {
        if (!authorizedDevices.Contains(toDevice))
            return new OnlineRelaySendResult(false, OnlineRelaySendCodes.TargetDeviceUnknown);

        var delivery = StampDelivery(connection, toHandle, toDevice, frame);
        var outcome = await router.ForwardToDeviceAsync(toHandle, toDevice, delivery, excludeSelf, ct, streaming);
        if (outcome.Accepted) metrics.OnlineDelivered();
        else if (outcome.Code == OnlineRelaySendCodes.NotOnline) metrics.OfflineNack();
        return outcome;
    }

    private async Task<OnlineRelaySendResult> RelayAccountAsync(
        ConnectionRegistry.ConnState connection,
        string toHandle,
        OnlineRelayFrame frame,
        IReadOnlySet<string> authorizedDevices,
        HandleRatePolicy policy,
        string? excludeSelf)
    {
        var fanout = authorizedDevices.Take(Math.Max(1, policy.MaxFanoutRecipients)).ToArray();
        var delivered = 0;
        foreach (var device in fanout)
        {
            var delivery = StampDelivery(connection, toHandle, device, frame);
            var outcome = await router.ForwardToDeviceAsync(toHandle, device, delivery, excludeSelf, Context.ConnectionAborted);
            if (outcome.Accepted) delivered++;
            else if (outcome.Code == OnlineRelaySendCodes.RateLimited && delivered == 0) return outcome;
        }

        if (delivered > 0)
        {
            metrics.OnlineDelivered(delivered);
            return new OnlineRelaySendResult(true, OnlineRelaySendCodes.Delivered);
        }

        metrics.OfflineNack(Math.Max(1, fanout.Length));
        return new OnlineRelaySendResult(false, OnlineRelaySendCodes.NotOnline);
    }

    /// <summary>Compatibility for older clients. Never consult the directory to answer a presence query.</summary>
    public async Task<OnlinePresenceSnapshot> ResolvePresence(string[] handles)
    {
        var connection = registry.Get(Context.ConnectionId);
        if (connection is not { Authenticated: true, Handle: { } handle })
        {
            Context.Abort();
            return new([]);
        }
        using var lease = await registry.EnterPresenceAsync(handle, Context.ConnectionAborted);
        if (!connection.Authenticated || connection.LastPresence is null || registry.Get(Context.ConnectionId) != connection)
        {
            Context.Abort();
            return new([]);
        }
        if (handles?.Any(raw => !string.IsNullOrWhiteSpace(raw) && Normalize(raw) == handle) != true)
            return new([]);
        var devices = connection.LastPresence.Devices;
        if (connection.DeviceId is null || !devices.Contains(connection.DeviceId, StringComparer.Ordinal))
        {
            Context.Abort();
            return new([]);
        }
        return new([new OnlineHandlePresence(handle, true, devices)]);
    }

    private OnlineRelayDelivery StampDelivery(
        ConnectionRegistry.ConnState connection,
        string toHandle,
        string? toDevice,
        OnlineRelayFrame frame)
        => new(
            FromHandle: connection.Handle!,
            FromDevice: connection.DeviceId!,
            ToHandle: toHandle,
            ToDevice: toDevice,
            FrameId: frame.FrameId,
            Ciphertext: frame.Ciphertext);


    private async Task<(
        ConnectionRegistry.ConnState? Connection,
        StoredHandle? Registration,
        bool Revoked)> GetAuthorizedConnectionAsync()
    {
        var connection = registry.Get(Context.ConnectionId);
        if (connection is null
            || !connection.Authenticated
            || connection.Handle is null
            || connection.PublicKey is null
            || connection.DeviceId is null)
            return (null, null, false);

        var registration = await store.GetHandleAsync(connection.Handle, Context.ConnectionAborted);
        if (registration?.DevicePublicKeys.Contains(connection.PublicKey) == true)
            return (connection, registration, false);

        // The device was revoked (or the handle deleted) since this socket authenticated.
        if (registration is null)
            await MeshRouter.ForgetPresenceAsync(registry, backplane, connection.Handle);
        else
            await router.RevokePresenceAsync(connection.Handle, connection.DeviceId, registration.AuthGeneration);
        return (null, null, true);
    }

    public override async Task OnDisconnectedAsync(Exception? exception)
    {
        var connection = registry.Get(Context.ConnectionId);
        using var lease = connection?.Handle is { } account ? await registry.EnterPresenceAsync(account) : null;
        var handle = registry.Remove(Context.ConnectionId);

        if (connection is not null)
        {
            metrics.ConnectionClosed();
            logger.LogInformation(
                "hub connection closed: handle={Handle} authenticated={Authenticated} error={Error}",
                handle ?? connection?.Handle ?? "unknown",
                connection?.Authenticated == true,
                exception?.Message ?? "none");
        }

        if (connection is { Authenticated: true, Handle: not null, DeviceId: not null })
        {
            lastOnline.Seen(connection.Handle);
            await router.DisconnectPresenceAsync(connection.Handle, connection.DeviceId);
        }

        await base.OnDisconnectedAsync(exception);
    }

    private static IReadOnlySet<string> AuthorizedDeviceIds(StoredHandle record)
        => record.DevicePublicKeys.Select(DeviceProtocol.DeviceId).ToHashSet(StringComparer.Ordinal);

    private static string Normalize(string handle) => handle.Trim().TrimStart('@').ToLowerInvariant();
}
