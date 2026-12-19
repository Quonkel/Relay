using Mesh.Relay.Backplane;
using Mesh.Shared;
using Microsoft.AspNetCore.SignalR;

namespace Mesh.Relay.Hub;

public sealed partial class MeshRouter
{
    private string[] OnlineDevices(string handle)
        => registry.OnlineDeviceIds(handle).Order(StringComparer.Ordinal).ToArray();

    // The hub holds the account gate from the final authority check through confirmation. No
    // change can overtake the initial snapshot or be lost between subscribing and reading it.
    internal async Task ConfirmPresenceAsync(string connectionId, ConnectionRegistry.ConnState state,
        DateTimeOffset now, TimeSpan ttl)
    {
        var handle = state.Handle!;
        var device = state.DeviceId!;
        await backplane.SetPresenceAsync(handle);
        await backplane.SetDevicePresenceAsync(handle, device);
        var devices = OnlineDevices(handle);
        var initial = new AccountPresenceSnapshot(handle, connectionId, 1, state.AuthGeneration, devices);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await hub.Clients.Client(connectionId).SendAsync(MeshHubProtocol.PresenceConfirmed,
            new PresenceConfirmed(handle, device, now, now + ttl, backplane.InstanceId, initial), timeout.Token);
        state.LastPresence = initial;
        if (registry.ConnectionsForDevice(handle, device).Count == 1)
            await SendPresenceAsync(handle, state.AuthGeneration, devices);
    }

    internal async Task DisconnectPresenceAsync(string handle, string device, long generation = 0)
    {
        if (registry.ConnectionsForDevice(handle, device).Count != 0) return;
        await backplane.ClearDevicePresenceAsync(handle, device);
        if (registry.ConnectionsFor(handle).Count == 0) await backplane.ClearPresenceAsync(handle);
        await SendPresenceAsync(handle, generation);
    }

    internal async Task RevokePresenceAsync(string handle, string device, long generation)
    {
        using var lease = await registry.EnterPresenceAsync(handle);
        registry.RevokeDevice(handle, device);
        await DisconnectPresenceAsync(handle, device, generation);
    }

    internal static async Task ForgetPresenceAsync(ConnectionRegistry registry, IBackplane backplane,
        string handle)
    {
        using var lease = await registry.EnterPresenceAsync(handle);
        foreach (var device in registry.RevokeUnauthorizedDevices(handle, new HashSet<string>(StringComparer.Ordinal)))
            await backplane.ClearDevicePresenceAsync(handle, device);
        await backplane.ClearPresenceAsync(handle);
    }

    internal async Task RenewPresenceAsync(string handle, CancellationToken ct)
    {
        using var lease = await registry.EnterPresenceAsync(handle, ct);
        var local = registry.OnlineDeviceIds(handle);
        if (local.Count == 0) return;
        await backplane.SetPresenceAsync(handle, ct);
        foreach (var device in local) await backplane.SetDevicePresenceAsync(handle, device, ct);
    }

    private async Task SendPresenceAsync(string handle, long authGeneration, string[]? devices = null)
    {
        var connections = registry.ConnectionsFor(handle);
        if (connections.Count == 0) return;
        devices ??= OnlineDevices(handle);
        await Task.WhenAll(connections.Select(async id =>
        {
            var state = registry.Get(id);
            if (state is not { Authenticated: true, DeviceId: { } device, LastPresence: { } previous }
                || !devices.Contains(device, StringComparer.Ordinal)) return;
            var generation = Math.Max(previous.AuthGeneration, authGeneration);
            if (generation == previous.AuthGeneration && previous.Devices.SequenceEqual(devices)) return;
            var next = previous with { Revision = previous.Revision + 1, Devices = devices, AuthGeneration = generation };
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await hub.Clients.Client(id).SendAsync(OnlineRelayMethods.PresenceChanged, next, timeout.Token);
                state.LastPresence = next;
            }
            catch (Exception ex) when (ex is IOException or HubException or OperationCanceledException)
            {
                logger.LogWarning(ex, "Presence update failed; closing the stale subscription.");
                state.AbortConnection?.Invoke();
            }
        }));
    }
}
