using Mesh.Shared;

namespace Mesh.Relay;

/// <summary>
/// What this relay offers, served on /health. <see cref="OnlineOnly"/> and
/// <see cref="DurablePayloadStorage"/> describe Protocol 9 replication: frames are forwarded live and
/// never stored. <see cref="MessageInbox"/> is the one exception: a short-lived inbox for encrypted
/// Messages v2 envelopes, on for every account unless an admin switches it off. <see cref="AdminEndpoint"/>
/// is whether Mesh Admin's endpoint is on (MESH_RELAY_ADMINS=true).
/// </summary>
public sealed record RelayTransportCapabilities(
    int ProtocolVersion,
    bool OnlineOnly,
    bool DurablePayloadStorage,
    bool MetadataStore,
    bool SendResults,
    bool EphemeralDelivery,
    bool PresenceResolution,
    bool Fanout,
    bool Replication,
    bool OnlineDelivery,
    bool OnlineReplication,
    bool OnlineWake,
    bool DeviceRevocation,
    bool AgentHost,
    bool ContentlessPush,
    int MaxTransportBytes,
    int MaxFanoutRecipients,
    bool OnlineNotificationPreviews = true,
    bool MessagesV2 = false,
    bool MessageInbox = false,
    bool AdminEndpoint = false,
    string? FileTransport = null,
    string? SyncTransport = null,
    bool PresenceSnapshots = false)
{
    public static RelayTransportCapabilities Current(bool metadataStore, bool adminEndpoint = false)
        => new(
            MeshProtocol.Version,
            OnlineOnly: true,
            DurablePayloadStorage: false,
            MetadataStore: metadataStore,
            SendResults: true,
            EphemeralDelivery: true,
            PresenceResolution: true,
            Fanout: false,
            Replication: true,
            OnlineDelivery: true,
            OnlineReplication: true,
            OnlineWake: true,
            DeviceRevocation: true,
            AgentHost: true,
            ContentlessPush: true,
            OnlineReplicationLimits.MaxTransportBytes,
            FanoutProtocol.MaxRecipients,
            MessagesV2: true,
            MessageInbox: true,
            AdminEndpoint: adminEndpoint,
            FileTransport: ReplicationFeatures.Files,
            SyncTransport: ReplicationFeatures.Sync,
            PresenceSnapshots: true);
}
