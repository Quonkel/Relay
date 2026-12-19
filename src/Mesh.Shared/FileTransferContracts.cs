namespace Mesh.Shared;

/// <summary>
/// Limits on the encrypted binary channel between linked devices. The Relay only forwards opaque fragments.
/// </summary>
public static class FileTransferLimits
{
    /// <summary>Largest piece one chunk carries: a 1 MiB segment, its tag and the file header.</summary>
    public const int MaxPieceBytes = (1024 * 1024) + 1024;

    /// <summary>Receiver-wide limits, shared by all of the device's media sockets.</summary>
    public const int MaxSegmentsInFlight = 4;
    public const int MaxFilesInFlight = 4;

    /// <summary>Most item ids one inventory query or answer lists.</summary>
    public const int MaxHaveIds = 256;

    /// <summary>Longest file identifier in a topic run.</summary>
    public const int MaxIdChars = 64;

    /// <summary>Largest stored file the frames move.</summary>
    public const long MaxFileBytes = 4L * 1024 * 1024 * 1024;

    public static bool IsValidId(string? id)
        => id is { Length: > 0 and <= MaxIdChars }
           && id.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '.' or '-' or '_');
}

public static class MediaChannelProtocol
{
    public const string Route = "/media/v2";
    public const string Open = "OpenMedia";
    public const string Offered = "MediaOffered";
    public const string TicketHeader = "X-Mesh-Media-Ticket";
    public const int MaxRecordBytes = FileTransferLimits.MaxPieceBytes + 128;
    public static readonly TimeSpan PairTimeout = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(30);

    public static string TicketHash(string ticket) => Convert.ToHexString(
        System.Security.Cryptography.SHA256.HashData(Convert.FromHexString(ticket)));
}

/// <summary>Delivered to one authenticated event socket. Only the ticket is sent at WebSocket upgrade.</summary>
public sealed record MediaChannelOffer(Guid PairId, string PeerDevice, string Ticket, string PeerTicketHash);
