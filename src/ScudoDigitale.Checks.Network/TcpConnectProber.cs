// ╔═══════════════════════════════════════════════════════════════╗
// ║   ███████╗ ██████╗██╗   ██╗██████╗  ██████╗                   ║
// ║   ██╔════╝██╔════╝██║   ██║██╔══██╗██╔═══██╗                  ║
// ║   ███████╗██║     ██║   ██║██║  ██║██║   ██║                  ║
// ║   ╚════██║██║     ██║   ██║██║  ██║██║   ██║                  ║
// ║   ███████║╚██████╗╚██████╔╝██████╔╝╚██████╔╝  D I G I T A L E ║
// ║   ╚══════╝ ╚═════╝ ╚═════╝ ╚═════╝  ╚═════╝                   ║
// ║   Security check: network, Wi-Fi, websites, email, Bluetooth, ║
// ║   GDPR and NIS2.   © 2026 Gaetano Cardinale — gcardinale.it   ║
// ╠═══════════════════════════════════════════════════════════════╣
// ║ SPDX-License-Identifier: AGPL-3.0-or-later                    ║
// ║ Attribution required (AGPL sec. 7(b)): see NOTICE file        ║
// ╚═══════════════════════════════════════════════════════════════╝

using System.Net;
using System.Net.Sockets;

namespace ScudoDigitale.Checks.Network;

/// <summary>What one TCP connection attempt showed about a port.</summary>
public enum TcpProbeResult
{
    /// <summary>Nothing came back within the time limit: the device is absent, or a firewall drops the attempt.</summary>
    NoAnswer,

    /// <summary>The device refused the connection: it is there, and nothing listens on the port.</summary>
    Closed,

    /// <summary>The connection was accepted: a service listens on the port. It is closed at once, without sending anything.</summary>
    Open,

    /// <summary>
    /// The attempt was stopped on this computer and never reached the network: a firewall or an
    /// antivirus refused it, or the system ran out of resources. It says nothing about the device.
    /// </summary>
    Blocked,
}

/// <summary>Tries to open a TCP connection to one port of one device, as any program does, without privileges.</summary>
public interface ITcpProber
{
    /// <summary>Tries to connect, then closes the connection without sending anything.</summary>
    /// <param name="address">The device.</param>
    /// <param name="port">The port, from 1 to 65535.</param>
    /// <param name="timeout">How long to wait for an answer.</param>
    /// <param name="cancellationToken">Stops the attempt.</param>
    /// <returns>What the attempt showed.</returns>
    Task<TcpProbeResult> ProbeAsync(IPAddress address, int port, TimeSpan timeout, CancellationToken cancellationToken);
}

/// <summary>Connects with the sockets of the system (a full TCP handshake, no raw packets).</summary>
public sealed class TcpConnectProber : ITcpProber
{
    private static readonly SocketError[] LocalErrors =
    [
        SocketError.AccessDenied,
        SocketError.NoBufferSpaceAvailable,
        SocketError.NetworkUnreachable,
        SocketError.NetworkDown,
        SocketError.AddressNotAvailable,
        SocketError.TooManyOpenSockets,
    ];

    private readonly Func<Socket, IPEndPoint, CancellationToken, ValueTask> connect;

    /// <summary>Creates the prober on the sockets of the system.</summary>
    public TcpConnectProber()
        : this((socket, endPoint, token) => socket.ConnectAsync(endPoint, token))
    {
    }

    /// <summary>Creates the prober with another way to connect, for the tests.</summary>
    /// <param name="connect">Connects a socket to an end point.</param>
    internal TcpConnectProber(Func<Socket, IPEndPoint, CancellationToken, ValueTask> connect) => this.connect = connect;

    /// <inheritdoc />
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<TcpProbeResult> ProbeAsync(IPAddress address, int port, TimeSpan timeout, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(address);
        cancellationToken.ThrowIfCancellationRequested();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        try
        {
            using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            await connect(socket, new IPEndPoint(address, port), limit.Token).ConfigureAwait(false);
            return TcpProbeResult.Open;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return TcpProbeResult.NoAnswer;
        }
        catch (SocketException e)
        {
            return Classify(e.SocketErrorCode);
        }
    }

    /// <summary>
    /// Only a refusal proves that a device is there. An error raised on this computer means the
    /// attempt never left it; every other error proves nothing.
    /// </summary>
    /// <param name="error">The error of the attempt.</param>
    /// <returns>What the error shows.</returns>
    internal static TcpProbeResult Classify(SocketError error) =>
        error == SocketError.ConnectionRefused ? TcpProbeResult.Closed
        : LocalErrors.Contains(error) ? TcpProbeResult.Blocked
        : TcpProbeResult.NoAnswer;
}
