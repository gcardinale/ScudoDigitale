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

/// <summary>What came back from one device.</summary>
/// <param name="Answers">The datagrams that came from the address asked, at most <see cref="UdpExchange.MaxAnswers"/>.</param>
/// <param name="Blocked">Whether the question was stopped on this computer (firewall, antivirus) and never left it.</param>
public sealed record UdpAnswers(IReadOnlyList<byte[]> Answers, bool Blocked = false);

/// <summary>Sends one UDP datagram to one device and collects what that device sends back.</summary>
public interface IUdpExchange
{
    /// <summary>Sends <paramref name="request"/> and waits for the answers.</summary>
    /// <param name="target">The device and its port: always an address of the authorized range, never a multicast group.</param>
    /// <param name="request">The datagram.</param>
    /// <param name="wait">How long to wait for answers.</param>
    /// <param name="cancellationToken">Stops waiting.</param>
    /// <returns>The answers, and whether the question was stopped on this computer.</returns>
    Task<UdpAnswers> ExchangeAsync(IPEndPoint target, byte[] request, TimeSpan wait, CancellationToken cancellationToken);
}

/// <summary>
/// Uses a UDP socket of the system on a port chosen by the system. The question goes to the device
/// itself, not to a multicast group: the answer then comes from the address asked, which the
/// firewall of the system lets through, and nothing leaves the authorized range.
/// </summary>
public sealed class UdpExchange : IUdpExchange
{
    /// <summary>The most answers kept from one device.</summary>
    public const int MaxAnswers = 16;

    private readonly Func<UdpClient, byte[], IPEndPoint, CancellationToken, ValueTask<int>> send;

    /// <summary>Creates the exchange on the sockets of the system.</summary>
    public UdpExchange()
        : this((udp, request, target, token) => udp.SendAsync(request, target, token))
    {
    }

    /// <summary>Creates the exchange with another way to send, for the tests.</summary>
    /// <param name="send">Sends a datagram.</param>
    internal UdpExchange(Func<UdpClient, byte[], IPEndPoint, CancellationToken, ValueTask<int>> send) => this.send = send;

    /// <inheritdoc />
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<UdpAnswers> ExchangeAsync(IPEndPoint target, byte[] request, TimeSpan wait, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var answers = new List<byte[]>();
        var blocked = false;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(wait);
        try
        {
            using var udp = new UdpClient(target.AddressFamily);
            await send(udp, request, target, limit.Token).ConfigureAwait(false);
            while (answers.Count < MaxAnswers)
            {
                var answer = await udp.ReceiveAsync(limit.Token).ConfigureAwait(false);
                if (answer.RemoteEndPoint.Address.Equals(target.Address))
                {
                    answers.Add(answer.Buffer);
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // The wait is over.
        }
        catch (SocketException e)
        {
            // Nothing listens on the port (the system reports it as a reset), or the datagram could
            // not leave this computer: told apart as for the connection attempts.
            blocked = TcpConnectProber.Classify(e.SocketErrorCode) == TcpProbeResult.Blocked;
        }

        return new UdpAnswers(answers, blocked);
    }
}
