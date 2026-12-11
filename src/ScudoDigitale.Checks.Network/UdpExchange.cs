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

/// <summary>Sends one UDP datagram to one device and collects what that device sends back.</summary>
public interface IUdpExchange
{
    /// <summary>Sends <paramref name="request"/> and waits for the answers.</summary>
    /// <param name="target">The device and its port: always an address of the authorized range, never a multicast group.</param>
    /// <param name="request">The datagram.</param>
    /// <param name="wait">How long to wait for answers.</param>
    /// <param name="cancellationToken">Stops waiting.</param>
    /// <returns>The datagrams that came from the address of <paramref name="target"/>, at most <see cref="UdpExchange.MaxAnswers"/>.</returns>
    Task<IReadOnlyList<byte[]>> ExchangeAsync(IPEndPoint target, byte[] request, TimeSpan wait, CancellationToken cancellationToken);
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

    /// <inheritdoc />
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<IReadOnlyList<byte[]>> ExchangeAsync(IPEndPoint target, byte[] request, TimeSpan wait, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var answers = new List<byte[]>();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(wait);
        try
        {
            using var udp = new UdpClient(target.AddressFamily);
            await udp.SendAsync(request, target, limit.Token).ConfigureAwait(false);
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
        catch (SocketException)
        {
            // Nothing listens on the port (the system reports it as a reset), or the datagram could not leave.
        }

        return answers;
    }
}
