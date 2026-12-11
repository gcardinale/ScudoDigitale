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

namespace ScudoDigitale.Checks.Network.Tests;

/// <summary>Only this computer's loopback address is used: nothing leaves it.</summary>
public sealed class TcpConnectProberTests
{
    [Fact]
    public async Task ProbeAsync_WhenAServiceListens_ShouldSayOpen()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;

            var result = await new TcpConnectProber().ProbeAsync(IPAddress.Loopback, port, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

            Assert.Equal(TcpProbeResult.Open, result);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task ProbeAsync_WhenNothingListens_ShouldSayClosed()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        var result = await new TcpConnectProber().ProbeAsync(IPAddress.Loopback, port, TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);

        Assert.Equal(TcpProbeResult.Closed, result);
    }

    [Fact]
    public async Task ProbeAsync_WhenTheTimeLimitPassesFirst_ShouldSayNoAnswer()
    {
        // A limit shorter than a millisecond is over before the attempt starts.
        var result = await new TcpConnectProber().ProbeAsync(IPAddress.Loopback, 9, TimeSpan.FromTicks(1), TestContext.Current.CancellationToken);

        Assert.Equal(TcpProbeResult.NoAnswer, result);
    }

    [Fact]
    public async Task ProbeAsync_WhenTheUserStops_ShouldThrowInsteadOfSayingNoAnswer()
    {
        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new TcpConnectProber().ProbeAsync(IPAddress.Loopback, 9, TimeSpan.FromSeconds(5), stop.Token));
    }

    [Fact]
    public async Task ProbeAsync_WhenAddressIsNull_ShouldThrow()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() => new TcpConnectProber().ProbeAsync(null!, 80, TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(SocketError.ConnectionRefused, TcpProbeResult.Closed)]
    [InlineData(SocketError.TimedOut, TcpProbeResult.NoAnswer)]
    [InlineData(SocketError.HostUnreachable, TcpProbeResult.NoAnswer)]
    [InlineData(SocketError.NetworkUnreachable, TcpProbeResult.NoAnswer)]
    [InlineData(SocketError.AccessDenied, TcpProbeResult.NoAnswer)]
    public void Classify_WhenTheAttemptFails_ShouldTreatOnlyARefusalAsADevice(SocketError error, TcpProbeResult expected)
    {
        Assert.Equal(expected, TcpConnectProber.Classify(error));
    }
}
