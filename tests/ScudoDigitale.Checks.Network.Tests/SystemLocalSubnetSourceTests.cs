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
using System.Net.NetworkInformation;
using static ScudoDigitale.Checks.Network.SystemLocalSubnetSource;

namespace ScudoDigitale.Checks.Network.Tests;

public sealed class SystemLocalSubnetSourceTests
{
    [Fact]
    public void Select_WhenAdapterIsUpEthernetOrWifi_ShouldReturnItsIpv4Networks()
    {
        var subnets = Select(
        [
            Adapter(OperationalStatus.Up, NetworkInterfaceType.Ethernet, ("192.168.1.23", 24), ("fe80::1", 64)),
            Adapter(OperationalStatus.Up, NetworkInterfaceType.Wireless80211, ("10.0.5.7", 22)),
        ]);

        Assert.Equal(["192.168.1.0/24", "10.0.4.0/22"], subnets.Select(s => s.ToString()));
    }

    [Theory]
    [InlineData(OperationalStatus.Down, NetworkInterfaceType.Ethernet)]
    [InlineData(OperationalStatus.Dormant, NetworkInterfaceType.Wireless80211)]
    [InlineData(OperationalStatus.Up, NetworkInterfaceType.Loopback)]
    [InlineData(OperationalStatus.Up, NetworkInterfaceType.Tunnel)]
    [InlineData(OperationalStatus.Up, NetworkInterfaceType.Ppp)]
    public void Select_WhenAdapterIsDownOrNotALan_ShouldLeaveItOut(OperationalStatus status, NetworkInterfaceType type)
    {
        Assert.Empty(Select([Adapter(status, type, ("192.168.1.23", 24))]));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(33)]
    public void Select_WhenPrefixIsUnknownOrInvalid_ShouldIgnoreTheAddress(int prefix)
    {
        Assert.Empty(Select([Adapter(OperationalStatus.Up, NetworkInterfaceType.Ethernet, ("192.168.1.23", prefix))]));
    }

    [Fact]
    public void Select_WhenTwoAddressesShareANetwork_ShouldReturnItOnce()
    {
        var subnets = Select(
        [
            Adapter(OperationalStatus.Up, NetworkInterfaceType.Ethernet, ("192.168.1.23", 24)),
            Adapter(OperationalStatus.Up, NetworkInterfaceType.Wireless80211, ("192.168.1.40", 24)),
        ]);

        Assert.Single(subnets);
    }

    [Fact]
    public void GetSubnets_WhenReadingThisComputer_ShouldReturnOnlyValidIpv4Networks()
    {
        // Reads the adapter configuration only: nothing is sent on the network.
        var subnets = new SystemLocalSubnetSource().GetSubnets();

        Assert.All(subnets, s => Assert.InRange(s.PrefixLength, 1, 32));
        Assert.Equal(subnets.Count, subnets.Distinct().Count());
        Assert.DoesNotContain(subnets, s => s.ToString().StartsWith("127.", StringComparison.Ordinal));
    }

    private static AdapterInfo Adapter(OperationalStatus status, NetworkInterfaceType type, params (string Address, int Prefix)[] addresses) =>
        new(status, type, [.. addresses.Select(a => new UnicastInfo(IPAddress.Parse(a.Address), a.Prefix))]);
}
