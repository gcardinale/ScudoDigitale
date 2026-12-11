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

        Assert.Equal(["192.168.1.0/24", "10.0.4.0/22"], subnets.Select(s => s.Range.ToString()));
        Assert.Equal(["Ethernet", "Wi-Fi"], subnets.Select(s => s.AdapterName));
        Assert.Equal(["Ethernet adapter", "Wi-Fi adapter"], subnets.Select(s => s.AdapterDescription));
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
    public void Select_WhenTwoAdaptersShareANetwork_ShouldReturnItForEachAdapter()
    {
        // A VPN adapter with the same range as the Wi-Fi must not be hidden behind it.
        var subnets = Select(
        [
            Adapter(OperationalStatus.Up, NetworkInterfaceType.Wireless80211, ("192.168.1.23", 24)),
            new AdapterInfo("Ethernet 3", "TAP-Windows Adapter V9", OperationalStatus.Up, NetworkInterfaceType.Ethernet, [new UnicastInfo(IPAddress.Parse("192.168.1.200"), 24)]),
        ]);

        Assert.Equal(["192.168.1.0/24", "192.168.1.0/24"], subnets.Select(s => s.Range.ToString()));
        Assert.Equal(["Wi-Fi", "Ethernet 3"], subnets.Select(s => s.AdapterName));
    }

    [Fact]
    public void Select_WhenOneAdapterHasTwoAddressesInANetwork_ShouldReturnItOnce()
    {
        var subnets = Select([Adapter(OperationalStatus.Up, NetworkInterfaceType.Ethernet, ("192.168.1.23", 24), ("192.168.1.24", 24))]);

        Assert.Equal("Ethernet", Assert.Single(subnets).AdapterName);
    }

    [Fact]
    public void Select_WhenVpnAdapterReportsEthernet_ShouldKeepItWithItsName()
    {
        // FortiClient on 09/12/2026: the adapter type is Ethernet, only the name tells it is a VPN (ADR-009).
        var adapter = new AdapterInfo(
            "Ethernet 3",
            "Fortinet SSL VPN Virtual Ethernet Adapter",
            OperationalStatus.Up,
            NetworkInterfaceType.Ethernet,
            [new UnicastInfo(IPAddress.Parse("10.212.134.200"), 24)]);

        var network = Assert.Single(Select([adapter]));

        Assert.Equal("10.212.134.0/24", network.Range.ToString());
        Assert.True(network.LooksLikeVpn);
    }

    [Fact]
    public void GetSubnets_WhenReadingThisComputer_ShouldReturnOnlyValidIpv4Networks()
    {
        // Reads the adapter configuration only: nothing is sent on the network.
        var subnets = new SystemLocalSubnetSource().GetNetworks();

        Assert.All(subnets, s => Assert.InRange(s.Range.PrefixLength, 1, 32));
        Assert.Equal(subnets.Count, subnets.Distinct().Count());
        Assert.DoesNotContain(subnets, s => s.Range.ToString().StartsWith("127.", StringComparison.Ordinal));
    }

    private static readonly Dictionary<NetworkInterfaceType, string> Names = new()
    {
        [NetworkInterfaceType.Ethernet] = "Ethernet",
        [NetworkInterfaceType.Wireless80211] = "Wi-Fi",
        [NetworkInterfaceType.Loopback] = "Loopback",
        [NetworkInterfaceType.Tunnel] = "Tunnel",
        [NetworkInterfaceType.Ppp] = "PPP",
    };

    private static AdapterInfo Adapter(OperationalStatus status, NetworkInterfaceType type, params (string Address, int Prefix)[] addresses) =>
        new(Names[type], Names[type] + " adapter", status, type, [.. addresses.Select(a => new UnicastInfo(IPAddress.Parse(a.Address), a.Prefix))]);
}
