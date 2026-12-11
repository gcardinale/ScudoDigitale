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

namespace ScudoDigitale.Checks.Network.Tests;

public sealed class LocalNetworkTests
{
    [Theory]
    [InlineData("Ethernet 3", "Fortinet SSL VPN Virtual Ethernet Adapter")]
    [InlineData("Ethernet 2", "TAP-Windows Adapter V9")]
    [InlineData("OpenVPN Data Channel Offload", "")]
    [InlineData("Office", "WireGuard Tunnel")]
    [InlineData("wg0", "")]
    [InlineData("tun0", "")]
    [InlineData("utun3", "")]
    [InlineData("Ethernet 4", "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter for Windows x64")]
    [InlineData("Ethernet 5", "PANGP Virtual Ethernet Adapter Secure")]
    [InlineData("Tailscale", "Tailscale Tunnel")]
    [InlineData("Ethernet 6", "Wintun Userspace Tunnel")]
    [InlineData("Company VPN", "")]
    [InlineData("ProtonVPN", "ProtonVPN Tunnel")]
    [InlineData("Ethernet 7", "NordVPN")]
    [InlineData("tailscale0", "")]
    [InlineData("Ethernet 8", "Some Vendor Tunnel")]
    public void LooksLikeVpn_WhenNameOrDescriptionIsOfAVpnClient_ShouldBeTrue(string name, string description)
    {
        Assert.True(Network(name, description).LooksLikeVpn);
    }

    [Theory]
    [InlineData("Wi-Fi", "Intel(R) Wi-Fi 6E AX211 160MHz")]
    [InlineData("Ethernet", "Realtek PCIe GbE Family Controller")]
    [InlineData("eth0", "")]
    [InlineData("en0", "")]
    [InlineData("wlan0", "")]
    [InlineData("vEthernet (WSL (Hyper-V firewall))", "Hyper-V Virtual Ethernet Adapter")]
    // VPN words inside another word do not count: "hostap" (Linux Wi-Fi driver) ends with "tap", "Neptun" with "tun".
    [InlineData("wlan0", "hostap")]
    [InlineData("Neptun", "")]
    [InlineData("Ethernet", "Tapestry LAN")]
    public void LooksLikeVpn_WhenAdapterIsAnOrdinaryLan_ShouldBeFalse(string name, string description)
    {
        Assert.False(Network(name, description).LooksLikeVpn);
    }

    [Fact]
    public void Constructor_WhenNamesHaveSpaces_ShouldTrimThem()
    {
        var network = Network("  Wi-Fi ", " Intel ");

        Assert.Equal("Wi-Fi", network.AdapterName);
        Assert.Equal("Intel", network.AdapterDescription);
        Assert.Equal("192.168.1.0/24", network.Range.ToString());
    }

    [Fact]
    public void Constructor_WhenAnArgumentIsNull_ShouldThrow()
    {
        var range = Range();

        Assert.Throws<ArgumentNullException>(() => new LocalNetwork(null!, "eth0", string.Empty));
        Assert.Throws<ArgumentNullException>(() => new LocalNetwork(range, null!, string.Empty));
        Assert.Throws<ArgumentNullException>(() => new LocalNetwork(range, "eth0", null!));
    }

    private static LocalNetwork Network(string name, string description) => new(Range(), name, description);

    private static Ipv4Range Range() => Ipv4Range.TryParse("192.168.1.0/24", out var range) ? range : throw new InvalidOperationException();
}
