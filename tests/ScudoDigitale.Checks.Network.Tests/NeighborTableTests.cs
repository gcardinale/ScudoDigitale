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

namespace ScudoDigitale.Checks.Network.Tests;

public sealed class NeighborTableTests
{
    [Fact]
    public void Parse_WhenWindowsPrintsTheTableInEnglish_ShouldReturnTheDevicesOnly()
    {
        const string text = """

            Interface: 192.168.0.10 --- 0x5
              Internet Address      Physical Address      Type
              192.168.0.1           a4-b1-c1-0d-e1-f1     dynamic
              192.168.0.23          3c-22-fb-10-20-30     dynamic
              192.168.0.255         ff-ff-ff-ff-ff-ff     static
              224.0.0.22            01-00-5e-00-00-16     static

            """;

        var entries = NeighborTable.Parse(text);

        Assert.Equal([("192.168.0.1", "a4:b1:c1:0d:e1:f1"), ("192.168.0.23", "3c:22:fb:10:20:30")], Describe(entries));
    }

    [Fact]
    public void Parse_WhenWindowsPrintsTheTableInItalianWithCarriageReturns_ShouldReadIt()
    {
        const string text = "Interfaccia: 192.168.0.10 --- 0x5\r\n  Indirizzo Internet    Indirizzo fisico      Tipo\r\n  192.168.0.1           a4-b1-c1-0d-e1-f1     dinamico\r\n";

        Assert.Equal([("192.168.0.1", "a4:b1:c1:0d:e1:f1")], Describe(NeighborTable.Parse(text)));
    }

    [Fact]
    public void Parse_WhenMacOsPrintsShortGroupsAndIncompleteEntries_ShouldReadTheCompleteOnes()
    {
        const string text = """
            ? (192.168.0.1) at a4:b1:c1:d:e1:f1 on en0 ifscope [ethernet]
            ? (192.168.0.7) at (incomplete) on en0 ifscope [ethernet]
            ? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
            """;

        Assert.Equal([("192.168.0.1", "a4:b1:c1:0d:e1:f1")], Describe(NeighborTable.Parse(text)));
    }

    [Fact]
    public void Parse_WhenLinuxTableHasAnIncompleteEntry_ShouldSkipItsZeroAddress()
    {
        const string text = """
            IP address       HW type     Flags       HW address            Mask     Device
            192.168.0.1      0x1         0x2         a4:b1:c1:0d:e1:f1     *        wlan0
            192.168.0.9      0x1         0x0         00:00:00:00:00:00     *        wlan0
            """;

        Assert.Equal([("192.168.0.1", "a4:b1:c1:0d:e1:f1")], Describe(NeighborTable.Parse(text)));
    }

    [Theory]
    [InlineData("0x0", false)]
    [InlineData("0x4", false)]
    [InlineData("0x2", true)]
    [InlineData("0x6", true)]
    [InlineData("0xC", false)]
    public void Parse_WhenALinuxEntryIsNotComplete_ShouldSkipItEvenWithAHardwareAddress(string flags, bool listed)
    {
        // A device that stopped answering keeps its last address with flags 0x0.
        var text = $"IP address       HW type     Flags       HW address            Mask     Device\n192.168.0.7      0x1         {flags}         a4:b1:c1:0d:e1:07     *        wlan0\n";

        Assert.Equal(listed ? 1 : 0, NeighborTable.Parse(text).Count);
    }

    [Fact]
    public void Parse_WhenTheSameDeviceIsListedTwice_ShouldReturnItOnce()
    {
        const string text = "192.168.0.1  a4-b1-c1-0d-e1-f1  dynamic\n192.168.0.1  a4-b1-c1-0d-e1-f1  dynamic\n";

        Assert.Single(NeighborTable.Parse(text));
    }

    [Theory]
    [InlineData("192.168.0.1   a4-b1-c1-0d-e1-f1-00   dynamic")]
    [InlineData("192.168.0.1   a4-b1-c1-0d-e1   dynamic")]
    [InlineData("192.168.0.1   a4-b1:c1-0d-e1-f1   dynamic")]
    [InlineData("192.168.0.1.5   a4-b1-c1-0d-e1-f1   dynamic")]
    [InlineData("999.168.0.1   a4-b1-c1-0d-e1-f1   dynamic")]
    [InlineData("1192.168.0.1   a4-b1-c1-0d-e1-f1   dynamic")]
    [InlineData("x192.168.0.1   a4-b1-c1-0d-e1-f1   dynamic")]
    [InlineData("192.168.0.1x   a4-b1-c1-0d-e1-f1   dynamic")]
    [InlineData("192.168.0.1   ga4-b1-c1-0d-e1-f1   dynamic")]
    [InlineData("192.168.0.1   (incomplete)")]
    public void Parse_WhenALineIsNotAnEntry_ShouldSkipIt(string line)
    {
        Assert.Empty(NeighborTable.Parse(line));
    }

    [Theory]
    [InlineData("a4:b1:c1:0d:e1:f1", "a4:b1:c1:0d:e1:f1")]
    [InlineData("A4-B1-C1-0D-E1-F1", "a4:b1:c1:0d:e1:f1")]
    [InlineData("a4:b1:c1:d:e1:f", "a4:b1:c1:0d:e1:0f")]
    public void TryParseMac_WhenTextIsAHardwareAddress_ShouldReadIt(string text, string expected)
    {
        Assert.True(NeighborTable.TryParseMac(text, out var mac));
        Assert.Equal(expected, NeighborTable.Format(mac));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("a4:b1:c1:0d:e1")]
    [InlineData("a4:b1:c1:0d:e1:f1:00")]
    [InlineData("a4:b1-c1:0d:e1:f1")]
    [InlineData("a4:b1:c1:0d:e1:f1\n")]
    [InlineData(" a4:b1:c1:0d:e1:f1")]
    [InlineData("a4:b1:c1:0d:e1:fff")]
    [InlineData("a4b1c10de1f1")]
    public void TryParseMac_WhenTextIsNotAHardwareAddress_ShouldRefuseIt(string? text)
    {
        Assert.False(NeighborTable.TryParseMac(text, out _));
    }

    [Theory]
    [InlineData("a4:b1:c1:0d:e1:f1", true)]
    [InlineData("a6:b1:c1:0d:e1:f1", true)]
    [InlineData("00:00:00:00:00:00", false)]
    [InlineData("ff:ff:ff:ff:ff:ff", false)]
    [InlineData("01:00:5e:00:00:16", false)]
    [InlineData("33:33:00:00:00:01", false)]
    [InlineData("00:00:00:00:00:01", true)]
    public void IsUnicast_WhenGivenAnAddress_ShouldTellASingleDevice(string text, bool expected)
    {
        Assert.Equal(expected, NeighborTable.IsUnicast(FakeNeighbors.Mac(text)));
    }

    [Fact]
    public void IsUnicast_WhenTheAddressIsNotSixBytes_ShouldRefuseIt()
    {
        Assert.False(NeighborTable.IsUnicast(new System.Net.NetworkInformation.PhysicalAddress([0xa4, 0xb1, 0xc1, 0x0d, 0xe1])));
    }

    [Theory]
    [InlineData("a4:b1:c1:0d:e1:f1", false)]
    [InlineData("a6:b1:c1:0d:e1:f1", true)]
    [InlineData("da:a1:19:00:00:01", true)]
    [InlineData("00:00:00:00:00:01", false)]
    public void IsRandomized_WhenGivenAnAddress_ShouldTellAPrivateOne(string text, bool expected)
    {
        Assert.Equal(expected, NeighborTable.IsRandomized(FakeNeighbors.Mac(text)));
    }

    [Fact]
    public void IsRandomized_WhenTheAddressIsEmpty_ShouldSayNo()
    {
        Assert.False(NeighborTable.IsRandomized(System.Net.NetworkInformation.PhysicalAddress.None));
    }

    [Fact]
    public void Methods_WhenGivenNull_ShouldThrow()
    {
        Assert.Throws<ArgumentNullException>(() => NeighborTable.Parse(null!));
        Assert.Throws<ArgumentNullException>(() => NeighborTable.IsUnicast(null!));
        Assert.Throws<ArgumentNullException>(() => NeighborTable.IsRandomized(null!));
        Assert.Throws<ArgumentNullException>(() => NeighborTable.Format(null!));
    }

    private static (string, string)[] Describe(IEnumerable<Neighbor> entries) =>
        [.. entries.Select(e => (e.Address.ToString(), NeighborTable.Format(e.Mac)))];
}
