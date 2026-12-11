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

public sealed class Ipv4RangeTests
{
    [Theory]
    [InlineData("192.168.1.0/24", 0xC0A80100u, 24)]
    [InlineData("10.0.0.0/8", 0x0A000000u, 8)]
    [InlineData("0.0.0.0/0", 0u, 0)]
    [InlineData("255.255.255.255/32", 0xFFFFFFFFu, 32)]
    [InlineData("192.168.1.10", 0xC0A8010Au, 32)]
    [InlineData("172.16.4.0/22", 0xAC100400u, 22)]
    [InlineData("192.168.1.128/25", 0xC0A80180u, 25)]
    public void TryParse_WhenTextIsAValidRange_ShouldReadNetworkAndPrefix(string text, uint network, int prefix)
    {
        Assert.True(Ipv4Range.TryParse(text, out var range));
        Assert.Equal(network, range.Network);
        Assert.Equal(prefix, range.PrefixLength);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("192.168.1.0/")]
    [InlineData("192.168.1/24")]
    [InlineData("192.168.1.0.0/24")]
    [InlineData("192.168.01.0/24")]
    [InlineData("010.0.0.1")]
    [InlineData("01.2.3.4")]
    [InlineData("192.168.1.0/024")]
    [InlineData("192.168.1.0/33")]
    [InlineData("192.168.1.0/-1")]
    [InlineData("192.168.256.0/24")]
    [InlineData("0x7f.0.0.1")]
    [InlineData("10.1")]
    [InlineData(" 192.168.1.0/24")]
    [InlineData("192.168.1.0/24\n")]
    [InlineData("192.168.1.0/24/24")]
    [InlineData("fe80::/64")]
    [InlineData("192.168.1.1/24")]
    [InlineData("192.168.1.0/23")]
    public void TryParse_WhenTextIsNotACleanIpv4Range_ShouldReturnFalse(string? text)
    {
        Assert.False(Ipv4Range.TryParse(text, out var range));
        Assert.Null(range);
    }

    [Theory]
    [InlineData("192.168.1.23", 24, "192.168.1.0/24")]
    [InlineData("10.20.30.40", 8, "10.0.0.0/8")]
    [InlineData("10.20.30.40", 0, "0.0.0.0/0")]
    [InlineData("10.20.30.40", 32, "10.20.30.40/32")]
    [InlineData("172.16.7.200", 22, "172.16.4.0/22")]
    public void FromAddress_WhenAddressHasHostBits_ShouldClearThem(string address, int prefix, string expected)
    {
        Assert.Equal(expected, Ipv4Range.FromAddress(IPAddress.Parse(address), prefix).ToString());
    }

    [Fact]
    public void FromAddress_WhenArgumentsAreInvalid_ShouldThrow()
    {
        Assert.Throws<ArgumentNullException>(() => Ipv4Range.FromAddress(null!, 24));
        Assert.Throws<ArgumentException>(() => Ipv4Range.FromAddress(IPAddress.IPv6Loopback, 64));
        Assert.Throws<ArgumentOutOfRangeException>(() => Ipv4Range.FromAddress(IPAddress.Loopback, -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => Ipv4Range.FromAddress(IPAddress.Loopback, 33));
    }

    [Theory]
    [InlineData("192.168.0.0/16", "192.168.1.0/24", true)]
    [InlineData("192.168.1.0/24", "192.168.1.0/24", true)]
    [InlineData("192.168.1.0/24", "192.168.1.77", true)]
    [InlineData("192.168.1.0/24", "192.168.0.0/16", false)]
    [InlineData("192.168.0.0/24", "192.168.0.0/22", false)]
    [InlineData("192.168.1.0/24", "192.168.2.0/24", false)]
    [InlineData("192.168.1.0/25", "192.168.1.128/25", false)]
    [InlineData("0.0.0.0/0", "8.8.8.8", true)]
    public void Contains_WhenComparingRanges_ShouldRequireTheWholeOtherRangeInside(string outer, string inner, bool expected)
    {
        Assert.True(Ipv4Range.TryParse(outer, out var a));
        Assert.True(Ipv4Range.TryParse(inner, out var b));
        Assert.Equal(expected, a.Contains(b));
    }

    [Fact]
    public void Contains_WhenOtherIsNull_ShouldThrow()
    {
        Assert.True(Ipv4Range.TryParse("10.0.0.0/8", out var range));
        Assert.Throws<ArgumentNullException>(() => range.Contains((Ipv4Range)null!));
        Assert.Throws<ArgumentNullException>(() => range.Contains((IPAddress)null!));
    }

    [Theory]
    [InlineData("192.168.0.0/24", "192.168.0.0", true)]
    [InlineData("192.168.0.0/24", "192.168.0.255", true)]
    [InlineData("192.168.0.0/24", "192.168.1.0", false)]
    [InlineData("192.168.0.0/24", "192.167.255.255", false)]
    [InlineData("10.10.100.12/32", "10.10.100.12", true)]
    [InlineData("10.10.100.12/32", "10.10.100.13", false)]
    [InlineData("192.168.0.0/24", "::ffff:192.168.0.5", false)]
    [InlineData("192.168.0.0/24", "fe80::1", false)]
    [InlineData("192.168.0.0/24", "c0a8:5::", false)]
    public void Contains_WhenGivenAnAddress_ShouldTellWhetherItIsInTheRange(string range, string address, bool expected)
    {
        Assert.True(Ipv4Range.TryParse(range, out var parsed));

        Assert.Equal(expected, parsed.Contains(IPAddress.Parse(address)));
    }

    [Theory]
    [InlineData("192.168.0.0/30", "192.168.0.1,192.168.0.2")]
    [InlineData("192.168.0.4/31", "192.168.0.4,192.168.0.5")]
    [InlineData("10.10.100.12/32", "10.10.100.12")]
    [InlineData("192.168.0.0/29", "192.168.0.1,192.168.0.2,192.168.0.3,192.168.0.4,192.168.0.5,192.168.0.6")]
    public void HostAddresses_WhenAsked_ShouldLeaveOutNetworkAndBroadcastExceptOnPointToPointLinks(string range, string expected)
    {
        Assert.True(Ipv4Range.TryParse(range, out var parsed));

        Assert.Equal(expected, string.Join(',', parsed.HostAddresses()));
    }

    [Fact]
    public void HostAddresses_WhenTheRangeIsTheWholeTopOfTheSpace_ShouldStopAtItsLastHost()
    {
        Assert.True(Ipv4Range.TryParse("255.255.255.252/30", out var top));
        Assert.True(Ipv4Range.TryParse("192.168.4.0/22", out var large));

        Assert.Equal("255.255.255.253,255.255.255.254", string.Join(',', top.HostAddresses()));
        Assert.Equal(1022, large.HostAddresses().Count());
        Assert.Equal("192.168.4.1", large.HostAddresses().First().ToString());
        Assert.Equal("192.168.7.254", large.HostAddresses().Last().ToString());
    }

    [Theory]
    [InlineData("10.0.0.0/8", true)]
    [InlineData("10.255.255.0/24", true)]
    [InlineData("172.16.0.0/12", true)]
    [InlineData("172.31.255.0/24", true)]
    [InlineData("192.168.0.0/16", true)]
    [InlineData("192.168.1.0/24", true)]
    [InlineData("0.0.0.0/0", false)]
    [InlineData("8.0.0.0/7", false)]
    [InlineData("11.0.0.0/24", false)]
    [InlineData("9.255.255.0/24", false)]
    [InlineData("172.0.0.0/11", false)]
    [InlineData("172.32.0.0/24", false)]
    [InlineData("172.15.255.0/24", false)]
    [InlineData("192.169.0.0/24", false)]
    [InlineData("100.64.0.0/24", false)]
    [InlineData("169.254.0.0/16", false)]
    [InlineData("8.8.8.8", false)]
    public void IsPrivate_WhenRangeIsChecked_ShouldAcceptOnlyRangesInsideRfc1918(string text, bool expected)
    {
        Assert.True(Ipv4Range.TryParse(text, out var range));
        Assert.Equal(expected, range.IsPrivate);
    }

    [Theory]
    [InlineData("192.168.1.0/24", 256L)]
    [InlineData("192.168.0.0/22", 1024L)]
    [InlineData("192.168.1.1", 1L)]
    [InlineData("0.0.0.0/0", 4294967296L)]
    public void AddressCount_WhenRangeIsRead_ShouldCountEveryAddress(string text, long expected)
    {
        Assert.True(Ipv4Range.TryParse(text, out var range));
        Assert.Equal(expected, range.AddressCount);
    }

    [Fact]
    public void Equals_WhenSameRangeIsWrittenDifferently_ShouldBeEqual()
    {
        Assert.True(Ipv4Range.TryParse("192.168.1.0/24", out var parsed));
        var built = Ipv4Range.FromAddress(IPAddress.Parse("192.168.1.99"), 24);

        Assert.Equal(parsed, built);
        Assert.Equal(parsed.GetHashCode(), built.GetHashCode());
        Assert.Equal("192.168.1.0/24", built.ToString());
    }

    [Theory]
    [InlineData("192.168.1.0/24,192.168.1.0/24", "192.168.1.0/24")]
    [InlineData("192.168.1.128/25,192.168.1.0/24", "192.168.1.0/24")]
    [InlineData("192.168.1.0/24,192.168.1.128/25", "192.168.1.0/24")]
    [InlineData("192.168.2.0/24,192.168.1.0/24", "192.168.1.0/24,192.168.2.0/24")]
    [InlineData("192.168.0.0/22,192.168.1.0/24,192.168.3.7,10.0.0.0/24", "10.0.0.0/24,192.168.0.0/22")]
    [InlineData("192.168.1.0/25,192.168.1.128/25", "192.168.1.0/25,192.168.1.128/25")]
    public void MergeOverlapping_WhenRangesAreNestedOrRepeated_ShouldKeepOnlyTheOuterOnes(string input, string expected)
    {
        var ranges = input.Split(',').Select(r => Ipv4Range.TryParse(r, out var range) ? range : throw new ArgumentException(r));

        var merged = Ipv4Range.MergeOverlapping(ranges);

        Assert.Equal(expected.Split(','), merged.Select(r => r.ToString()));
    }

    [Fact]
    public void MergeOverlapping_WhenListIsEmpty_ShouldReturnNothing()
    {
        Assert.Empty(Ipv4Range.MergeOverlapping([]));
    }

    [Fact]
    public void MergeOverlapping_WhenListOrItemIsNull_ShouldThrow()
    {
        Assert.Throws<ArgumentNullException>(() => Ipv4Range.MergeOverlapping(null!));
        Assert.True(Ipv4Range.TryParse("192.168.1.0/24", out var range));
        Assert.Throws<ArgumentNullException>(() => Ipv4Range.MergeOverlapping([range, null!]));
    }
}
