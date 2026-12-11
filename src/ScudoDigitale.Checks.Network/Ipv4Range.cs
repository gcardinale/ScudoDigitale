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

using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace ScudoDigitale.Checks.Network;

/// <summary>
/// A block of IPv4 addresses in CIDR form, for example <c>192.168.1.0/24</c>. The network address
/// never has host bits set, so two equal ranges are always written the same way.
/// </summary>
public sealed partial record Ipv4Range
{
    /// <summary>The private ranges of RFC 1918. Carrier-grade NAT (100.64.0.0/10) is not one of them: it belongs to the provider.</summary>
    private static readonly Ipv4Range[] PrivateRanges =
    [
        new(0x0A000000u, 8),
        new(0xAC100000u, 12),
        new(0xC0A80000u, 16),
    ];

    private Ipv4Range(uint network, int prefixLength)
    {
        Network = network;
        PrefixLength = prefixLength;
    }

    /// <summary>The network address as a 32-bit number, most significant octet first.</summary>
    public uint Network { get; }

    /// <summary>Number of leading bits that identify the network, from 0 to 32.</summary>
    public int PrefixLength { get; }

    /// <summary>How many addresses the range contains, network and broadcast addresses included.</summary>
    public long AddressCount => 1L << (32 - PrefixLength);

    /// <summary>Whether the whole range lies inside one of the private ranges of RFC 1918.</summary>
    public bool IsPrivate => PrivateRanges.Any(p => p.Contains(this));

    /// <summary>
    /// Reads a range written as <c>a.b.c.d/p</c>, or a single address <c>a.b.c.d</c> (taken as <c>/32</c>).
    /// Only the plain decimal form is accepted: no leading zeros, no hexadecimal or shortened forms
    /// such as <c>10.1</c>, which <see cref="IPAddress.TryParse(string?, out IPAddress?)"/> would accept.
    /// </summary>
    /// <param name="text">The text to read.</param>
    /// <param name="range">The range read, or <see langword="null"/> when the text is not valid.</param>
    /// <returns><see langword="true"/> if the text is a valid range whose host bits are all zero.</returns>
    public static bool TryParse(string? text, [NotNullWhen(true)] out Ipv4Range? range)
    {
        range = null;
        var match = text is null ? Match.Empty : RangePattern().Match(text);
        if (!match.Success)
        {
            return false;
        }

        uint address = 0;
        foreach (Capture octet in match.Groups["octet"].Captures)
        {
            address = (address << 8) | uint.Parse(octet.Value, CultureInfo.InvariantCulture);
        }

        var prefix = match.Groups["prefix"].Success ? int.Parse(match.Groups["prefix"].Value, CultureInfo.InvariantCulture) : 32;
        if ((address & ~Mask(prefix)) != 0)
        {
            return false;
        }

        range = new Ipv4Range(address, prefix);
        return true;
    }

    /// <summary>
    /// Builds the range of the network an address belongs to, for example <c>192.168.1.23</c> with
    /// prefix 24 gives <c>192.168.1.0/24</c>.
    /// </summary>
    /// <param name="address">An IPv4 address of the network.</param>
    /// <param name="prefixLength">Length of the network prefix, from 0 to 32.</param>
    /// <returns>The range, with the host bits cleared.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="address"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="address"/> is not an IPv4 address.</exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="prefixLength"/> is outside 0-32.</exception>
    public static Ipv4Range FromAddress(IPAddress address, int prefixLength)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            throw new ArgumentException("Not an IPv4 address.", nameof(address));
        }

        ArgumentOutOfRangeException.ThrowIfNegative(prefixLength);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(prefixLength, 32);
        return new Ipv4Range(ToNumber(address) & Mask(prefixLength), prefixLength);
    }

    /// <summary>Whether every address of <paramref name="other"/> is also in this range.</summary>
    /// <param name="other">The range to test.</param>
    /// <returns><see langword="true"/> if <paramref name="other"/> is this range or lies inside it.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="other"/> is <see langword="null"/>.</exception>
    public bool Contains(Ipv4Range other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return other.PrefixLength >= PrefixLength && (other.Network & Mask(PrefixLength)) == Network;
    }

    /// <summary>Whether an IPv4 address belongs to this range.</summary>
    /// <param name="address">The address to test.</param>
    /// <returns><see langword="true"/> for an IPv4 address inside the range; <see langword="false"/> for any other address.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="address"/> is <see langword="null"/>.</exception>
    public bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.AddressFamily == AddressFamily.InterNetwork && (ToNumber(address) & Mask(PrefixLength)) == Network;
    }

    /// <summary>
    /// The addresses a device can have in this range, in order: every address except the network
    /// and broadcast addresses, which are kept only in a <c>/31</c> or <c>/32</c> where they are the
    /// only ones (RFC 3021).
    /// </summary>
    /// <returns>The host addresses.</returns>
    public IEnumerable<IPAddress> HostAddresses()
    {
        var first = PrefixLength >= 31 ? Network : Network + 1;
        var last = PrefixLength >= 31 ? Network + (uint)(AddressCount - 1) : Network + (uint)(AddressCount - 2);
        for (var value = (ulong)first; value <= last; value++)
        {
            yield return new IPAddress([(byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]);
        }
    }

    /// <summary>The address as a 32-bit number, most significant octet first, for sorting.</summary>
    /// <param name="address">An IPv4 address.</param>
    /// <returns>The number.</returns>
    internal static uint ToNumber(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    }

    /// <summary>
    /// Removes the ranges that lie inside another range of the list, and the duplicates. Two CIDR
    /// ranges either do not overlap or one contains the other, so what is left has no address in
    /// common and its <see cref="AddressCount"/> values can be added up.
    /// </summary>
    /// <param name="ranges">The ranges, in any order.</param>
    /// <returns>The ranges that are not inside another one, by network address.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="ranges"/> or one of its items is <see langword="null"/>.</exception>
    public static IReadOnlyList<Ipv4Range> MergeOverlapping(IEnumerable<Ipv4Range> ranges)
    {
        ArgumentNullException.ThrowIfNull(ranges);
        var kept = new List<Ipv4Range>();
        foreach (var range in ranges.OrderBy(r => r?.PrefixLength))
        {
            ArgumentNullException.ThrowIfNull(range, nameof(ranges));
            if (!kept.Any(k => k.Contains(range)))
            {
                kept.Add(range);
            }
        }

        return [.. kept.OrderBy(r => r.Network)];
    }

    /// <inheritdoc />
    public override string ToString() =>
        string.Create(
            CultureInfo.InvariantCulture,
            $"{Network >> 24}.{(Network >> 16) & 0xFF}.{(Network >> 8) & 0xFF}.{Network & 0xFF}/{PrefixLength}");

    private static uint Mask(int prefixLength) => prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);

    /// <summary>Four decimal octets without leading zeros and an optional prefix; <c>\A</c> and <c>\z</c> so a trailing newline is refused.</summary>
    [GeneratedRegex(
        @"\A(?<octet>25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?<octet>25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}(?:/(?<prefix>3[0-2]|[12]?[0-9]))?\z",
        RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture)]
    private static partial Regex RangePattern();
}
