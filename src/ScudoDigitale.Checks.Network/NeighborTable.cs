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

using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.RegularExpressions;

namespace ScudoDigitale.Checks.Network;

/// <summary>
/// An entry of the system's neighbour table (ARP): a device on the local network and its hardware
/// address. The system fills the table by itself whenever this computer talks to an address of
/// the local network, even when the device does not answer on any port.
/// </summary>
/// <param name="Address">IPv4 address of the device.</param>
/// <param name="Mac">Hardware (MAC) address of the device; always a unicast address.</param>
public sealed record Neighbor(IPAddress Address, PhysicalAddress Mac);

/// <summary>
/// Reads the neighbour table as the systems print it, without native libraries: <c>arp -a</c> on
/// Windows (in any language), <c>arp -an</c> on macOS and <c>/proc/net/arp</c> on Linux. Each line
/// that holds an IPv4 address followed by a hardware address is one entry; headers, incomplete
/// entries and broadcast or multicast addresses are left out.
/// </summary>
public static partial class NeighborTable
{
    /// <summary>Reads the entries of a neighbour table printed by the system.</summary>
    /// <param name="text">The text, as printed.</param>
    /// <returns>The unicast entries, without duplicates, in the order found.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="text"/> is <see langword="null"/>.</exception>
    public static IReadOnlyList<Neighbor> Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var neighbors = new List<Neighbor>();
        foreach (var line in text.Split('\n'))
        {
            var match = EntryPattern().Match(line);
            if (match.Success
                && !IsIncompleteLinuxEntry(line)
                && Ipv4Range.TryParse(match.Groups["ip"].Value, out var single)
                && TryParseMac(match.Groups["mac"].Value, out var mac)
                && IsUnicast(mac))
            {
                neighbors.Add(new Neighbor(single.HostAddresses().First(), mac));
            }
        }

        return [.. neighbors.Distinct()];
    }

    /// <summary>
    /// Whether a line of <c>/proc/net/arp</c> is an entry the kernel has not completed (flags
    /// without <c>ATF_COM</c>, 0x2): a device that stopped answering keeps its last hardware
    /// address there, with flags <c>0x0</c>, and must not be listed as present.
    /// </summary>
    private static bool IsIncompleteLinuxEntry(string line)
    {
        var match = LinuxFlagsPattern().Match(line);
        return match.Success && (int.Parse(match.Groups["flags"].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture) & 0x2) == 0;
    }

    /// <summary>
    /// Reads a hardware address written with <c>-</c> or <c>:</c> between six groups of one or two
    /// hexadecimal digits (macOS drops leading zeros: <c>a:b:c:d:e:f</c>).
    /// </summary>
    /// <param name="text">The text to read.</param>
    /// <param name="mac">The address, or <see langword="null"/> when the text is not valid.</param>
    /// <returns><see langword="true"/> if the text is a hardware address.</returns>
    public static bool TryParseMac(string? text, out PhysicalAddress mac)
    {
        mac = PhysicalAddress.None;
        var match = text is null ? Match.Empty : MacPattern().Match(text);
        if (!match.Success)
        {
            return false;
        }

        mac = new PhysicalAddress([.. match.Groups["byte"].Captures.Select(c => byte.Parse(c.Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture))]);
        return true;
    }

    /// <summary>
    /// Whether a hardware address belongs to one device: not all zeros (an incomplete entry on
    /// Linux) and without the group bit, which broadcast (<c>ff:ff:…</c>) and multicast
    /// (<c>01:00:5e:…</c>) addresses have.
    /// </summary>
    /// <param name="mac">The address.</param>
    /// <returns><see langword="true"/> for the address of a single device.</returns>
    public static bool IsUnicast(PhysicalAddress mac)
    {
        ArgumentNullException.ThrowIfNull(mac);
        var bytes = mac.GetAddressBytes();
        return bytes.Length == 6 && (bytes[0] & 0x01) == 0 && bytes.Any(b => b != 0);
    }

    /// <summary>
    /// Whether the device chose this address itself instead of using the one of its maker (the
    /// "locally administered" bit). Phones and computers do so for privacy, one address per
    /// network, so the maker cannot be read from it.
    /// </summary>
    /// <param name="mac">The address.</param>
    /// <returns><see langword="true"/> for a private, randomized address.</returns>
    public static bool IsRandomized(PhysicalAddress mac)
    {
        ArgumentNullException.ThrowIfNull(mac);
        var bytes = mac.GetAddressBytes();
        return bytes.Length > 0 && (bytes[0] & 0x02) != 0;
    }

    /// <summary>Writes a hardware address as six lower-case groups separated by colons.</summary>
    /// <param name="mac">The address.</param>
    /// <returns>For example <c>a4:b1:c1:0d:e1:f1</c>.</returns>
    public static string Format(PhysicalAddress mac)
    {
        ArgumentNullException.ThrowIfNull(mac);
        return string.Join(':', mac.GetAddressBytes().Select(b => b.ToString("x2", CultureInfo.InvariantCulture)));
    }

    /// <summary>An IPv4 address, then a hardware address, both as whole words: no letter, digit or separator glued to either side.</summary>
    [GeneratedRegex(
        @"(?<![\w.])(?<ip>\d{1,3}(?:\.\d{1,3}){3})(?![\w.]).*?(?<![\w:-])(?<mac>[0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5})(?![\w:-])",
        RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture)]
    private static partial Regex EntryPattern();

    /// <summary>A line of <c>/proc/net/arp</c>: address, hardware type, then the flags, both in hexadecimal.</summary>
    [GeneratedRegex(@"\A\s*\S+\s+0x[0-9A-Fa-f]+\s+0x(?<flags>[0-9A-Fa-f]{1,4})\s", RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture)]
    private static partial Regex LinuxFlagsPattern();

    /// <summary>Six groups of one or two hexadecimal digits with one kind of separator; <c>\A</c> and <c>\z</c> so nothing else is accepted.</summary>
    [GeneratedRegex(
        @"\A(?<byte>[0-9A-Fa-f]{1,2})(?:(?<sep>[:-])(?<byte>[0-9A-Fa-f]{1,2}))(?:\k<sep>(?<byte>[0-9A-Fa-f]{1,2})){4}\z",
        RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture)]
    private static partial Regex MacPattern();
}
