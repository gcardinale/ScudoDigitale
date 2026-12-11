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

namespace ScudoDigitale.Checks.Network;

/// <summary>Reads the answers of a UPnP router to the read-only queries.</summary>
internal static class UpnpAnswers
{
    /// <summary>Private (RFC 1918), shared (RFC 6598), loopback, link-local, "this network", multicast and reserved addresses.</summary>
    private static readonly (uint Network, uint Mask)[] NotPublic =
    [
        (0x0A000000u, 0xFF000000u),
        (0xAC100000u, 0xFFF00000u),
        (0xC0A80000u, 0xFFFF0000u),
        (0x64400000u, 0xFFC00000u),
        (0x7F000000u, 0xFF000000u),
        (0xA9FE0000u, 0xFFFF0000u),
        (0x00000000u, 0xFF000000u),
        (0xE0000000u, 0xE0000000u),
    ];

    /// <summary>The address in an answer to <c>GetExternalIPAddress</c>.</summary>
    /// <param name="xml">The answer.</param>
    /// <returns>The IPv4 address; <see langword="null"/> when the answer has none.</returns>
    public static IPAddress? ExternalAddress(string xml) =>
        Field(xml, "NewExternalIPAddress") is { } text && IPAddress.TryParse(text, out var address)
            && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? address : null;

    /// <summary>The forwarded port in an answer to <c>GetGenericPortMappingEntry</c>.</summary>
    /// <param name="xml">The answer.</param>
    /// <returns>The forwarding; <see langword="null"/> when the answer is not one.</returns>
    public static PortMapping? Mapping(string xml)
    {
        if (DeviceNames.Parse(xml) is not { } document)
        {
            return null;
        }

        var external = Number(document, "NewExternalPort");
        var internalPort = Number(document, "NewInternalPort");
        var protocol = Text(document, "NewProtocol")?.ToUpperInvariant();
        return external is null || internalPort is null || protocol is not ("TCP" or "UDP")
            || !IPAddress.TryParse(Text(document, "NewInternalClient"), out var client)
            ? null
            : new PortMapping(protocol, external.Value, Text(document, "NewRemoteHost"), client, internalPort.Value, Text(document, "NewEnabled") is not ("0" or "false"), Text(document, "NewPortMappingDescription"));
    }

    /// <summary>
    /// Whether a UPnP fault says the list of forwarded ports has ended: error 713
    /// (SpecifiedArrayIndexInvalid) or 714 (NoSuchEntryInArray). Any other answer means the list
    /// was cut.
    /// </summary>
    /// <param name="xml">The body of the fault.</param>
    /// <returns>Whether the list has ended.</returns>
    public static bool IsEndOfList(string xml) =>
        Field(xml, "errorCode") is "713" or "714";

    /// <summary>
    /// Whether an address can be reached from the internet: not private, not shared by the
    /// provider (100.64.0.0/10, carrier-grade NAT), not loopback or link-local.
    /// </summary>
    /// <param name="address">The address the router reports.</param>
    /// <returns>Whether it is public.</returns>
    public static bool IsPublic(IPAddress address) =>
        !NotPublic.Any(r => (Ipv4Range.ToNumber(address) & r.Mask) == r.Network);

    private static string? Field(string xml, string name) => DeviceNames.Parse(xml) is { } document ? Text(document, name) : null;

    private static string? Text(System.Xml.Linq.XDocument document, string name) =>
        document.Descendants().FirstOrDefault(e => e.Name.LocalName == name) is { } element ? DeviceNames.CleanName(element.Value) : null;

    private static int? Number(System.Xml.Linq.XDocument document, string name) =>
        int.TryParse(Text(document, name), NumberStyles.None, CultureInfo.InvariantCulture, out var value) && value is >= 1 and <= 65535 ? value : null;
}
