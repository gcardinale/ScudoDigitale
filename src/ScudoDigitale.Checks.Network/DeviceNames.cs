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


using System.Buffers.Binary;
using System.Net;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace ScudoDigitale.Checks.Network;

/// <summary>The UPnP service of a router that forwards ports on request.</summary>
/// <param name="Control">Where its actions are sent: an address of the authorized range.</param>
/// <param name="ServiceType">The service, <c>WANIPConnection</c> or <c>WANPPPConnection</c>.</param>
public sealed record UpnpGateway(Uri Control, string ServiceType);

/// <summary>What a device says about itself by mDNS and SSDP.</summary>
/// <param name="Name">Its name: the mDNS host name, or the UPnP friendly name.</param>
/// <param name="Model">Its maker and model, from its UPnP description.</param>
/// <param name="Gateways">The UPnP port forwarding services it offers.</param>
public sealed record DeviceDetails(string? Name, string? Model, IReadOnlyList<UpnpGateway> Gateways);

/// <summary>The messages of mDNS (RFC 6762) and SSDP (UPnP) the program sends, and the reading of the answers.</summary>
internal static class DeviceNames
{
    /// <summary>The port of mDNS.</summary>
    public const int MdnsPort = 5353;

    /// <summary>The port of SSDP.</summary>
    public const int SsdpPort = 1900;

    /// <summary>The most bytes read from a UPnP description or answer.</summary>
    public const int MaxDocumentBytes = 65536;

    /// <summary>The longest name kept.</summary>
    private const int MaxNameLength = 63;

    private static readonly string[] GatewayServices =
    [
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];

    /// <summary>The reverse name of an address, such as <c>9.0.168.192.in-addr.arpa</c>.</summary>
    /// <param name="address">An IPv4 address.</param>
    /// <returns>The name.</returns>
    public static string ReverseName(IPAddress address) =>
        string.Join('.', address.GetAddressBytes().Reverse()) + ".in-addr.arpa";

    /// <summary>
    /// An mDNS question for the name of <paramref name="address"/> (PTR of its reverse name), with
    /// the bit that asks for a unicast answer.
    /// </summary>
    /// <param name="address">The device.</param>
    /// <returns>The datagram.</returns>
    public static byte[] ReverseQuery(IPAddress address)
    {
        var message = new List<byte> { 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var label in ReverseName(address).Split('.'))
        {
            message.Add((byte)label.Length);
            message.AddRange(Encoding.ASCII.GetBytes(label));
        }

        message.AddRange([0, 0, 12, 0x80, 1]);
        return [.. message];
    }

    /// <summary>The host name in an mDNS answer about <paramref name="address"/>, without <c>.local</c>.</summary>
    /// <param name="message">The answer.</param>
    /// <param name="address">The device asked about.</param>
    /// <returns>The name; <see langword="null"/> when the answer is malformed or about something else.</returns>
    public static string? ReverseAnswer(byte[] message, IPAddress address)
    {
        try
        {
            if (message.Length < 12 || (message[2] & 0x80) == 0)
            {
                return null;
            }

            var offset = 12;
            for (var i = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(4)); i > 0; i--)
            {
                offset = ReadName(message, offset).Next + 4;
            }

            var expected = ReverseName(address);
            for (var i = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(6)); i > 0; i--)
            {
                var (owner, next) = ReadName(message, offset);
                var type = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(next));
                var length = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(next + 8));
                if (type == 12 && string.Equals(owner, expected, StringComparison.OrdinalIgnoreCase))
                {
                    var name = ReadName(message, next + 10).Name;
                    name = name.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ? name[..^".local".Length] : name;
                    return CleanName(name);
                }

                offset = next + 10 + length;
            }
        }
        catch (ArgumentOutOfRangeException)
        {
        }
        catch (IndexOutOfRangeException)
        {
        }
        catch (InvalidDataException)
        {
        }

        return null;
    }

    /// <summary>An SSDP search for the root device, sent to the device itself.</summary>
    /// <param name="address">The device.</param>
    /// <returns>The datagram.</returns>
    public static byte[] Search(IPAddress address) =>
        Encoding.ASCII.GetBytes($"M-SEARCH * HTTP/1.1\r\nHOST: {address}:{SsdpPort}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n");

    /// <summary>The <c>LOCATION</c> of an SSDP answer, when it points inside the range.</summary>
    /// <param name="answer">The answer.</param>
    /// <param name="range">The authorized range.</param>
    /// <returns>The address of the description; <see langword="null"/> when it is missing or outside the range.</returns>
    public static Uri? Location(byte[] answer, Ipv4Range range)
    {
        var lines = Encoding.Latin1.GetString(answer).Split("\r\n");
        if (!lines[0].StartsWith("HTTP/1.", StringComparison.Ordinal))
        {
            return null;
        }

        var location = lines.FirstOrDefault(l => l.StartsWith("LOCATION:", StringComparison.OrdinalIgnoreCase));
        return location is null ? null : Inside(location["LOCATION:".Length..].Trim(), null, range);
    }

    /// <summary>
    /// The address <paramref name="text"/> points to, when it is an <c>http</c> address whose host
    /// is an IPv4 address of the range. A host name is refused: it could resolve anywhere.
    /// </summary>
    /// <param name="text">An absolute or relative address.</param>
    /// <param name="baseUri">The address relative ones start from.</param>
    /// <param name="range">The authorized range.</param>
    /// <returns>The address; <see langword="null"/> when it is not allowed.</returns>
    public static Uri? Inside(string text, Uri? baseUri, Ipv4Range range)
    {
        var ok = baseUri is null ? Uri.TryCreate(text, UriKind.Absolute, out var uri) : Uri.TryCreate(baseUri, text, out uri);
        return ok && uri!.Scheme == Uri.UriSchemeHttp && uri.HostNameType == UriHostNameType.IPv4
            && IPAddress.TryParse(uri.Host, out var host) && range.Contains(host) ? uri : null;
    }

    /// <summary>Reads the name, maker, model and port forwarding services of a UPnP description.</summary>
    /// <param name="xml">The description.</param>
    /// <param name="location">Where it was read, the base of relative addresses.</param>
    /// <param name="range">The authorized range: services elsewhere are left out.</param>
    /// <returns>The details; <see langword="null"/> when the text is not a description.</returns>
    public static DeviceDetails? Description(string xml, Uri location, Ipv4Range range)
    {
        if (Parse(xml) is not { Root: { } root })
        {
            return null;
        }

        var device = root.Elements().FirstOrDefault(e => e.Name.LocalName == "device");
        if (device is null)
        {
            return null;
        }

        var baseUri = Value(root, "URLBase") is { } urlBase && Uri.TryCreate(urlBase, UriKind.Absolute, out var parsed) ? parsed : location;
        var gateways = device.Descendants().Where(e => e.Name.LocalName == "service")
            .Select(s => (Type: Value(s, "serviceType"), Control: Value(s, "controlURL")))
            .Where(s => GatewayServices.Contains(s.Type) && s.Control is not null)
            .Select(s => Inside(s.Control!, baseUri, range) is { } control ? new UpnpGateway(control, s.Type!) : null)
            .OfType<UpnpGateway>()
            .ToArray();
        var maker = Value(device, "manufacturer");
        var model = Value(device, "modelName");
        var both = maker is null ? model
            : model is null || model.StartsWith(maker, StringComparison.OrdinalIgnoreCase) ? model ?? maker
            : $"{maker} {model}";
        // The WPS service of a Wi-Fi router describes itself as "WPS Access Point": not a name.
        var named = Value(device, "deviceType")?.StartsWith("urn:schemas-wifialliance-org:", StringComparison.OrdinalIgnoreCase) != true;
        return new DeviceDetails(named && Value(device, "friendlyName") is { } name ? CleanName(name) : null, both, gateways);
    }

    /// <summary>Reads an XML document without DTDs and without fetching anything it refers to.</summary>
    /// <param name="xml">The text.</param>
    /// <returns>The document; <see langword="null"/> when it is not well-formed XML.</returns>
    public static XDocument? Parse(string xml)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxDocumentBytes };
        try
        {
            using var reader = XmlReader.Create(new StringReader(xml), settings);
            return XDocument.Load(reader);
        }
        catch (XmlException)
        {
            return null;
        }
    }

    /// <summary>The text of the first child of <paramref name="parent"/> with that local name, cleaned.</summary>
    /// <param name="parent">The element.</param>
    /// <param name="name">The local name of the child.</param>
    /// <returns>The text; <see langword="null"/> when there is no such child or it is empty.</returns>
    public static string? Value(XElement parent, string name) =>
        parent.Elements().FirstOrDefault(e => e.Name.LocalName == name) is { } child && ServiceText.Clean(child.Value) is { Length: > 0 } value ? value : null;

    /// <summary>A name made of printable characters only, at most 63 of them.</summary>
    private static string? CleanName(string name)
    {
        var clean = new string([.. name.Where(c => !char.IsControl(c))]).Trim();
        clean = clean.Length <= MaxNameLength ? clean : clean[..MaxNameLength].TrimEnd();
        return clean.Length > 0 ? clean : null;
    }

    /// <summary>Reads a DNS name, following compression pointers (RFC 1035, 4.1.4).</summary>
    private static (string Name, int Next) ReadName(byte[] message, int offset)
    {
        var labels = new List<string>();
        var next = -1;
        for (var jumps = 0; ; jumps++)
        {
            var length = message[offset];
            if (length == 0)
            {
                return (string.Join('.', labels), next < 0 ? offset + 1 : next);
            }

            if ((length & 0xC0) == 0xC0)
            {
                if (jumps > 32)
                {
                    throw new InvalidDataException("Too many compression pointers.");
                }

                next = next < 0 ? offset + 2 : next;
                offset = ((length & 0x3F) << 8) | message[offset + 1];
                continue;
            }

            labels.Add(Encoding.UTF8.GetString(message, offset + 1, length));
            offset += length + 1;
        }
    }
}
