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

namespace ScudoDigitale.Checks.Network;

/// <summary>A TCP port that the port check tries, with the service usually behind it.</summary>
/// <param name="Number">The port.</param>
/// <param name="Service">The usual service: a protocol or product name, the same in every language.</param>
/// <param name="Industrial">Whether it belongs to industrial devices (PLC, panels), tried only on request.</param>
public sealed record CommonPort(int Number, string Service, bool Industrial = false);

/// <summary>
/// The ports the port check tries on every device found (ADR-009, ADR-011): about a hundred ports
/// of remote access, file sharing, web panels, printers, cameras, NAS, smart home and industrial
/// devices, chosen for small offices and homes. The list is the program's own. The ports of
/// industrial devices are tried only on request: some old PLCs stop on a mere connection.
/// </summary>
public static class PortCatalog
{
    /// <summary>All the ports, industrial ones included, in ascending order.</summary>
    public static IReadOnlyList<CommonPort> Ports { get; } =
    [
        new(21, "FTP"), new(22, "SSH"), new(23, "Telnet"), new(25, "SMTP"), new(53, "DNS"),
        new(80, "HTTP"), new(81, "HTTP"), new(88, "Kerberos"), new(102, "Siemens S7", Industrial: true), new(110, "POP3"),
        new(111, "RPC"), new(135, "Microsoft RPC"), new(139, "NetBIOS/SMB"), new(143, "IMAP"), new(389, "LDAP"),
        new(443, "HTTPS"), new(445, "SMB"), new(465, "SMTPS"), new(502, "Modbus", Industrial: true), new(515, "LPD"),
        new(548, "AFP"), new(554, "RTSP"), new(587, "SMTP"), new(631, "IPP"), new(636, "LDAPS"),
        new(873, "rsync"), new(993, "IMAPS"), new(995, "POP3S"), new(1080, "SOCKS"), new(1194, "OpenVPN"),
        new(1433, "Microsoft SQL Server"), new(1521, "Oracle"), new(1723, "PPTP"), new(1880, "Node-RED"), new(1883, "MQTT"),
        new(2049, "NFS"), new(2222, "SSH"), new(2323, "Telnet"), new(2375, "Docker"), new(2376, "Docker"),
        new(2869, "UPnP"), new(3000, "HTTP"), new(3128, "HTTP proxy"), new(3260, "iSCSI"), new(3306, "MySQL"),
        new(3389, "RDP"), new(4840, "OPC UA", Industrial: true), new(5000, "HTTP/UPnP"), new(5001, "HTTPS"), new(5060, "SIP"),
        new(5061, "SIP-TLS"), new(5357, "WSD"), new(5432, "PostgreSQL"), new(5555, "ADB"), new(5672, "AMQP"), new(5800, "VNC"),
        new(5900, "VNC"), new(5901, "VNC"), new(5984, "CouchDB"), new(5985, "WinRM"), new(5986, "WinRM"),
        new(6000, "X11"), new(6379, "Redis"), new(6443, "Kubernetes"), new(6668, "Tuya"), new(7000, "AirPlay"),
        new(7080, "HTTP"), new(7547, "TR-069"), new(8000, "HTTP"), new(8001, "HTTP"), new(8008, "HTTP"),
        new(8009, "Chromecast"), new(8080, "HTTP"), new(8081, "HTTP"), new(8086, "InfluxDB"), new(8090, "HTTP"),
        new(8123, "Home Assistant"), new(8200, "DLNA"), new(8291, "MikroTik Winbox"), new(8443, "HTTPS"), new(8883, "MQTT-TLS"),
        new(8888, "HTTP"), new(9000, "HTTP"), new(9090, "HTTP"), new(9091, "Transmission"), new(9100, "JetDirect"),
        new(9200, "Elasticsearch"), new(9999, "TP-Link"), new(10000, "Webmin"), new(10250, "Kubelet"), new(11211, "Memcached"),
        new(20000, "DNP3", Industrial: true), new(27017, "MongoDB"), new(32400, "Plex"), new(34567, "DVR"), new(37777, "Dahua DVR"),
        new(44818, "EtherNet/IP", Industrial: true), new(49152, "UPnP"), new(62078, "Apple sync"),
    ];

    /// <summary>What the program asks a port once it is known to be open.</summary>
    /// <param name="port">The port.</param>
    /// <returns>The greeting for FTP, SSH, Telnet and mail, the <c>Server</c> header for web servers, nothing otherwise.</returns>
    public static ServiceProbe ProbeOf(int port) => ServiceOf(port) switch
    {
        "FTP" or "SSH" or "Telnet" or "SMTP" or "POP3" or "IMAP" => ServiceProbe.Greeting,
        "HTTP" or "HTTP/UPnP" or "UPnP" => ServiceProbe.Http,
        _ => ServiceProbe.None,
    };

    /// <summary>The ports to try.</summary>
    /// <param name="industrial">Whether to include the ports of industrial devices.</param>
    /// <returns>The ports, in ascending order.</returns>
    public static IReadOnlyList<CommonPort> For(bool industrial) => industrial ? Ports : [.. Ports.Where(p => !p.Industrial)];

    /// <summary>The usual service of a port of the list.</summary>
    /// <param name="port">The port.</param>
    /// <returns>The service, or <see langword="null"/> when the port is not in the list.</returns>
    public static string? ServiceOf(int port) => Ports.FirstOrDefault(p => p.Number == port)?.Service;
}
