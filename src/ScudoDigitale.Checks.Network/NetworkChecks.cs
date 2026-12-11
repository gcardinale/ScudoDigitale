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

using ScudoDigitale.Core;

namespace ScudoDigitale.Checks.Network;

/// <summary>
/// Entry point of the local network area. The checks are active: the engine runs them only on a
/// network that <see cref="LocalNetworkScopeGuard"/> allows.
/// </summary>
public static class NetworkChecks
{
    /// <summary>
    /// Creates the network checks. The checks of one call share their sweeps, so create a new set
    /// for every run: a set reused later would repeat the devices of the first run.
    /// </summary>
    /// <param name="options">Port, timeouts and concurrency; defaults when <see langword="null"/>.</param>
    /// <returns>The checks, in report order.</returns>
    /// <remarks>The makers come from the list saved by <c>scudo db update</c> in <see cref="DataFolder"/>, if any (ADR-010).</remarks>
    public static IReadOnlyList<ICheck> Create(NetworkCheckOptions? options = null) =>
        Create(
            new SystemNeighborSource(),
            new TcpConnectProber(),
            SystemLocalSubnetSource.GetOwnAddresses,
            options ?? new NetworkCheckOptions(),
            VendorDirectory.Load(Path.Combine(DataFolder.Path, VendorDirectory.FileName)),
            reader: new SocketServiceReader(),
            udp: new UdpExchange(),
            http: new SocketsHttpHandler { AllowAutoRedirect = false, UseProxy = false, UseCookies = false, ConnectTimeout = TimeSpan.FromSeconds(2) });

    /// <summary>Creates the network checks on given sources.</summary>
    /// <param name="neighbors">Reads the ARP table.</param>
    /// <param name="prober">Sends the connection attempts.</param>
    /// <param name="ownAddresses">The addresses of this computer.</param>
    /// <param name="options">Port, timeouts and concurrency.</param>
    /// <param name="vendors">The makers of the devices; <see langword="null"/> when the list has not been downloaded.</param>
    /// <param name="now">The clock that tells the age of the list of makers; the system clock when <see langword="null"/>.</param>
    /// <param name="reader">Reads the greetings of the services; none are read when <see langword="null"/>.</param>
    /// <param name="udp">Sends the mDNS and SSDP questions; none are sent when <see langword="null"/>.</param>
    /// <param name="http">Reads the UPnP descriptions and asks the routers; nothing is read when <see langword="null"/>.</param>
    /// <returns>The checks, in report order.</returns>
    internal static IReadOnlyList<ICheck> Create(INeighborSource neighbors, ITcpProber prober, Func<IReadOnlyCollection<System.Net.IPAddress>> ownAddresses, NetworkCheckOptions options, VendorDirectory? vendors = null, Func<DateTimeOffset>? now = null, IServiceReader? reader = null, IUdpExchange? udp = null, HttpMessageHandler? http = null) =>
        Create(new NetworkInspector(neighbors, prober, ownAddresses, options, reader, udp, http), vendors, now);

    private static IReadOnlyList<ICheck> Create(NetworkInspector inspector, VendorDirectory? vendors, Func<DateTimeOffset>? now) =>
        [new DeviceDiscoveryCheck(inspector, vendors, now), new OpenPortsCheck(inspector), new RiskyServicesCheck(inspector), new UpnpCheck(inspector)];
}
