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
using System.Net.Sockets;

namespace ScudoDigitale.Checks.Network;

/// <summary>
/// Reads the attached networks from the operating system through
/// <see cref="NetworkInterface.GetAllNetworkInterfaces"/>, which .NET implements on Windows, Linux
/// and macOS alike, so no per-system implementation is needed.
/// </summary>
public sealed class SystemLocalSubnetSource : ILocalSubnetSource
{
    private static readonly NetworkInterfaceType[] ExcludedTypes =
    [
        NetworkInterfaceType.Loopback,
        NetworkInterfaceType.Tunnel,
        NetworkInterfaceType.Ppp,
    ];

    /// <inheritdoc />
    /// <exception cref="NetworkInformationException">The operating system refused to list the adapters.</exception>
    public IReadOnlyList<LocalNetwork> GetNetworks() =>
        Select(NetworkInterface.GetAllNetworkInterfaces().Select(Describe));

    /// <summary>
    /// The IPv4 addresses of this computer, on every adapter: the network checks never probe them,
    /// and list them as this computer.
    /// </summary>
    /// <returns>The addresses; it reads the configuration of the adapters and sends nothing.</returns>
    public static IReadOnlyCollection<IPAddress> GetOwnAddresses() =>
        [.. NetworkInterface.GetAllNetworkInterfaces()
            .SelectMany(a => a.GetIPProperties().UnicastAddresses)
            .Select(u => u.Address)
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
            .Distinct()];

    /// <summary>
    /// Keeps the IPv4 networks of the adapters that are up and are neither loopback, tunnel nor
    /// point-to-point. An address with a prefix of 0 is ignored: some systems report 0 when the
    /// prefix is unknown, and a <c>/0</c> network would make every private range look local.
    /// </summary>
    /// <param name="adapters">The adapters as the system describes them.</param>
    /// <returns>
    /// The networks in the order found. A network seen on two adapters is returned once for each, so
    /// that a VPN adapter with the same range as the Wi-Fi is not hidden behind it.
    /// </returns>
    internal static IReadOnlyList<LocalNetwork> Select(IEnumerable<AdapterInfo> adapters) =>
        adapters
            .Where(a => a.Status == OperationalStatus.Up && !ExcludedTypes.Contains(a.Type))
            .SelectMany(a => a.Addresses
                .Where(u => u.Address.AddressFamily == AddressFamily.InterNetwork && u.PrefixLength is > 0 and <= 32)
                .Select(u => new LocalNetwork(Ipv4Range.FromAddress(u.Address, u.PrefixLength), a.Name, a.Description)))
            .Distinct()
            .ToArray();

    private static AdapterInfo Describe(NetworkInterface adapter) =>
        new(
            adapter.Name,
            adapter.Description,
            adapter.OperationalStatus,
            adapter.NetworkInterfaceType,
            [.. adapter.GetIPProperties().UnicastAddresses.Select(u => new UnicastInfo(u.Address, u.PrefixLength))]);

    /// <summary>What matters of an adapter, so the selection can be tested without real adapters.</summary>
    /// <param name="Name">Name of the adapter as the system shows it.</param>
    /// <param name="Description">Description of the adapter (model or driver).</param>
    /// <param name="Status">Whether the adapter is up.</param>
    /// <param name="Type">Kind of adapter.</param>
    /// <param name="Addresses">Its unicast addresses.</param>
    internal sealed record AdapterInfo(string Name, string Description, OperationalStatus Status, NetworkInterfaceType Type, IReadOnlyList<UnicastInfo> Addresses);

    /// <summary>A unicast address of an adapter.</summary>
    /// <param name="Address">The address.</param>
    /// <param name="PrefixLength">Length of its network prefix as the system reports it.</param>
    internal sealed record UnicastInfo(IPAddress Address, int PrefixLength);
}
