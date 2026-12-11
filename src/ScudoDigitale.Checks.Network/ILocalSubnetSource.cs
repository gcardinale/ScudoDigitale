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

/// <summary>
/// Tells which IPv4 networks this computer is directly attached to. It only reads the
/// configuration of the network adapters: it sends nothing on the network.
/// </summary>
public interface ILocalSubnetSource
{
    /// <summary>
    /// Returns the networks of the adapters that are up, each with the first adapter found on it,
    /// without duplicate networks. Adapters that the system reports as loopback, tunnel or
    /// point-to-point are left out. Many VPN clients present an adapter of another type
    /// (FortiClient and OpenVPN TAP as Ethernet, WireGuard with a type .NET does not name), and
    /// those are NOT left out: their name is what the operator is shown (ADR-009).
    /// </summary>
    /// <returns>The attached networks; empty when there are none.</returns>
    IReadOnlyList<LocalNetwork> GetNetworks();
}
