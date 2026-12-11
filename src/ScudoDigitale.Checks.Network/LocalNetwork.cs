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

using System.Text.RegularExpressions;

namespace ScudoDigitale.Checks.Network;

/// <summary>
/// A network this computer is attached to, together with the adapter that attaches it. The adapter
/// name is shown to the operator before a network check, because the range alone does not tell a
/// home network from an office network reached through a VPN (ADR-009).
/// </summary>
public sealed partial record LocalNetwork
{
    /// <summary>Creates the description of an attached network.</summary>
    /// <param name="range">The network, with the host bits cleared.</param>
    /// <param name="adapterName">Name of the adapter as the system shows it, for example <c>Wi-Fi</c> or <c>eth0</c>.</param>
    /// <param name="adapterDescription">Description of the adapter, usually the model or the driver; may be empty.</param>
    /// <exception cref="ArgumentNullException">An argument is <see langword="null"/>.</exception>
    public LocalNetwork(Ipv4Range range, string adapterName, string adapterDescription)
    {
        ArgumentNullException.ThrowIfNull(range);
        ArgumentNullException.ThrowIfNull(adapterName);
        ArgumentNullException.ThrowIfNull(adapterDescription);
        Range = range;
        AdapterName = adapterName.Trim();
        AdapterDescription = adapterDescription.Trim();
    }

    /// <summary>The network.</summary>
    public Ipv4Range Range { get; }

    /// <summary>Name of the adapter, without surrounding spaces.</summary>
    public string AdapterName { get; }

    /// <summary>Description of the adapter, without surrounding spaces; empty when the system gives none.</summary>
    public string AdapterDescription { get; }

    /// <summary>
    /// Whether the name or the description of the adapter looks like a VPN (for example Fortinet,
    /// OpenVPN, TAP, WireGuard, AnyConnect, GlobalProtect, ProtonVPN, NordVPN, <c>tun0</c>, <c>utun3</c>, <c>wg0</c>,
    /// <c>tailscale0</c>).
    /// It is only a hint for a warning: a VPN with an unusual name is not recognized, and the
    /// operator's confirmation is what counts (ADR-009).
    /// </summary>
    public bool LooksLikeVpn => VpnPattern().IsMatch(AdapterName) || VpnPattern().IsMatch(AdapterDescription);

    /// <summary>
    /// Words that VPN clients put in the names of their adapters, as whole words so that "hostap" or
    /// "Neptun" do not count; a word that ends in "vpn" (ProtonVPN, NordVPN) counts.
    /// </summary>
    [GeneratedRegex(
        @"\b(?:\w*vpn|ssl\s*vpn|fortinet|forticlient|openvpn|tap|tap-windows|wintun|wireguard|anyconnect|globalprotect|pangp|juniper|pulse\s*secure|sonicwall|check\s*point|tailscale\d*|tunnel|zerotier|nordlynx|proton|tun\d*|utun\d*|wg\d+|ipsec\d*|ppp\d*)\b",
        RegexOptions.CultureInvariant | RegexOptions.IgnoreCase)]
    private static partial Regex VpnPattern();
}
