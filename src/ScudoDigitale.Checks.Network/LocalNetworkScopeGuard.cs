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
/// Lets active checks touch a network only when it is the local network of this computer
/// (ADR-004, ADR-009). A <see cref="TargetKind.Network"/> target is authorized when all of these hold:
/// <list type="number">
/// <item>it is a valid IPv4 range (<see cref="Ipv4Range.TryParse"/>);</item>
/// <item>it lies entirely inside the private ranges of RFC 1918;</item>
/// <item>it is not larger than <c>/22</c> (<see cref="MinimumPrefixLength"/>). The limit applies to
/// each target: the total size of a run is capped where the targets are declared;</item>
/// <item>it lies entirely inside a network this computer is attached to, read when the check asks.</item>
/// </list>
/// Every other target is refused: domains need their own ownership proof.
/// </summary>
public sealed class LocalNetworkScopeGuard : IScopeGuard
{
    /// <summary>The shortest prefix accepted: <c>/22</c>, that is at most 1024 addresses.</summary>
    public const int MinimumPrefixLength = 22;

    private readonly ILocalSubnetSource subnets;

    /// <summary>Creates the guard.</summary>
    /// <param name="subnets">Tells which networks this computer is attached to.</param>
    /// <exception cref="ArgumentNullException"><paramref name="subnets"/> is <see langword="null"/>.</exception>
    public LocalNetworkScopeGuard(ILocalSubnetSource subnets)
    {
        ArgumentNullException.ThrowIfNull(subnets);
        this.subnets = subnets;
    }

    /// <inheritdoc />
    /// <remarks>
    /// The attached networks are read at every call, that is before each check on each target, so a
    /// computer that changes network during the run is not allowed to start probing the network it
    /// has left. A check already running is not stopped. The read is synchronous and is not bounded
    /// by the engine's timeout. If they cannot be read the exception
    /// reaches <see cref="CheckEngine"/>, which refuses the check and reports why.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="target"/> is <see langword="null"/>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public Task<bool> IsAuthorizedAsync(Target target, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(target);
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(IsAuthorized(target));
    }

    private bool IsAuthorized(Target target)
    {
        if (target.Kind != TargetKind.Network
            || !Ipv4Range.TryParse(target.Value, out var range)
            || !range.IsPrivate
            || range.PrefixLength < MinimumPrefixLength)
        {
            return false;
        }

        return subnets.GetNetworks().Any(network => network.Range.Contains(range));
    }
}
