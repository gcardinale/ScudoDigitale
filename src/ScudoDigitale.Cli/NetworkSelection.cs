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
using ScudoDigitale.Checks.Network;
using ScudoDigitale.Cli.Resources;

namespace ScudoDigitale.Cli;

/// <summary>
/// Turns the values of <c>--network</c> into the networks to check, each with the adapters of this
/// computer that are on it, and refuses early, with a message, what the scope guard would refuse
/// later (ADR-009). It also enforces what the guard cannot see, because the guard judges one target
/// at a time: overlapping ranges are merged and the run as a whole is capped at <see cref="MaximumAddresses"/>.
/// </summary>
internal static class NetworkSelection
{
    /// <summary>The most addresses one run may check, all networks together.</summary>
    public const long MaximumAddresses = 1L << (32 - LocalNetworkScopeGuard.MinimumPrefixLength);

    /// <summary>The largest network accepted, as written to the operator: <c>/22</c>.</summary>
    public static string MaximumPrefix { get; } = "/" + LocalNetworkScopeGuard.MinimumPrefixLength.ToString(CultureInfo.InvariantCulture);

    /// <summary>Chooses the networks to check.</summary>
    /// <param name="requested">
    /// The values of <c>--network</c>. Empty when the option was given without a value: the only
    /// attached network that can be checked as a whole is proposed, and with none or more than one
    /// the operator is asked to choose.
    /// </param>
    /// <param name="attached">The networks this computer is attached to, one entry per adapter.</param>
    /// <returns>
    /// The networks to check, by address and without overlaps, each with its adapters; or the
    /// message that explains why the request is refused.
    /// </returns>
    public static (IReadOnlyList<NetworkChoice> Networks, string? Error) Resolve(IReadOnlyList<string> requested, IReadOnlyList<LocalNetwork> attached)
    {
        if (requested.Count == 0)
        {
            var candidates = attached.Select(a => a.Range).Where(IsProposable).Distinct().ToArray();
            return candidates.Length switch
            {
                1 => ([ChoiceOf(candidates[0], attached)], null),
                0 => ([], Format(Strings.NetworkNoneSuitable, Describe(attached), MaximumPrefix, MaximumAddresses)),
                _ => ([], Format(Strings.NetworkChooseOne, Describe(attached.Where(a => IsProposable(a.Range)).ToArray()))),
            };
        }

        var ranges = new List<Ipv4Range>();
        foreach (var text in requested)
        {
            if (!Ipv4Range.TryParse(text.Trim(), out var range))
            {
                return ([], Format(Strings.InvalidNetworkTarget, text));
            }

            if (!range.IsPrivate)
            {
                return ([], Format(Strings.NetworkNotPrivate, range));
            }

            if (range.PrefixLength < LocalNetworkScopeGuard.MinimumPrefixLength)
            {
                return ([], Format(Strings.NetworkTooLarge, range, MaximumAddresses, MaximumPrefix));
            }

            if (!attached.Any(a => a.Range.Contains(range)))
            {
                return ([], Format(Strings.NetworkNotAttached, range, Describe(attached)));
            }

            ranges.Add(range);
        }

        var merged = Ipv4Range.MergeOverlapping(ranges);
        var total = merged.Sum(r => r.AddressCount);
        if (total > MaximumAddresses)
        {
            return ([], Format(Strings.NetworkTotalTooLarge, total, MaximumAddresses));
        }

        return ([.. merged.Select(r => ChoiceOf(r, attached))], null);
    }

    /// <summary>
    /// The adapters of this computer whose network overlaps <paramref name="range"/>: those whose
    /// network contains it, and those whose network lies inside it (a VPN on a <c>/25</c> of the home
    /// <c>/24</c>). Traffic to the range may leave through any of them.
    /// </summary>
    /// <param name="range">A network to check.</param>
    /// <param name="attached">The networks this computer is attached to, one entry per adapter.</param>
    /// <returns>The choice, with the adapters in the order the system lists them.</returns>
    public static NetworkChoice ChoiceOf(Ipv4Range range, IReadOnlyList<LocalNetwork> attached) =>
        new(range, [.. attached.Where(a => a.Range.Contains(range) || range.Contains(a.Range))]);

    /// <summary>
    /// Whether a whole attached network is worth proposing: private, at most <c>/22</c>, and with more
    /// than two addresses. A <c>/32</c> or <c>/31</c> is the computer itself or a point-to-point link,
    /// such as the address FortiClient gives (seen on 11/12/2026): there is nothing else on it to
    /// find. It can still be given explicitly with <c>--network</c>.
    /// </summary>
    private static bool IsProposable(Ipv4Range range) =>
        range.IsPrivate && range.PrefixLength >= LocalNetworkScopeGuard.MinimumPrefixLength && range.PrefixLength <= 30;

    private static string Describe(IReadOnlyList<LocalNetwork> networks) =>
        networks.Count == 0
            ? Strings.NetworkNoneAttached
            : string.Join(", ", networks.Select(n => Format(Strings.NetworkAttachedItem, n.Range, n.AdapterName)));

    private static string Format(string format, params object?[] arguments) => string.Format(CultureInfo.CurrentCulture, format, arguments);
}

/// <summary>A network to check and the adapters of this computer that are on it.</summary>
/// <param name="Range">The network.</param>
/// <param name="Adapters">The adapters whose network overlaps it; never empty for a network that passed the selection.</param>
internal sealed record NetworkChoice(Ipv4Range Range, IReadOnlyList<LocalNetwork> Adapters)
{
    /// <summary>Whether any of the adapters looks like a VPN.</summary>
    public bool LooksLikeVpn => Adapters.Any(a => a.LooksLikeVpn);

    /// <summary>
    /// Whether the adapters are the same as in <paramref name="other"/>, in any order. A record
    /// compares lists by reference, so this is what tells that nothing changed since the confirmation.
    /// </summary>
    /// <param name="other">The same network, read again.</param>
    /// <returns><see langword="true"/> if both have exactly the same adapters.</returns>
    public bool HasSameAdapters(NetworkChoice other) =>
        Adapters.Count == other.Adapters.Count && Adapters.All(other.Adapters.Contains);
}
