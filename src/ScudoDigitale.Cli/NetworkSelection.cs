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
/// Turns the values of <c>--network</c> into the networks to check, each with the adapter that
/// attaches it, and refuses early, with a message, what the scope guard would refuse later (ADR-009).
/// It also enforces what the guard cannot see, because the guard judges one target at a time:
/// overlapping ranges are merged and the run as a whole is capped at <see cref="MaximumAddresses"/>.
/// </summary>
internal static class NetworkSelection
{
    /// <summary>The most addresses one run may check, all networks together.</summary>
    public const long MaximumAddresses = 1L << (32 - LocalNetworkScopeGuard.MinimumPrefixLength);

    /// <summary>Chooses the networks to check.</summary>
    /// <param name="requested">
    /// The values of <c>--network</c>. Empty when the option was given without a value: the only
    /// attached network that can be checked as a whole is proposed, and with none or more than one
    /// the operator is asked to choose.
    /// </param>
    /// <param name="attached">The networks this computer is attached to.</param>
    /// <returns>
    /// The networks to check, by address and without overlaps, each named after the adapter that
    /// attaches it; or the message that explains why the request is refused.
    /// </returns>
    public static (IReadOnlyList<LocalNetwork> Networks, string? Error) Resolve(IReadOnlyList<string> requested, IReadOnlyList<LocalNetwork> attached)
    {
        if (requested.Count == 0)
        {
            var candidates = attached.Where(a => IsCheckable(a.Range)).ToArray();
            return candidates.Length switch
            {
                1 => (candidates, null),
                0 => ([], Format(Strings.NetworkNoneSuitable, Describe(attached))),
                _ => ([], Format(Strings.NetworkChooseOne, Describe(candidates))),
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
                return ([], Format(Strings.NetworkTooLarge, range));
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
            return ([], Format(Strings.NetworkTotalTooLarge, total));
        }

        return ([.. merged.Select(r => WithAdapter(r, attached))], null);
    }

    /// <summary>The range with the first adapter whose network contains it: every range here passed that test.</summary>
    private static LocalNetwork WithAdapter(Ipv4Range range, IReadOnlyList<LocalNetwork> attached)
    {
        var adapter = attached.First(a => a.Range.Contains(range));
        return new LocalNetwork(range, adapter.AdapterName, adapter.AdapterDescription);
    }

    /// <summary>Whether a whole attached network can be checked: private and at most <c>/22</c>.</summary>
    private static bool IsCheckable(Ipv4Range range) => range.IsPrivate && range.PrefixLength >= LocalNetworkScopeGuard.MinimumPrefixLength;

    private static string Describe(IReadOnlyList<LocalNetwork> networks) =>
        networks.Count == 0
            ? Strings.NetworkNoneAttached
            : string.Join(", ", networks.Select(n => Format(Strings.NetworkAttachedItem, n.Range, n.AdapterName)));

    private static string Format(string format, params object?[] arguments) => string.Format(CultureInfo.CurrentCulture, format, arguments);
}
