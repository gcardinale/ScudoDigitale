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

namespace ScudoDigitale.Core;

/// <summary>
/// Computes the effective severity of findings and sorts them by urgency
/// (docs/development/patterns.md, "Prioritization").
/// </summary>
public static class FindingPrioritizer
{
    /// <summary>EPSS probability from which the severity is raised by one level.</summary>
    public const double EpssRaiseThreshold = 0.1;

    /// <summary>
    /// Effective severity of a finding: KEV is always <see cref="Severity.Critical"/>; otherwise the
    /// CVSS score, when present, replaces the severity assigned by the check; then an EPSS of at least
    /// <see cref="EpssRaiseThreshold"/> raises it by one level.
    /// </summary>
    /// <param name="finding">The finding.</param>
    /// <returns>The effective severity.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="finding"/> is <see langword="null"/>.</exception>
    public static Severity EffectiveSeverity(Finding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        if (finding.Kev)
        {
            return Severity.Critical;
        }

        var severity = finding.Cvss is { } score ? FromCvss(score) : finding.Severity;
        return finding.Epss >= EpssRaiseThreshold && severity < Severity.Critical ? severity + 1 : severity;
    }

    /// <summary>
    /// Qualitative CVSS v3/v4 rating: 0 None (here <see cref="Severity.Info"/>), 0.1-3.9 Low,
    /// 4.0-6.9 Medium, 7.0-8.9 High, 9.0-10.0 Critical.
    /// </summary>
    /// <param name="score">CVSS base score, from 0 to 10.</param>
    /// <returns>The matching severity.</returns>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="score"/> is outside 0-10 or not a number.</exception>
    public static Severity FromCvss(double score) => score switch
    {
        0.0 => Severity.Info,
        > 0.0 and < 4.0 => Severity.Low,
        >= 4.0 and < 7.0 => Severity.Medium,
        >= 7.0 and < 9.0 => Severity.High,
        >= 9.0 and <= 10.0 => Severity.Critical,
        _ => throw new ArgumentOutOfRangeException(nameof(score), score, "Must be between 0 and 10."),
    };

    /// <summary>
    /// Pairs each finding with its effective severity and sorts them, most urgent first: KEV, then
    /// effective severity, then EPSS (missing last), then confidence, then id and target (IPv4 addresses by number) so
    /// the order is always the same. The findings are not modified: prioritizing again gives the same result.
    /// </summary>
    /// <param name="findings">The findings to prioritize.</param>
    /// <returns>A new sorted list.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="findings"/> or one of its items is <see langword="null"/>.</exception>
    public static IReadOnlyList<PrioritizedFinding> Prioritize(IEnumerable<Finding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);
        var list = findings.ToArray();
        if (list.Any(f => f is null))
        {
            throw new ArgumentNullException(nameof(findings), "A finding is null.");
        }

        return list
            .Select(f => new PrioritizedFinding(f, EffectiveSeverity(f)))
            .OrderByDescending(p => p.Finding.Kev)
            .ThenByDescending(p => p.EffectiveSeverity)
            .ThenByDescending(p => p.Finding.Epss ?? -1.0)
            .ThenByDescending(p => p.Finding.Confidence)
            .ThenBy(p => p.Finding.Id, StringComparer.Ordinal)
            .ThenBy(p => p.Finding.Target, TargetComparer.Instance)
            .ToArray();
    }

    /// <summary>
    /// Orders IPv4 addresses by number, so that <c>192.168.0.2</c> comes before <c>192.168.0.10</c>,
    /// before every other target, which is ordered as text. Putting the addresses first keeps the
    /// order consistent when addresses and names are mixed.
    /// </summary>
    private sealed class TargetComparer : IComparer<string>
    {
        public static readonly TargetComparer Instance = new();

        public int Compare(string? x, string? y) => (IsIpv4(x, out var a), IsIpv4(y, out var b)) switch
        {
            (true, true) => a.CompareTo(b),
            (true, false) => -1,
            (false, true) => 1,
            _ => StringComparer.Ordinal.Compare(x, y),
        };

        private static bool IsIpv4(string? text, out uint value)
        {
            value = 0;
            if (!System.Net.IPAddress.TryParse(text, out var address)
                || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork
                || address.ToString() != text)
            {
                return false;
            }

            var bytes = address.GetAddressBytes();
            value = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
            return true;
        }
    }
}
