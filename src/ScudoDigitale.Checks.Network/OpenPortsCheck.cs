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
using ScudoDigitale.Checks.Network.Resources;
using ScudoDigitale.Core;

namespace ScudoDigitale.Checks.Network;

/// <summary>
/// <c>NET-PORT-001</c>: the ports of <see cref="PortCatalog"/> that each device on the network
/// accepts connections on. It only lists them: the risky ones are judged by
/// <see cref="RiskyServicesCheck"/>.
/// </summary>
internal sealed class OpenPortsCheck(NetworkInspector inspector) : ICheck
{
    /// <summary>The id of the check.</summary>
    public const string CheckId = "NET-PORT-001";

    /// <inheritdoc />
    public string Id => CheckId;

    /// <inheritdoc />
    public string Title => Strings.OpenPortsTitle;

    /// <inheritdoc />
    public CheckArea Area => CheckArea.Network;

    /// <inheritdoc />
    public TargetKind AppliesTo => TargetKind.Network;

    /// <inheritdoc />
    public ScopeRequirement Scope => ScopeRequirement.ActiveOwnedOnly;

    /// <inheritdoc />
    /// <remarks>A list of open ports judges no security measure, so it is no evidence for GDPR art. 32.</remarks>
    public bool IsInventory => true;

    /// <inheritdoc />
    public async Task<CheckResult> RunAsync(CheckContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Target.Kind != TargetKind.Network || !Ipv4Range.TryParse(context.Target.Value, out var range))
        {
            return new CheckResult.Failed(PortFindings.Format(Strings.InvalidNetwork, context.Target.Value));
        }

        var scan = await inspector.ScanPortsAsync(range, cancellationToken).ConfigureAwait(false);
        var findings = new List<Finding>();
        if (PortFindings.Incomplete(scan, CheckId) is { } incomplete)
        {
            findings.Add(incomplete);
        }

        findings.AddRange(scan.Devices.Where(d => d.Open.Count > 0).Select(d =>
            new Finding(CheckId, CheckArea.Network, PortFindings.Format(Strings.OpenPortsDeviceTitle, d.Device.Address), Severity.Info, Confidence.Certain, d.Device.Address.ToString())
            {
                Evidence = PortFindings.Format(Strings.OpenPortsDeviceEvidence, PortCatalog.Ports.Count, PortFindings.Describe(d.Open)),
            }));
        return new CheckResult.Executed(findings);
    }
}

/// <summary>What the two port checks say in the same way.</summary>
internal static class PortFindings
{
    /// <summary>"80 (HTTP), 9100 (JetDirect)".</summary>
    /// <param name="ports">The ports.</param>
    /// <returns>The ports with their usual service.</returns>
    public static string Describe(IEnumerable<int> ports) =>
        string.Join(", ", ports.Select(p => $"{p} ({PortCatalog.ServiceOf(p)})"));

    /// <summary>The finding that says some attempts never reached the network, if any did not.</summary>
    /// <param name="scan">The scan.</param>
    /// <param name="checkId">The check that reports it.</param>
    /// <returns>The finding, or <see langword="null"/> when every attempt was sent.</returns>
    public static Finding? Incomplete(PortScan scan, string checkId) =>
        scan.Blocked == 0
            ? null
            : new Finding(checkId, CheckArea.Network, Strings.PortsIncompleteTitle, Severity.Info, Confidence.Certain, scan.Range.ToString())
            {
                Evidence = Format(Strings.PortsIncompleteEvidence, scan.Blocked, scan.Attempts),
            };

    /// <summary>Formats a localized text in the culture of the user.</summary>
    /// <param name="format">The text.</param>
    /// <param name="arguments">Its values.</param>
    /// <returns>The text.</returns>
    public static string Format(string format, params object?[] arguments) =>
        string.Format(CultureInfo.CurrentCulture, format, arguments);
}
