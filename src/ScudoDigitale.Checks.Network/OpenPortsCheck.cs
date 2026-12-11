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
    public TimeSpan? Timeout => PortFindings.Timeout(inspector);

    /// <inheritdoc />
    public async Task<CheckResult> RunAsync(CheckContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Target.Kind != TargetKind.Network || !Ipv4Range.TryParse(context.Target.Value, out var range))
        {
            return new CheckResult.Failed(PortFindings.Format(Strings.InvalidNetwork, context.Target.Value));
        }

        // Waiting for the names from the start keeps them asked once, even when other checks give up on them.
        var names = inspector.DetailsAsync(range, cancellationToken);
        var scan = await inspector.ScanPortsAsync(range, cancellationToken).ConfigureAwait(false);
        if (PortFindings.Failure(scan, inspector.Options) is { } failure)
        {
            return new CheckResult.Failed(failure);
        }

        var details = await NetworkInspector.NamesOrNoneAsync(names, scan.Sweep).ConfigureAwait(false);
        var findings = PortFindings.Incomplete(scan, CheckId, inspector.Options).ToList();
        findings.AddRange(scan.Devices.Where(d => d.Open.Count > 0).Select(d =>
            new Finding(CheckId, CheckArea.Network, PortFindings.Format(Strings.OpenPortsDeviceTitle, details.Label(d.Device.Address)), Severity.Info, Confidence.Certain, d.Device.Address.ToString())
            {
                Evidence = PortFindings.Format(Strings.OpenPortsDeviceEvidence, scan.PortsTried, PortFindings.Describe(d.Open, d.Greetings)),
            }));
        return new CheckResult.Executed(findings);
    }
}

/// <summary>What the two port checks say in the same way.</summary>
internal static class PortFindings
{
    /// <summary>
    /// The ports with their usual service, and what the service said when it said something:
    /// <c>22 (SSH: OpenSSH_9.6), 9100 (JetDirect)</c>.
    /// </summary>
    /// <param name="ports">The ports.</param>
    /// <param name="greetings">What the services said, if known.</param>
    /// <returns>The text.</returns>
    public static string Describe(IEnumerable<int> ports, IReadOnlyList<ServiceGreeting>? greetings = null) =>
        string.Join(", ", ports.Select(p => greetings?.FirstOrDefault(g => g.Port == p) is { } said
            ? $"{p} ({PortCatalog.ServiceOf(p)}: {said.Text})"
            : $"{p} ({PortCatalog.ServiceOf(p)})"));

    /// <summary>The port checks wait for the scan and for the names, which run side by side.</summary>
    /// <param name="inspector">The inspector of the run.</param>
    /// <returns>The longer of the two limits.</returns>
    public static TimeSpan Timeout(NetworkInspector inspector) =>
        inspector.PortScanTimeout > inspector.DetailsTimeout ? inspector.PortScanTimeout : inspector.DetailsTimeout;

    /// <summary>
    /// Why the scan has nothing to report: the sweep found no device it can vouch for, or every
    /// attempt to the ports was stopped on this computer.
    /// </summary>
    /// <param name="scan">The scan.</param>
    /// <param name="options">The options of the run.</param>
    /// <returns>The reason, or <see langword="null"/> when the scan stands.</returns>
    public static string? Failure(PortScan scan, NetworkCheckOptions options)
    {
        if (DeviceDiscoveryCheck.Failure(scan.Sweep, options.DiscoveryPort) is { } sweepFailure)
        {
            return Format(Strings.PortsDevicesFailed, sweepFailure);
        }

        return scan.Attempts > 0 && scan.Blocked == scan.Attempts ? Format(Strings.PortsAllBlocked, scan.Attempts) : null;
    }

    /// <summary>
    /// The findings that say the scan is incomplete: the list of devices is partial, some attempts
    /// never reached the network, or the time ran out before every device was tried.
    /// </summary>
    /// <param name="scan">The scan.</param>
    /// <param name="checkId">The check that reports them.</param>
    /// <param name="options">The options of the run.</param>
    /// <returns>The findings; none when the scan is complete.</returns>
    public static IEnumerable<Finding> Incomplete(PortScan scan, string checkId, NetworkCheckOptions options)
    {
        if (scan.Sweep.TableError is not null || scan.Sweep.Blocked > 0)
        {
            yield return Note(Strings.PortsDevicesIncompleteEvidence);
        }

        if (scan.Blocked > 0)
        {
            yield return Note(Format(Strings.PortsIncompleteEvidence, scan.Blocked, scan.Attempts));
        }

        if (scan.NotTried > 0)
        {
            yield return Note(Format(Strings.PortsNotTriedEvidence, scan.NotTried, options.PortScanBudget.TotalMinutes));
        }

        Finding Note(string evidence) =>
            new(checkId, CheckArea.Network, Strings.PortsIncompleteTitle, Severity.Info, Confidence.Certain, scan.Range.ToString()) { Evidence = evidence };
    }

    /// <summary>Formats a localized text in the culture of the user.</summary>
    /// <param name="format">The text.</param>
    /// <param name="arguments">Its values.</param>
    /// <returns>The text.</returns>
    public static string Format(string format, params object?[] arguments) =>
        string.Format(CultureInfo.CurrentCulture, format, arguments);
}
