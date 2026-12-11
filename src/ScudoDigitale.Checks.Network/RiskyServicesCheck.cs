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

using ScudoDigitale.Checks.Network.Resources;
using ScudoDigitale.Core;

namespace ScudoDigitale.Checks.Network;

/// <summary>
/// <c>NET-SVC-001</c>: the services that are risky on a local network (ADR-009, ADR-011): Telnet,
/// FTP, Remote Desktop, VNC, file sharing (SMB), the Docker API, Android debugging and databases
/// that often answer without a password. An incomplete scan never passes. It reads the port scan shared with
/// <see cref="OpenPortsCheck"/>, so no extra connection is made. An open port tells that the
/// service answers, not how it is configured: reading what the services say comes later.
/// </summary>
internal sealed class RiskyServicesCheck(NetworkInspector inspector) : ICheck
{
    /// <summary>The id of the check.</summary>
    public const string CheckId = "NET-SVC-001";

    /// <summary>The risky services: their ports, severity, confidence and texts.</summary>
    internal static IReadOnlyList<RiskyService> Services { get; } =
    [
        new("Telnet", [23, 2323], Severity.High, Confidence.Certain, () => Strings.TelnetRisk, () => Strings.TelnetFix),
        new("FTP", [21], Severity.Medium, Confidence.Probable, () => Strings.FtpRisk, () => Strings.FtpFix),
        new("RDP", [3389], Severity.Medium, Confidence.Certain, () => Strings.RdpRisk, () => Strings.RdpFix),
        new("VNC", [5800, 5900, 5901], Severity.Medium, Confidence.Certain, () => Strings.VncRisk, () => Strings.VncFix),
        new("SMB", [139, 445], Severity.Low, Confidence.Certain, () => Strings.SmbRisk, () => Strings.SmbFix),
        new("Docker", [2375], Severity.Critical, Confidence.Certain, () => Strings.DockerRisk, () => Strings.DockerFix),
        new("ADB", [5555], Severity.High, Confidence.Certain, () => Strings.AdbRisk, () => Strings.AdbFix),
        Database("Redis", 6379),
        Database("MongoDB", 27017),
        Database("Elasticsearch", 9200),
        Database("Memcached", 11211),
    ];

    /// <inheritdoc />
    public string Id => CheckId;

    /// <inheritdoc />
    public string Title => Strings.RiskyServicesTitle;

    /// <inheritdoc />
    public CheckArea Area => CheckArea.Network;

    /// <inheritdoc />
    public TargetKind AppliesTo => TargetKind.Network;

    /// <inheritdoc />
    public ScopeRequirement Scope => ScopeRequirement.ActiveOwnedOnly;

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
        var incomplete = PortFindings.Incomplete(scan, CheckId, inspector.Options).ToArray();
        var findings = new List<Finding>(incomplete);
        foreach (var device in scan.Devices)
        {
            foreach (var service in Services)
            {
                var open = service.Ports.Where(device.Open.Contains).ToArray();
                if (open.Length > 0)
                {
                    findings.Add(new Finding(CheckId, CheckArea.Network, PortFindings.Format(Strings.RiskyServiceTitle, service.Name, details.Label(device.Device.Address)), service.Severity, service.Confidence, device.Device.Address.ToString())
                    {
                        Evidence = PortFindings.Format(Strings.RiskyServiceEvidence, PortFindings.Describe(open)),
                        Risk = service.Risk(),
                        Fix = service.Fix(),
                    });
                }
            }
        }

        // "No risky service" is a pass, evidence for GDPR art. 32: it must cover every device and port.
        return incomplete.Length > 0 && findings.Count == incomplete.Length
            ? new CheckResult.Failed(PortFindings.Format(Strings.RiskyServicesIncomplete, string.Join(" ", incomplete.Select(f => f.Evidence))))
            : new CheckResult.Executed(findings);
    }

    private static RiskyService Database(string name, int port) =>
        new(name, [port], Severity.Medium, Confidence.Probable, () => PortFindings.Format(Strings.DatabaseRisk, name), () => Strings.DatabaseFix);
}

/// <summary>A service that is risky on a local network.</summary>
/// <param name="Name">Its name, the same in every language.</param>
/// <param name="Ports">The ports it is usually found on.</param>
/// <param name="Severity">How serious an open port is.</param>
/// <param name="Confidence">How sure an open port makes the risk.</param>
/// <param name="Risk">Why it is risky, in the language of the user.</param>
/// <param name="Fix">What to do, in the language of the user.</param>
internal sealed record RiskyService(string Name, IReadOnlyList<int> Ports, Severity Severity, Confidence Confidence, Func<string> Risk, Func<string> Fix);
