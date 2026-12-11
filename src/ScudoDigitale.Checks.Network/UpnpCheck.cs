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
using ScudoDigitale.Checks.Network.Resources;
using ScudoDigitale.Core;

namespace ScudoDigitale.Checks.Network;

/// <summary>
/// <c>NET-UPNP-001</c>: whether a router of the network forwards ports from the internet on the
/// request of any device (UPnP IGD), and which ports it forwards. It asks with read-only queries
/// only (<c>GetExternalIPAddress</c>, <c>GetGenericPortMappingEntry</c>) and never opens or closes
/// a port (ADR-009).
/// </summary>
internal sealed class UpnpCheck(NetworkInspector inspector) : ICheck
{
    /// <summary>The id of the check.</summary>
    public const string CheckId = "NET-UPNP-001";

    /// <inheritdoc />
    public string Id => CheckId;

    /// <inheritdoc />
    public string Title => Strings.UpnpTitle;

    /// <inheritdoc />
    public CheckArea Area => CheckArea.Network;

    /// <inheritdoc />
    public TargetKind AppliesTo => TargetKind.Network;

    /// <inheritdoc />
    public ScopeRequirement Scope => ScopeRequirement.ActiveOwnedOnly;

    /// <inheritdoc />
    public TimeSpan? Timeout => inspector.GatewayTimeout;

    /// <inheritdoc />
    public async Task<CheckResult> RunAsync(CheckContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Target.Kind != TargetKind.Network || !Ipv4Range.TryParse(context.Target.Value, out var range))
        {
            return new CheckResult.Failed(PortFindings.Format(Strings.InvalidNetwork, context.Target.Value));
        }

        var details = await inspector.DetailsAsync(range, cancellationToken).ConfigureAwait(false);
        if (DeviceDiscoveryCheck.Failure(details.Sweep, inspector.Options.DiscoveryPort) is { } failure)
        {
            return new CheckResult.Failed(PortFindings.Format(Strings.UpnpDevicesFailed, failure));
        }

        var incomplete = Incomplete(details, inspector.Options).ToArray();
        var findings = new List<Finding>(incomplete);
        foreach (var (address, device) in details.Devices.OrderBy(d => Ipv4Range.ToNumber(d.Key)))
        {
            foreach (var gateway in device.Gateways)
            {
                var state = await inspector.ReadGatewayAsync(gateway, range, cancellationToken).ConfigureAwait(false);
                findings.AddRange(Describe(state, address, details, range));
            }
        }

        // "No router forwards ports" is a pass: it must cover every device.
        return incomplete.Length > 0 && findings.Count == incomplete.Length
            ? new CheckResult.Failed(PortFindings.Format(Strings.UpnpIncomplete, string.Join(" ", incomplete.Select(f => f.Evidence))))
            : new CheckResult.Executed(findings);
    }

    /// <summary>The router itself, then each port it forwards.</summary>
    private static IEnumerable<Finding> Describe(GatewayState state, IPAddress router, NetworkDetails details, Ipv4Range range)
    {
        var reachable = state.ExternalAddress is not { } external || UpnpAnswers.IsPublic(external);
        var evidence = new List<string> { PortFindings.Format(Strings.UpnpGatewayEvidence, state.Gateway.ServiceType, state.Gateway.Control) };
        evidence.Add(!state.Answered ? Strings.UpnpNoAnswerEvidence
            : state.ExternalAddress is null ? string.Empty
            : PortFindings.Format(reachable ? Strings.UpnpExternalEvidence : Strings.UpnpNotPublicEvidence, state.ExternalAddress));
        if (state.Mappings.Count == NetworkInspector.MaxMappings)
        {
            evidence.Add(PortFindings.Format(Strings.UpnpMoreMappingsEvidence, NetworkInspector.MaxMappings));
        }

        yield return new Finding(CheckId, CheckArea.Network, PortFindings.Format(Strings.UpnpGatewayTitle, details.Label(router)), reachable ? Severity.Medium : Severity.Low, state.Answered ? Confidence.Certain : Confidence.Probable, router.ToString())
        {
            Evidence = string.Join(" ", evidence.Where(e => e.Length > 0)),
            Risk = Strings.UpnpGatewayRisk,
            Fix = Strings.UpnpGatewayFix,
        };

        foreach (var mapping in state.Mappings)
        {
            var target = range.Contains(mapping.InternalClient) ? mapping.InternalClient : router;
            var text = new List<string>
            {
                PortFindings.Format(Strings.UpnpMappingEvidence, router, mapping.ExternalPort, mapping.Protocol, mapping.RemoteHost ?? Strings.UpnpAnyAddress, mapping.InternalPort, mapping.InternalClient),
            };
            if (mapping.Description is { } description)
            {
                text.Add(PortFindings.Format(Strings.UpnpMappingDescription, description));
            }

            if (!mapping.Enabled)
            {
                text.Add(Strings.UpnpMappingDisabled);
            }

            yield return new Finding(CheckId, CheckArea.Network, PortFindings.Format(Strings.UpnpMappingTitle, mapping.ExternalPort, mapping.Protocol, details.Label(mapping.InternalClient)), Rate(mapping, reachable), Confidence.Certain, target.ToString())
            {
                Evidence = string.Join(" ", text),
                Risk = Strings.UpnpMappingRisk,
                Fix = Strings.UpnpMappingFix,
            };
        }
    }

    /// <summary>
    /// High when the port leads to a risky service (<see cref="RiskyServicesCheck.Services"/>),
    /// Medium otherwise; Low when the router is not reachable from the internet; Info when disabled.
    /// </summary>
    private static Severity Rate(PortMapping mapping, bool reachable) =>
        !mapping.Enabled ? Severity.Info
        : !reachable ? Severity.Low
        : RiskyServicesCheck.Services.Any(s => s.Ports.Contains(mapping.InternalPort)) ? Severity.High
        : Severity.Medium;

    private static IEnumerable<Finding> Incomplete(NetworkDetails details, NetworkCheckOptions options)
    {
        if (details.Sweep.TableError is not null || details.Sweep.Blocked > 0)
        {
            yield return Note(Strings.PortsDevicesIncompleteEvidence);
        }

        if (details.NotAsked > 0)
        {
            yield return Note(PortFindings.Format(Strings.NamesNotAskedEvidence, details.NotAsked, options.PortScanBudget.TotalMinutes));
        }

        Finding Note(string evidence) =>
            new(CheckId, CheckArea.Network, Strings.UpnpIncompleteTitle, Severity.Info, Confidence.Certain, details.Range.ToString()) { Evidence = evidence };
    }
}
