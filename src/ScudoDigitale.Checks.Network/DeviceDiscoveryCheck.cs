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
/// <c>NET-DISC-001</c>: lists the devices on the local network, so that the owner can spot the ones
/// they do not recognize. It is active: it runs only on a network the scope guard allows.
/// </summary>
internal sealed class DeviceDiscoveryCheck : ICheck
{
    /// <summary>The id of the check.</summary>
    public const string CheckId = "NET-DISC-001";

    private readonly NetworkInspector inspector;
    /// <summary>The age after which the list of makers is reported as out of date.</summary>
    public static readonly TimeSpan MakersOutdatedAfter = TimeSpan.FromDays(180);

    private readonly VendorDirectory? vendors;
    private readonly Func<DateTimeOffset> now;

    /// <summary>Creates the check.</summary>
    /// <param name="inspector">Shared sweeps of the run.</param>
    /// <param name="vendors">The makers of the devices; <see langword="null"/> when the list has not been downloaded.</param>
    /// <param name="now">The clock that tells the age of the list; the system clock when <see langword="null"/>.</param>
    public DeviceDiscoveryCheck(NetworkInspector inspector, VendorDirectory? vendors = null, Func<DateTimeOffset>? now = null)
    {
        this.inspector = inspector;
        this.vendors = vendors;
        this.now = now ?? (() => DateTimeOffset.Now);
    }

    /// <inheritdoc />
    public string Id => CheckId;

    /// <inheritdoc />
    public string Title => Strings.DiscoveryTitle;

    /// <inheritdoc />
    public CheckArea Area => CheckArea.Network;

    /// <inheritdoc />
    public TargetKind AppliesTo => TargetKind.Network;

    /// <inheritdoc />
    public ScopeRequirement Scope => ScopeRequirement.ActiveOwnedOnly;

    /// <inheritdoc />
    /// <remarks>A list of devices judges no security measure, so it is no evidence for GDPR art. 32.</remarks>
    public bool IsInventory => true;

    /// <inheritdoc />
    public TimeSpan? Timeout => inspector.DetailsTimeout;

    /// <inheritdoc />
    public async Task<CheckResult> RunAsync(CheckContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (context.Target.Kind != TargetKind.Network || !Ipv4Range.TryParse(context.Target.Value, out var range))
        {
            return new CheckResult.Failed(Format(Strings.InvalidNetwork, context.Target.Value));
        }

        var names = inspector.DetailsAsync(range, cancellationToken);
        var sweep = await inspector.SweepAsync(range, cancellationToken).ConfigureAwait(false);
        var details = await NetworkInspector.NamesOrNoneAsync(names, sweep).ConfigureAwait(false);
        var port = inspector.Options.DiscoveryPort;
        if (Failure(sweep, port) is { } failure)
        {
            return new CheckResult.Failed(failure);
        }

        var findings = new List<Finding>();
        if (sweep.TableError is not null)
        {
            findings.Add(Partial(range, Format(Strings.PartialListEvidence, sweep.TableError, port)));
        }

        if (sweep.Blocked > 0)
        {
            findings.Add(Partial(range, Format(Strings.SomeBlockedEvidence, sweep.Blocked, sweep.Attempts)));
        }

        if (details.NotAsked > 0)
        {
            findings.Add(new Finding(CheckId, CheckArea.Network, Strings.NamesIncompleteTitle, Severity.Info, Confidence.Certain, range.ToString())
            {
                Evidence = Format(Strings.NamesNotAskedEvidence, details.NotAsked, inspector.Options.PortScanBudget.TotalMinutes),
            });
        }

        if (sweep.Devices.Any(d => d.Mac is { } mac && !NeighborTable.IsRandomized(mac)))
        {
            var age = now() - vendors?.DownloadedAt;
            if (vendors is null)
            {
                findings.Add(new Finding(CheckId, CheckArea.Network, Strings.MakersMissingTitle, Severity.Info, Confidence.Certain, range.ToString())
                {
                    Evidence = Strings.MakersMissingEvidence,
                    Fix = Strings.MakersMissingFix,
                });
            }
            else if (age > MakersOutdatedAfter)
            {
                findings.Add(new Finding(CheckId, CheckArea.Network, Strings.MakersOutdatedTitle, Severity.Info, Confidence.Certain, range.ToString())
                {
                    Evidence = Format(Strings.MakersOutdatedEvidence, vendors.DownloadedAt.ToLocalTime(), (int)age.Value.TotalDays),
                    Fix = Strings.MakersOutdatedFix,
                });
            }
        }

        findings.AddRange(sweep.Devices.Select(d => Describe(d, port, details)));
        return new CheckResult.Executed(findings);
    }

    /// <summary>Why a sweep found nothing it can vouch for, or <see langword="null"/> when its result stands.</summary>
    /// <param name="sweep">The sweep.</param>
    /// <param name="port">The port of its attempts.</param>
    /// <returns>The reason, localized.</returns>
    internal static string? Failure(NetworkSweep sweep, int port)
    {
        var nobodyElse = sweep.Devices.All(d => d.IsThisComputer);
        if (nobodyElse && sweep.Attempts > 0 && sweep.Blocked == sweep.Attempts)
        {
            return Format(Strings.AllBlocked, sweep.Attempts);
        }

        return nobodyElse && sweep.TableError is not null ? Format(Strings.NothingFoundTableNotRead, sweep.TableError, port) : null;
    }

    private static Finding Partial(Ipv4Range range, string evidence) =>
        new(CheckId, CheckArea.Network, Strings.PartialListTitle, Severity.Info, Confidence.Certain, range.ToString()) { Evidence = evidence };

    private Finding Describe(Device device, int port, NetworkDetails details)
    {
        var address = device.Address.ToString();
        if (device.IsThisComputer)
        {
            return new Finding(CheckId, CheckArea.Network, Format(Strings.ThisComputerTitle, address), Severity.Info, Confidence.Certain, address)
            {
                Evidence = Strings.EvidenceThisComputer,
            };
        }

        var mac = device.Mac switch
        {
            null => Strings.EvidenceNoMac,
            var m when NeighborTable.IsRandomized(m) => Format(Strings.EvidenceMacRandomized, NeighborTable.Format(m)),
            var m when vendors?.Find(m) is { } maker => Format(Strings.EvidenceMacMaker, NeighborTable.Format(m), maker),
            var m => Format(Strings.EvidenceMac, NeighborTable.Format(m)),
        };
        var answer = Format(device.Answered ? Strings.EvidenceAnswered : Strings.EvidenceSilent, port);
        var model = details.Devices.TryGetValue(device.Address, out var known) && known.Model is { } name ? Format(Strings.EvidenceModel, name) + " " : string.Empty;
        return new Finding(CheckId, CheckArea.Network, Format(Strings.DeviceTitle, details.Label(device.Address)), Severity.Info, Confidence.Certain, address)
        {
            Evidence = $"{model}{mac} {answer}",
            Fix = Strings.DeviceFix,
        };
    }

    private static string Format(string format, params object?[] arguments) =>
        string.Format(CultureInfo.CurrentCulture, format, arguments);
}
