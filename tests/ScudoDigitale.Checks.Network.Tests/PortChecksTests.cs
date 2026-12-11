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
using ScudoDigitale.Core;

namespace ScudoDigitale.Checks.Network.Tests;

public sealed class PortChecksTests
{
    private static readonly NetworkCheckOptions Fast = new() { SettleDelay = TimeSpan.Zero };

    private static readonly int Tried = PortCatalog.Ports.Count;

    [Fact]
    public void Ports_WhenRead_ShouldBeAboutAHundredDistinctPortsInOrderWithEveryRiskyPort()
    {
        var numbers = PortCatalog.Ports.Select(p => p.Number).ToArray();

        Assert.Equal(98, numbers.Length);
        Assert.Equal(numbers.Order(), numbers);
        Assert.Equal(numbers.Length, numbers.Distinct().Count());
        Assert.All(PortCatalog.Ports, p => Assert.True(p.Number is >= 1 and <= 65535 && p.Service.Length > 0));
        Assert.Subset(numbers.ToHashSet(), RiskyServicesCheck.Services.SelectMany(s => s.Ports).ToHashSet());
        Assert.Equal("JetDirect", PortCatalog.ServiceOf(9100));
        Assert.Null(PortCatalog.ServiceOf(9101));
    }

    [Fact]
    public void Metadata_WhenRead_ShouldDescribeTwoActiveNetworkChecksOfWhichOnlyTheListIsInventory()
    {
        var (ports, risky) = Checks(new FakeNeighbors(), new FakeProber());

        using var culture = new UiCulture("it-IT");
        Assert.Equal(("NET-PORT-001", "Porte aperte", true), (ports.Id, ports.Title, ports.IsInventory));
        Assert.Equal(("NET-SVC-001", "Servizi a rischio", false), (risky.Id, risky.Title, risky.IsInventory));
        Assert.All([ports, risky], c => Assert.Equal((CheckArea.Network, TargetKind.Network, ScopeRequirement.ActiveOwnedOnly), (c.Area, c.AppliesTo, c.Scope)));
    }

    [Fact]
    public async Task OpenPorts_WhenDevicesAcceptConnections_ShouldListThePortsOfEachInAddressOrder()
    {
        var neighbors = new FakeNeighbors(("192.168.0.20", "3c-22-fb-10-20-30"), ("192.168.0.9", "00-20-6b-4b-5d-ab"));
        var prober = new FakeProber().Open("192.168.0.1", 443, 80).Open("192.168.0.9", 9100, 631);
        var (ports, _) = Checks(neighbors, prober, own: "192.168.0.10");

        using var culture = new UiCulture("en-US");
        var result = Assert.IsType<CheckResult.Executed>(await ports.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        Assert.Equal(
            [
                ("192.168.0.1", "Open ports on 192.168.0.1", $"Of the {Tried} common ports tried, it accepts connections on: 80 (HTTP), 443 (HTTPS)."),
                ("192.168.0.9", "Open ports on 192.168.0.9", $"Of the {Tried} common ports tried, it accepts connections on: 631 (IPP), 9100 (JetDirect)."),
            ],
            result.Findings.Select(f => (f.Target, f.Title, f.Evidence)));
        Assert.All(result.Findings, f => Assert.Equal((Severity.Info, Confidence.Certain, "NET-PORT-001"), (f.Severity, f.Confidence, f.Id)));
    }

    [Fact]
    public async Task OpenPorts_WhenScanning_ShouldTryEveryPortOnceOnEveryDeviceFoundAndNeverOnThisComputer()
    {
        var neighbors = new FakeNeighbors(("192.168.0.20", "3c-22-fb-10-20-30"), ("192.168.0.10", "aa-bb-cc-00-00-10"));
        var prober = new FakeProber().Open("192.168.0.1", 80);
        var (ports, risky) = Checks(neighbors, prober, own: "192.168.0.10");

        await ports.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken);
        await risky.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken);

        // The sweep tries port 80 on the 253 other addresses; the port scan, shared by the two checks, runs once.
        var scanned = prober.Attempts.Skip(253).ToArray();
        var expected = new[] { "192.168.0.1", "192.168.0.20" }.SelectMany(a => PortCatalog.Ports.Select(p => (a, p.Number))).Order();
        Assert.Equal(expected, scanned.Select(s => (s.Address.ToString(), s.Port)).Order());
        Assert.All(scanned, s => Assert.Equal(Fast.ConnectTimeout, s.Timeout));
    }

    [Theory]
    [InlineData(1, 64, 1, 1)]
    [InlineData(3, 64, 1, 3)]
    [InlineData(2, 4, 4, 4)]
    [InlineData(8, 4, 4, 4)]
    public async Task OpenPorts_WhenScanning_ShouldKeepToTheLimitsPerDeviceAndInAll(int perDevice, int inAll, int devices, int expected)
    {
        var addresses = Enumerable.Range(1, devices).Select(i => $"192.168.0.{i}").ToArray();
        var neighbors = new FakeNeighbors([.. addresses.Select((a, i) => (a, $"3c-22-fb-10-20-{i:x2}"))]);
        var prober = new FakeProber { Delay = TimeSpan.FromMilliseconds(5) };
        var options = Fast with { MaxConnectionsPerDevice = perDevice, MaxConcurrentConnections = inAll };
        var (ports, _) = Checks(neighbors, prober, options: options);

        await ports.RunAsync(Context("192.168.0.0/29"), TestContext.Current.CancellationToken);

        // Measured on the port scan only: the sweep before it uses the limit in all, one attempt per address.
        Assert.Equal(expected, prober.MaxRunningAfter(6));
    }

    [Fact]
    public async Task RiskyServices_WhenRiskyPortsAreOpen_ShouldReportEachServiceOnceWithItsSeverity()
    {
        var prober = new FakeProber().Open("192.168.0.1", 23, 2323, 80).Open("192.168.0.5", 445, 139, 3389, 5900, 21);
        var (_, risky) = Checks(new FakeNeighbors(("192.168.0.5", "d4-5d-64-1e-ab-a4")), prober);

        using var culture = new UiCulture("en-US");
        var result = Assert.IsType<CheckResult.Executed>(await risky.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        Assert.Equal(
            [
                ("Telnet open on 192.168.0.1", Severity.High, Confidence.Certain, "It accepts connections on 23 (Telnet), 2323 (Telnet)."),
                ("FTP open on 192.168.0.5", Severity.Medium, Confidence.Probable, "It accepts connections on 21 (FTP)."),
                ("RDP open on 192.168.0.5", Severity.Medium, Confidence.Certain, "It accepts connections on 3389 (RDP)."),
                ("VNC open on 192.168.0.5", Severity.Medium, Confidence.Certain, "It accepts connections on 5900 (VNC)."),
                ("SMB open on 192.168.0.5", Severity.Low, Confidence.Certain, "It accepts connections on 139 (NetBIOS/SMB), 445 (SMB)."),
            ],
            result.Findings.Select(f => (f.Title, f.Severity, f.Confidence, f.Evidence)));
        Assert.All(result.Findings, f => Assert.Equal("NET-SVC-001", f.Id));
        Assert.StartsWith("Telnet sends the password", result.Findings[0].Risk, StringComparison.Ordinal);
        Assert.StartsWith("Turn Telnet off", result.Findings[0].Fix, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RiskyServices_WhenTheLanguageIsItalian_ShouldExplainInItalian()
    {
        var (_, risky) = Checks(new FakeNeighbors(("192.168.0.7", "90-1b-0e-5e-c1-5a")), new FakeProber().Open("192.168.0.7", 5800));

        using var culture = new UiCulture("it-IT");
        var finding = Assert.Single(Assert.IsType<CheckResult.Executed>(await risky.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken)).Findings);

        Assert.Equal(("VNC aperto su 192.168.0.7", "Accetta connessioni su 5800 (VNC)."), (finding.Title, finding.Evidence));
        Assert.StartsWith("VNC dà lo schermo", finding.Risk, StringComparison.Ordinal);
        Assert.StartsWith("Disattiva VNC", finding.Fix, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RiskyServices_WhenOnlyOrdinaryPortsAreOpen_ShouldPass()
    {
        var (_, risky) = Checks(new FakeNeighbors(), new FakeProber().Open("192.168.0.1", 22, 80, 443, 9100));

        Assert.Empty(Assert.IsType<CheckResult.Executed>(await risky.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken)).Findings);
    }

    [Fact]
    public async Task BothChecks_WhenSomeAttemptsAreStopped_ShouldSayTheResultIsIncomplete()
    {
        var prober = new FakeProber().Open("192.168.0.1", 80);
        foreach (var port in new[] { 21, 22, 23 })
        {
            prober.PortAnswers[(IPAddress.Parse("192.168.0.1"), port)] = TcpProbeResult.Blocked;
        }

        var (ports, risky) = Checks(new FakeNeighbors(), prober);

        using var culture = new UiCulture("en-US");
        foreach (var check in new[] { ports, risky })
        {
            var result = Assert.IsType<CheckResult.Executed>(await check.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));
            var incomplete = result.Findings.Single(f => f.Target == "192.168.0.0/24");
            Assert.Equal(("Port check incomplete", Severity.Info, check.Id), (incomplete.Title, incomplete.Severity, incomplete.Id));
            Assert.StartsWith($"3 of the {Tried} connection attempts were stopped on this computer", incomplete.Evidence, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task BothChecks_WhenNoAttemptIsStopped_ShouldNotSayTheResultIsIncomplete()
    {
        var (ports, risky) = Checks(new FakeNeighbors(), new FakeProber().Open("192.168.0.1", 80, 23));

        foreach (var check in new[] { ports, risky })
        {
            var result = Assert.IsType<CheckResult.Executed>(await check.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));
            Assert.DoesNotContain(result.Findings, f => f.Target == "192.168.0.0/24");
        }
    }

    [Theory]
    [InlineData(TargetKind.Domain, "192.168.0.0/24")]
    [InlineData(TargetKind.Network, "not a network")]
    public async Task BothChecks_WhenTheTargetIsNotANetwork_ShouldFailWithoutProbing(TargetKind kind, string value)
    {
        var prober = new FakeProber();
        var (ports, risky) = Checks(new FakeNeighbors(), prober);

        using var culture = new UiCulture("en-US");
        foreach (var check in new[] { ports, risky })
        {
            var failed = Assert.IsType<CheckResult.Failed>(await check.RunAsync(Context(value, kind), TestContext.Current.CancellationToken));
            Assert.Contains(value, failed.Error, StringComparison.Ordinal);
            await Assert.ThrowsAsync<ArgumentNullException>(() => check.RunAsync(null!, TestContext.Current.CancellationToken));
        }

        Assert.Empty(prober.Attempts);
    }

    [Fact]
    public async Task OpenPorts_WhenTheUserStopsDuringTheScan_ShouldStopTheAttempts()
    {
        var prober = new FakeProber { Delay = TimeSpan.FromMilliseconds(50) }.Open("192.168.0.1", 80);
        var (ports, _) = Checks(new FakeNeighbors(), prober, options: Fast with { MaxConcurrentConnections = 1, MaxConnectionsPerDevice = 1 });
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(400));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ports.RunAsync(Context("192.168.0.0/30"), stop.Token));
        var sent = prober.Attempts.Count;
        await Task.Delay(300, TestContext.Current.CancellationToken);

        Assert.InRange(sent, 3, 2 + Tried - 1);
        Assert.Equal(sent, prober.Attempts.Count);
    }

    private static (ICheck Ports, ICheck Risky) Checks(FakeNeighbors neighbors, FakeProber prober, string? own = null, NetworkCheckOptions? options = null)
    {
        var checks = NetworkChecks.Create(neighbors, prober, () => own is null ? [] : [IPAddress.Parse(own)], options ?? Fast);
        return (Assert.IsType<OpenPortsCheck>(checks[1]), Assert.IsType<RiskyServicesCheck>(checks[2]));
    }

    private static CheckContext Context(string value, TargetKind kind = TargetKind.Network)
    {
        var target = new Target(kind, value);
        return new(target, Profile.Individual(), new ScopeDeclaration("Mario Rossi", OperatorRole.Owner, [target], new DateTimeOffset(2026, 12, 11, 10, 0, 0, TimeSpan.FromHours(1))));
    }
}
