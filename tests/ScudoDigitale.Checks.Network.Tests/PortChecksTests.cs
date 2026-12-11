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

    private static readonly int Tried = PortCatalog.For(industrial: false).Count;

    [Fact]
    public void For_WhenIndustrialPortsAreNotAsked_ShouldLeaveOutExactlyThePortsOfPlcsAndPanels()
    {
        Assert.Equal([102, 502, 4840, 20000, 44818], PortCatalog.Ports.Except(PortCatalog.For(false)).Select(p => p.Number));
        Assert.Equal(94, Tried);
        Assert.Same(PortCatalog.Ports, PortCatalog.For(true));
    }

    [Fact]
    public void Ports_WhenRead_ShouldBeAboutAHundredDistinctPortsInOrderWithEveryRiskyPort()
    {
        var numbers = PortCatalog.Ports.Select(p => p.Number).ToArray();

        Assert.Equal(99, numbers.Length);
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
        var expected = new[] { "192.168.0.1", "192.168.0.20" }.SelectMany(a => PortCatalog.For(false).Select(p => (a, p.Number))).Order();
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
        Assert.Equal(Math.Min(perDevice, inAll), prober.MaxRunningOnOneAddress);
    }

    [Fact]
    public async Task OpenPorts_WhenIndustrialPortsAreAsked_ShouldTryThemToo()
    {
        var prober = new FakeProber().Open("192.168.0.1", 80, 502);
        var (ports, _) = Checks(new FakeNeighbors(), prober, options: Fast with { IncludeIndustrialPorts = true });

        using var culture = new UiCulture("en-US");
        var finding = Assert.Single(Assert.IsType<CheckResult.Executed>(await ports.RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken)).Findings);

        Assert.Equal("Of the 99 common ports tried, it accepts connections on: 80 (HTTP), 502 (Modbus).", finding.Evidence);
    }

    [Fact]
    public async Task PortScans_WhenTwoNetworksAreScannedTogether_ShouldKeepToOneLimitForTheWholeRun()
    {
        var neighbors = new FakeNeighbors(("192.168.0.1", "3c-22-fb-10-20-01"), ("192.168.0.5", "3c-22-fb-10-20-05"));
        var prober = new FakeProber { Delay = TimeSpan.FromMilliseconds(5) };
        var checks = NetworkChecks.Create(neighbors, prober, () => [], Fast with { MaxConcurrentConnections = 2, MaxConnectionsPerDevice = 2 });

        await Task.WhenAll(
            checks[1].RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken),
            checks[1].RunAsync(Context("192.168.0.4/30"), TestContext.Current.CancellationToken));

        Assert.Equal(2, prober.MaxRunning);
    }

    [Fact]
    public void Timeout_WhenAsked_ShouldCoverTheSweepTheBudgetAndTheLastDevices()
    {
        var (ports, risky) = Checks(new FakeNeighbors(), new FakeProber(), options: new NetworkCheckOptions());

        // 2 minutes for the sweep, 10 of budget, then 94 ports / 8 at a time x 500 ms for the devices still running.
        var expected = TimeSpan.FromMinutes(12) + TimeSpan.FromMilliseconds(500 * 12);
        Assert.Equal((expected, expected), (ports.Timeout, risky.Timeout));
    }

    [Fact]
    public async Task OpenPorts_WhenTheTimeRunsOut_ShouldKeepWhatWasFoundAndSayHowManyDevicesWereNotTried()
    {
        var neighbors = new FakeNeighbors(("192.168.0.1", "3c-22-fb-10-20-01"), ("192.168.0.2", "3c-22-fb-10-20-02"), ("192.168.0.3", "3c-22-fb-10-20-03"));
        var prober = new FakeProber { Delay = TimeSpan.FromMilliseconds(2) }.Open("192.168.0.1", 22);
        var options = Fast with { MaxConcurrentConnections = 1, MaxConnectionsPerDevice = 1, PortScanBudget = TimeSpan.FromMilliseconds(50) };
        var (ports, risky) = Checks(neighbors, prober, options: options);

        using var culture = new UiCulture("en-US");
        var result = Assert.IsType<CheckResult.Executed>(await ports.RunAsync(Context("192.168.0.0/29"), TestContext.Current.CancellationToken));

        Assert.Equal(
            [("192.168.0.0/29", "2 devices were not tried: the port check stops starting devices after 0 minutes, so that the run ends. Check them with a smaller range, such as a /24."), ("192.168.0.1", $"Of the {Tried} common ports tried, it accepts connections on: 22 (SSH).")],
            result.Findings.Select(f => (f.Target, f.Evidence)));
        Assert.Equal(6 + Tried, prober.Attempts.Count);

        // No risky service among the devices tried, but two were not: no pass.
        var failed = Assert.IsType<CheckResult.Failed>(await risky.RunAsync(Context("192.168.0.0/29"), TestContext.Current.CancellationToken));
        Assert.StartsWith("No risky service was found, but not every device and port could be tried, so the check cannot say there is none: 2 devices were not tried", failed.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task BothChecks_WhenTheSweepWasBlockedEntirely_ShouldFailLikeTheListOfDevices()
    {
        var (ports, risky) = Checks(new FakeNeighbors(), new FakeProber { Default = TcpProbeResult.Blocked });

        using var culture = new UiCulture("en-US");
        foreach (var check in new[] { ports, risky })
        {
            var failed = Assert.IsType<CheckResult.Failed>(await check.RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken));
            Assert.StartsWith("The devices could not be found, so no port was tried: None of the 2 connection attempts left this computer", failed.Error, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task BothChecks_WhenTheTableCannotBeReadAndNobodyAnswered_ShouldFail()
    {
        var (ports, risky) = Checks(new FakeNeighbors { Failure = new InvalidOperationException("table locked") }, new FakeProber());

        using var culture = new UiCulture("en-US");
        foreach (var check in new[] { ports, risky })
        {
            var failed = Assert.IsType<CheckResult.Failed>(await check.RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken));
            Assert.StartsWith("The devices could not be found, so no port was tried: ", failed.Error, StringComparison.Ordinal);
            Assert.Contains("table locked", failed.Error, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task BothChecks_WhenTheListOfDevicesIsPartial_ShouldSaySoAndTheRiskyServicesShouldNotPass()
    {
        var prober = new FakeProber().Open("192.168.0.1", 80);
        prober.PortAnswers[(IPAddress.Parse("192.168.0.2"), 80)] = TcpProbeResult.Blocked;
        var (ports, risky) = Checks(new FakeNeighbors(), prober);

        using var culture = new UiCulture("en-US");
        var listed = Assert.IsType<CheckResult.Executed>(await ports.RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken));
        Assert.Contains(listed.Findings, f => f.Evidence == "The list of devices is incomplete (see the check of the devices): the devices it misses were not tried.");

        var failed = Assert.IsType<CheckResult.Failed>(await risky.RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken));
        Assert.EndsWith("The list of devices is incomplete (see the check of the devices): the devices it misses were not tried.", failed.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RiskyServices_WhenTheScanIsIncompleteButFoundSomething_ShouldReportItWithTheNote()
    {
        var prober = new FakeProber().Open("192.168.0.1", 80, 23);
        prober.PortAnswers[(IPAddress.Parse("192.168.0.2"), 80)] = TcpProbeResult.Blocked;
        var (_, risky) = Checks(new FakeNeighbors(), prober);

        var result = Assert.IsType<CheckResult.Executed>(await risky.RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken));

        Assert.Equal(["192.168.0.0/30", "192.168.0.1"], result.Findings.Select(f => f.Target));
    }

    [Fact]
    public async Task BothChecks_WhenEveryAttemptToThePortsIsStopped_ShouldFail()
    {
        // The devices are in the ARP table, but every attempt, of the sweep too, is stopped here.
        var neighbors = new FakeNeighbors(("192.168.0.1", "3c-22-fb-10-20-01"), ("192.168.0.2", "3c-22-fb-10-20-02"));
        var (ports, risky) = Checks(neighbors, new FakeProber { Default = TcpProbeResult.Blocked });

        using var culture = new UiCulture("en-US");
        foreach (var check in new[] { ports, risky })
        {
            var failed = Assert.IsType<CheckResult.Failed>(await check.RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken));
            Assert.Equal($"All the {2 * Tried} connection attempts to the ports were stopped on this computer (firewall, antivirus or too many open connections): no port could be checked.", failed.Error);
        }
    }

    [Fact]
    public async Task PortScan_WhenItGivesUpDuringTheSweep_ShouldStopTheSweepItAloneWaitedFor()
    {
        var prober = new FakeProber { Delay = TimeSpan.FromMilliseconds(20) };
        var (ports, _) = Checks(new FakeNeighbors(), prober, options: Fast with { MaxConcurrentConnections = 1 });
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ports.RunAsync(Context("192.168.0.0/24"), stop.Token));
        var sent = prober.Attempts.Count;
        await Task.Delay(200, TestContext.Current.CancellationToken);

        Assert.InRange(sent, 1, 50);
        Assert.Equal(sent, prober.Attempts.Count);
    }

    [Fact]
    public async Task PortScan_WhenItGivesUpWhileTheListOfDevicesWaits_ShouldLeaveTheSweepRunning()
    {
        var prober = new FakeProber { Delay = TimeSpan.FromMilliseconds(5) }.Open("192.168.0.1", 80);
        var checks = NetworkChecks.Create(new FakeNeighbors(), prober, () => [], Fast with { MaxConcurrentConnections = 1 });
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(20));

        var listing = checks[0].RunAsync(Context("192.168.0.0/28"), TestContext.Current.CancellationToken);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => checks[1].RunAsync(Context("192.168.0.0/28"), stop.Token));

        var devices = Assert.IsType<CheckResult.Executed>(await listing);
        Assert.Contains(devices.Findings, f => f.Target == "192.168.0.1");
    }

    [Fact]
    public async Task ListOfDevices_WhenItGivesUpWhileThePortScanWaits_ShouldLeaveTheSweepRunning()
    {
        var prober = new FakeProber { Delay = TimeSpan.FromMilliseconds(5) }.Open("192.168.0.1", 80, 23);
        var checks = NetworkChecks.Create(new FakeNeighbors(), prober, () => [], Fast with { MaxConcurrentConnections = 4 });
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(20));

        var risky = checks[2].RunAsync(Context("192.168.0.0/28"), TestContext.Current.CancellationToken);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => checks[0].RunAsync(Context("192.168.0.0/28"), stop.Token));

        var result = Assert.IsType<CheckResult.Executed>(await risky);
        Assert.Contains(result.Findings, f => f.Title.StartsWith("Telnet", StringComparison.Ordinal));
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
    public async Task RiskyServices_WhenDockerAdbOrDatabasesAreOpen_ShouldReportThemWithTheirSeverity()
    {
        var prober = new FakeProber().Open("192.168.0.1", 80, 2375, 5555, 6379, 9200, 11211, 27017);
        var (_, risky) = Checks(new FakeNeighbors(), prober);

        using var culture = new UiCulture("en-US");
        var findings = Assert.IsType<CheckResult.Executed>(await risky.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken)).Findings;

        Assert.Equal(
            [
                ("Docker open on 192.168.0.1", Severity.Critical, Confidence.Certain),
                ("ADB open on 192.168.0.1", Severity.High, Confidence.Certain),
                ("Redis open on 192.168.0.1", Severity.Medium, Confidence.Probable),
                ("MongoDB open on 192.168.0.1", Severity.Medium, Confidence.Probable),
                ("Elasticsearch open on 192.168.0.1", Severity.Medium, Confidence.Probable),
                ("Memcached open on 192.168.0.1", Severity.Medium, Confidence.Probable),
            ],
            findings.Select(f => (f.Title, f.Severity, f.Confidence)));
        Assert.StartsWith("The Docker API without TLS", findings[0].Risk, StringComparison.Ordinal);
        Assert.StartsWith("Turn off debugging", findings[1].Fix, StringComparison.Ordinal);
        Assert.StartsWith("MongoDB is a database that, on many installations, answers anyone", findings[3].Risk, StringComparison.Ordinal);
        Assert.StartsWith("If it is used only by programs on the same device", findings[5].Fix, StringComparison.Ordinal);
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
        var result = Assert.IsType<CheckResult.Executed>(await ports.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));
        var incomplete = result.Findings.Single(f => f.Target == "192.168.0.0/24");
        Assert.Equal(("Port check incomplete", Severity.Info, ports.Id), (incomplete.Title, incomplete.Severity, incomplete.Id));
        Assert.StartsWith($"3 of the {Tried} connection attempts were stopped on this computer", incomplete.Evidence, StringComparison.Ordinal);

        // Nothing risky among the ports tried, but three were not: no pass.
        var failed = Assert.IsType<CheckResult.Failed>(await risky.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));
        Assert.EndsWith(incomplete.Evidence, failed.Error, StringComparison.Ordinal);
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
