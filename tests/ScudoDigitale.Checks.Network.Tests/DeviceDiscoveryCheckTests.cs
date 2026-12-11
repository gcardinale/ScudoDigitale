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

public sealed class DeviceDiscoveryCheckTests
{
    private static readonly NetworkCheckOptions Fast = new() { SettleDelay = TimeSpan.Zero };

    [Fact]
    public void Metadata_WhenRead_ShouldDescribeAnActiveNetworkCheck()
    {
        var check = Single(new FakeNeighbors(), new FakeProber());

        using var culture = new UiCulture("en-US");
        Assert.Equal("NET-DISC-001", check.Id);
        Assert.Equal("Devices on the local network", check.Title);
        Assert.Equal(CheckArea.Network, check.Area);
        Assert.Equal(TargetKind.Network, check.AppliesTo);

        // Not passive: the engine must ask the scope guard before it runs.
        Assert.Equal(ScopeRequirement.ActiveOwnedOnly, check.Scope);

        // A list of devices is no evidence for GDPR art. 32.
        Assert.True(check.IsInventory);
    }

    [Fact]
    public void Title_WhenTheLanguageIsItalian_ShouldBeItalian()
    {
        using var culture = new UiCulture("it-IT");

        Assert.Equal("Dispositivi sulla rete locale", Single(new FakeNeighbors(), new FakeProber()).Title);
    }

    [Fact]
    public async Task RunAsync_WhenSweeping_ShouldTryEveryHostOfTheNetworkOnceAndNothingElse()
    {
        var prober = new FakeProber();
        var check = Single(new FakeNeighbors(), prober, own: ["192.168.0.10", "10.10.100.12"]);

        await check.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken);

        var tried = prober.Attempts.Select(a => a.Address.ToString()).ToArray();
        var expected = Enumerable.Range(1, 254).Where(i => i != 10).Select(i => $"192.168.0.{i}");
        Assert.Equal(expected.Order(StringComparer.Ordinal), tried.Order(StringComparer.Ordinal));
        Assert.All(prober.Attempts, a => Assert.Equal((80, TimeSpan.FromMilliseconds(500)), (a.Port, a.Timeout)));
    }

    [Fact]
    public async Task RunAsync_WhenTheOptionsSayOtherwise_ShouldUseTheirPortTimeoutAndConcurrency()
    {
        var prober = new FakeProber { Delay = TimeSpan.FromMilliseconds(20) };
        var options = Fast with { DiscoveryPort = 443, ConnectTimeout = TimeSpan.FromSeconds(2), MaxConcurrentConnections = 2 };
        var check = Single(new FakeNeighbors(), prober, options: options);

        await check.RunAsync(Context("192.168.0.0/28"), TestContext.Current.CancellationToken);

        Assert.Equal(14, prober.Attempts.Count);
        Assert.All(prober.Attempts, a => Assert.Equal((443, TimeSpan.FromSeconds(2)), (a.Port, a.Timeout)));
        Assert.Equal(2, prober.MaxRunning);
    }

    [Fact]
    public async Task RunAsync_WhenDevicesAnswerOrAreInTheTable_ShouldListEachOnceInAddressOrder()
    {
        var neighbors = new FakeNeighbors(
            ("192.168.0.20", "3c-22-fb-10-20-30"),
            ("192.168.0.1", "a4-b1-c1-0d-e1-f1"),
            ("192.168.1.7", "a4-b1-c1-0d-e1-07"),
            ("10.10.100.13", "00-09-0f-aa-00-01"));
        var prober = new FakeProber().Answer("192.168.0.1").Answer("192.168.0.100", TcpProbeResult.Open);
        var check = Single(neighbors, prober, own: ["192.168.0.10"]);

        using var culture = new UiCulture("en-US");
        var result = Assert.IsType<CheckResult.Executed>(await check.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        Assert.Equal(
            [
                ("Device on the network: 192.168.0.1", "Hardware address a4:b1:c1:0d:e1:f1. It answered a connection attempt on TCP port 80."),
                ("This computer: 192.168.0.10", "The address of the computer running the check: it is not probed."),
                ("Device on the network: 192.168.0.20", "Hardware address 3c:22:fb:10:20:30. It did not answer on TCP port 80, but the system has seen it on the network in the last few minutes."),
                ("Device on the network: 192.168.0.100", "Hardware address not known. It answered a connection attempt on TCP port 80."),
            ],
            result.Findings.Select(f => (f.Title, f.Evidence)));
        Assert.All(result.Findings, f => Assert.Equal(("NET-DISC-001", CheckArea.Network, Severity.Info, Confidence.Certain), (f.Id, f.Area, f.Severity, f.Confidence)));
        Assert.Equal(["192.168.0.1", "192.168.0.10", "192.168.0.20", "192.168.0.100"], result.Findings.Select(f => f.Target));
        Assert.Null(result.Findings[1].Fix);
        Assert.StartsWith("Check that you recognize this device.", result.Findings[0].Fix, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WhenTheTableListsThisComputer_ShouldStillListItOnceAsThisComputer()
    {
        var neighbors = new FakeNeighbors(("192.168.0.10", "a4-b1-c1-0d-e1-10"));
        var check = Single(neighbors, new FakeProber(), own: ["192.168.0.10"]);

        using var culture = new UiCulture("en-US");
        var result = Assert.IsType<CheckResult.Executed>(await check.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        Assert.Equal("This computer: 192.168.0.10", Assert.Single(result.Findings).Title);
    }

    [Fact]
    public async Task RunAsync_WhenADeviceUsesAPrivateHardwareAddress_ShouldSayItsMakerCannotBeRead()
    {
        var check = Single(new FakeNeighbors(("192.168.0.30", "da-a1-19-00-00-01")), new FakeProber());

        using var culture = new UiCulture("it-IT");
        var result = Assert.IsType<CheckResult.Executed>(await check.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        Assert.Equal(
            "Indirizzo fisico da:a1:19:00:00:01, scelto dal dispositivo stesso per riservatezza: da qui non si ricava il produttore. Non ha risposto sulla porta TCP 80, ma il sistema l'ha visto in rete negli ultimi minuti.",
            Assert.Single(result.Findings).Evidence);
    }

    [Fact]
    public async Task RunAsync_WhenTheTableHasTwoAddressesForOneDevice_ShouldKeepTheFirst()
    {
        var neighbors = new FakeNeighbors(("192.168.0.30", "a4-b1-c1-0d-e1-01"), ("192.168.0.30", "a4-b1-c1-0d-e1-02"));

        using var culture = new UiCulture("en-US");
        var result = Assert.IsType<CheckResult.Executed>(await Single(neighbors, new FakeProber()).RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        Assert.StartsWith("Hardware address a4:b1:c1:0d:e1:01.", Assert.Single(result.Findings).Evidence, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WhenSettling_ShouldWaitBeforeReadingTheTable()
    {
        // The late answers to the attempts reach the table after the attempts have given up.
        var check = Single(new FakeNeighbors(), new FakeProber(), options: Fast with { SettleDelay = TimeSpan.FromMilliseconds(300) });
        var clock = System.Diagnostics.Stopwatch.StartNew();

        await check.RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken);

        Assert.True(clock.Elapsed >= TimeSpan.FromMilliseconds(250), $"Read after {clock.Elapsed.TotalMilliseconds} ms.");
    }

    [Fact]
    public async Task RunAsync_WhenTheNetworkIsLarge_ShouldReadTheTableEvery128AddressesAndKeepWhatEachReadSaw()
    {
        // The system drops old entries as the table grows: a device seen only early must stay.
        var neighbors = new FakeNeighbors { PerRead = n => n == 1 ? [("192.168.0.5", "a4-b1-c1-0d-e1-05")] : [("192.168.1.200", "a4-b1-c1-0d-e1-c8")] };
        var check = Single(neighbors, new FakeProber());

        using var culture = new UiCulture("en-US");
        var result = Assert.IsType<CheckResult.Executed>(await check.RunAsync(Context("192.168.0.0/23"), TestContext.Current.CancellationToken));

        // 510 addresses: reads after 128, 256, 384 and 510, then one after settling.
        Assert.Equal(5, neighbors.Reads);
        Assert.Equal(["192.168.0.5", "192.168.1.200"], result.Findings.Select(f => f.Target));
    }

    [Fact]
    public async Task RunAsync_WhenOnlyAnEarlyReadOfTheTableFailed_ShouldNotSayTheListIsIncomplete()
    {
        var neighbors = new FakeNeighbors { Failure = new InvalidOperationException("busy"), PerRead = n => n == 1 ? null : [("192.168.0.5", "a4-b1-c1-0d-e1-05")] };

        var result = Assert.IsType<CheckResult.Executed>(await Single(neighbors, new FakeProber()).RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        Assert.Equal(["192.168.0.5"], result.Findings.Select(f => f.Target));
    }

    [Fact]
    public async Task RunAsync_WhenEveryAttemptIsStoppedOnThisComputer_ShouldFailInsteadOfSayingTheNetworkIsEmpty()
    {
        var check = Single(new FakeNeighbors(), new FakeProber { Default = TcpProbeResult.Blocked }, own: ["192.168.0.10"]);

        using var culture = new UiCulture("en-US");
        var result = await check.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken);

        Assert.StartsWith("None of the 253 connection attempts left this computer", Assert.IsType<CheckResult.Failed>(result).Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WhenSomeAttemptsAreStopped_ShouldListTheDevicesAndPutTheWarningFirstInTheReport()
    {
        var prober = new FakeProber { Default = TcpProbeResult.Blocked }.Answer("192.168.0.1").Answer("192.168.0.2", TcpProbeResult.NoAnswer);

        using var culture = new UiCulture("en-US");
        var result = Assert.IsType<CheckResult.Executed>(await Single(new FakeNeighbors(), prober).RunAsync(Context("192.168.0.0/29"), TestContext.Current.CancellationToken));

        var ordered = FindingPrioritizer.Prioritize(result.Findings).Select(p => p.Finding).ToArray();
        Assert.Equal(["List of devices incomplete", "Device on the network: 192.168.0.1"], ordered.Select(f => f.Title));
        Assert.Equal(
            "4 of the 6 connection attempts were stopped on this computer, probably by a firewall or an antivirus: the devices at those addresses may be missing from the list.",
            ordered[0].Evidence);
    }

    [Fact]
    public async Task RunAsync_WhenTheSystemRefusesTheTable_ShouldGiveAReasonInTheUserLanguage()
    {
        var neighbors = new FakeNeighbors { Failure = new IOException("Permission denied") };

        using var culture = new UiCulture("it-IT");
        var result = Assert.IsType<CheckResult.Executed>(await Single(neighbors, new FakeProber().Answer("192.168.0.1")).RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        Assert.StartsWith("Non è stato possibile leggere la tabella ARP di questo computer (il sistema non ne ha permesso la lettura)", result.Findings[0].Evidence, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WhenTheOnlyWaiterGivesUp_ShouldStopTheSweepAndStartAgainNextTime()
    {
        var prober = new FakeProber { Delay = TimeSpan.FromMilliseconds(50) };
        var neighbors = new FakeNeighbors();
        var check = Single(neighbors, prober, options: Fast with { MaxConcurrentConnections = 1 });
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => check.RunAsync(Context("192.168.0.0/24"), stop.Token));
        await Task.Delay(300, TestContext.Current.CancellationToken);
        var afterStop = prober.Attempts.Count;
        await Task.Delay(300, TestContext.Current.CancellationToken);

        // Nothing more is sent once the sweep is stopped, far from the 254 addresses.
        Assert.InRange(afterStop, 1, 10);
        Assert.Equal(afterStop, prober.Attempts.Count);
        Assert.Equal(0, neighbors.Reads);

        var again = await check.RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken);
        Assert.IsType<CheckResult.Executed>(again);
    }

    [Fact]
    public async Task RunAsync_WhenOneOfTwoWaitersGivesUp_ShouldFinishTheSweepForTheOther()
    {
        var prober = new FakeProber { Delay = TimeSpan.FromMilliseconds(20) }.Answer("192.168.0.3");
        var check = Single(new FakeNeighbors(), prober, options: Fast with { MaxConcurrentConnections = 2 });
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(30));

        var patient = check.RunAsync(Context("192.168.0.0/28"), TestContext.Current.CancellationToken);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => check.RunAsync(Context("192.168.0.0/28"), stop.Token));
        var result = Assert.IsType<CheckResult.Executed>(await patient);

        Assert.Equal(["192.168.0.3"], result.Findings.Select(f => f.Target));
        Assert.Equal(14, prober.Attempts.Count);
    }

    [Fact]
    public async Task Engine_WhenTheNetworkIsNotAttached_ShouldNotSendASingleAttempt()
    {
        // The whole path: engine, scope guard on the adapters of this computer, discovery check.
        var prober = new FakeProber();
        var guard = new LocalNetworkScopeGuard(new AttachedNetworks("192.168.0.0/24"));
        var target = new Target(TargetKind.Network, "192.168.1.0/24");
        var scope = new ScopeDeclaration("Mario Rossi", OperatorRole.Owner, [target], new DateTimeOffset(2026, 12, 11, 10, 0, 0, TimeSpan.FromHours(1)));

        var runs = await new CheckEngine(guard).RunAsync([Single(new FakeNeighbors(), prober)], Profile.Individual(), scope, TestContext.Current.CancellationToken);

        Assert.IsType<CheckResult.Skipped>(Assert.Single(runs).Result);
        Assert.Empty(prober.Attempts);
    }

    [Fact]
    public async Task RunAsync_WhenTheListOfMakersIsThere_ShouldNameTheMakerOfEachDeviceItKnows()
    {
        using var folder = new TemporaryFolder();
        var vendors = VendorDirectoryTests.Saved(folder, new VendorEntry("081605", "Vodafone Italia S.p.A."));
        var neighbors = new FakeNeighbors(("192.168.0.1", "08-16-05-25-44-70"), ("192.168.0.9", "00-20-6b-4b-5d-ab"), ("192.168.0.8", "0a-16-05-00-00-01"));
        var check = Discovery(NetworkChecks.Create(neighbors, new FakeProber(), () => [], Fast, vendors, () => vendors.DownloadedAt));

        using var culture = new UiCulture("it-IT");
        var result = Assert.IsType<CheckResult.Executed>(await check.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        Assert.Equal(3, result.Findings.Count);
        Assert.StartsWith("Indirizzo fisico 08:16:05:25:44:70 (produttore: Vodafone Italia S.p.A.). Non", result.Findings[0].Evidence, StringComparison.Ordinal);
        Assert.StartsWith("Indirizzo fisico 0a:16:05:00:00:01, scelto dal dispositivo stesso", result.Findings[1].Evidence, StringComparison.Ordinal);
        Assert.StartsWith("Indirizzo fisico 00:20:6b:4b:5d:ab. Non", result.Findings[2].Evidence, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WhenTheListOfMakersIsMissing_ShouldSayHowToGetItOnce()
    {
        var neighbors = new FakeNeighbors(("192.168.0.1", "08-16-05-25-44-70"), ("192.168.0.9", "00-20-6b-4b-5d-ab"));

        using var culture = new UiCulture("en-US");
        var result = Assert.IsType<CheckResult.Executed>(await Single(neighbors, new FakeProber(), withoutMakers: true).RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        var ordered = FindingPrioritizer.Prioritize(result.Findings).Select(p => p.Finding).ToArray();
        Assert.Equal("Makers of the devices not shown", ordered[0].Title);
        Assert.Equal("192.168.0.0/24", ordered[0].Target);
        Assert.StartsWith("Run \"scudo db update\" once", ordered[0].Fix, StringComparison.Ordinal);
        Assert.Equal(3, ordered.Length);
    }

    [Theory]
    [InlineData(180, false)]
    [InlineData(181, true)]
    public async Task RunAsync_WhenTheListOfMakersIsOld_ShouldSaySoAndHowOld(int days, bool outdated)
    {
        var neighbors = new FakeNeighbors(("192.168.0.1", "08-16-05-25-44-70"));
        var downloaded = NoKnownMaker.DownloadedAt;
        var check = Discovery(NetworkChecks.Create(neighbors, new FakeProber(), () => [], Fast, NoKnownMaker, () => downloaded.AddDays(days)));

        using var culture = new UiCulture("en-US");
        var result = Assert.IsType<CheckResult.Executed>(await check.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        var old = result.Findings.SingleOrDefault(f => f.Target == "192.168.0.0/24");
        Assert.Equal(outdated, old is not null);
        if (old is not null)
        {
            Assert.Equal("List of makers out of date", old.Title);
            Assert.Equal($"The list of makers was downloaded on {downloaded.ToLocalTime():d}, {days} days ago: devices put on sale since then are shown without their maker.", old.Evidence);
            Assert.StartsWith("Run \"scudo db update\" to download it again.", old.Fix, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task RunAsync_WhenTheOldListHasNoDeviceToName_ShouldNotSayItIsOld()
    {
        var neighbors = new FakeNeighbors(("192.168.0.8", "0a-16-05-00-00-01"));
        var check = Discovery(NetworkChecks.Create(neighbors, new FakeProber(), () => [], Fast, NoKnownMaker, () => NoKnownMaker.DownloadedAt.AddYears(2)));

        var result = Assert.IsType<CheckResult.Executed>(await check.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        Assert.DoesNotContain(result.Findings, f => f.Target == "192.168.0.0/24");
    }

    [Theory]
    [InlineData("0a-16-05-00-00-01")]
    [InlineData(null)]
    public async Task RunAsync_WhenNoDeviceHasAMakerToShow_ShouldNotAskForTheList(string? mac)
    {
        var neighbors = mac is null ? new FakeNeighbors() : new FakeNeighbors(("192.168.0.8", mac));
        var prober = new FakeProber().Answer("192.168.0.2");

        var result = Assert.IsType<CheckResult.Executed>(await Single(neighbors, prober, withoutMakers: true).RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        Assert.DoesNotContain(result.Findings, f => f.Target == "192.168.0.0/24");
    }

    [Fact]
    public async Task RunAsync_WhenNothingIsFound_ShouldReturnNoFindings()
    {
        var result = await Single(new FakeNeighbors(), new FakeProber()).RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken);

        Assert.Empty(Assert.IsType<CheckResult.Executed>(result).Findings);
    }

    [Fact]
    public async Task RunAsync_WhenTheTableCannotBeReadButDevicesAnswered_ShouldListThemAndSayTheListIsPartial()
    {
        var neighbors = new FakeNeighbors { Failure = new InvalidOperationException("arp ended with code 1") };
        var check = Single(neighbors, new FakeProber().Answer("192.168.0.1"));

        using var culture = new UiCulture("en-US");
        var result = Assert.IsType<CheckResult.Executed>(await check.RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken));

        Assert.Equal(["List of devices incomplete", "Device on the network: 192.168.0.1"], result.Findings.Select(f => f.Title));
        Assert.Equal(
            "The ARP table of this computer could not be read (arp ended with code 1): only the devices that answered on TCP port 80 are listed, without their hardware address.",
            result.Findings[0].Evidence);
        Assert.Equal("192.168.0.0/24", result.Findings[0].Target);
    }

    [Fact]
    public async Task RunAsync_WhenTheSystemCannotReadTheTableAndNobodyAnswered_ShouldFailSayingWhy()
    {
        var neighbors = new FakeNeighbors { Failure = new PlatformNotSupportedException() };

        using var culture = new UiCulture("it-IT");
        var result = await Single(neighbors, new FakeProber(), own: ["192.168.0.10"]).RunAsync(Context("192.168.0.0/24"), TestContext.Current.CancellationToken);

        Assert.Equal(
            "Nessun dispositivo ha risposto sulla porta TCP 80 e non è stato possibile leggere la tabella ARP di questo computer (su questo sistema non si può leggere la tabella ARP): i dispositivi in rete non si possono elencare.",
            Assert.IsType<CheckResult.Failed>(result).Error);
    }

    [Fact]
    public async Task RunAsync_WhenTwoChecksOfARunAskForTheSameNetwork_ShouldSweepItOnce()
    {
        var prober = new FakeProber();
        var neighbors = new FakeNeighbors();
        var check = Single(neighbors, prober);

        await check.RunAsync(Context("192.168.0.0/29"), TestContext.Current.CancellationToken);
        await check.RunAsync(Context("192.168.0.0/29"), TestContext.Current.CancellationToken);
        await check.RunAsync(Context("192.168.0.8/29"), TestContext.Current.CancellationToken);

        Assert.Equal(12, prober.Attempts.Count);
        Assert.Equal(4, neighbors.Reads);
    }

    [Theory]
    [InlineData(TargetKind.Network, "not a network")]
    [InlineData(TargetKind.Domain, "192.168.0.0/24")]
    public async Task RunAsync_WhenTheTargetIsNotANetwork_ShouldFailWithoutProbing(TargetKind kind, string value)
    {
        var prober = new FakeProber();

        using var culture = new UiCulture("en-US");
        var result = await Single(new FakeNeighbors(), prober).RunAsync(Context(value, kind), TestContext.Current.CancellationToken);

        Assert.Equal($"'{value}' is not a network range such as 192.168.1.0/24.", Assert.IsType<CheckResult.Failed>(result).Error);
        Assert.Empty(prober.Attempts);
    }

    [Fact]
    public async Task RunAsync_WhenTheUserHasStopped_ShouldThrowWithoutProbing()
    {
        var prober = new FakeProber();
        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Single(new FakeNeighbors(), prober).RunAsync(Context("192.168.0.0/24"), stop.Token));
        Assert.Empty(prober.Attempts);
    }

    [Fact]
    public async Task RunAsync_WhenContextIsNull_ShouldThrow()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() => Single(new FakeNeighbors(), new FakeProber()).RunAsync(null!, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Create_WhenCalledWithDefaults_ShouldBuildTheDiscoveryCheckWithoutTouchingTheNetwork()
    {
        Assert.Equal(["NET-DISC-001", "NET-PORT-001", "NET-SVC-001", "NET-UPNP-001"], NetworkChecks.Create().Select(c => c.Id));
        Assert.Equal(4, NetworkChecks.Create(Fast).Count);
    }

    /// <summary>The discovery check of a set: always the first, so that the report lists the devices before their ports.</summary>
    internal static ICheck Discovery(IReadOnlyList<ICheck> checks) => Assert.IsType<DeviceDiscoveryCheck>(checks[0]);

    [Fact]
    public void GetOwnAddresses_WhenRead_ShouldReturnOnlyIpv4Addresses()
    {
        Assert.All(SystemLocalSubnetSource.GetOwnAddresses(), a => Assert.Equal(System.Net.Sockets.AddressFamily.InterNetwork, a.AddressFamily));
    }

    private sealed class AttachedNetworks(string range) : ILocalSubnetSource
    {
        public IReadOnlyList<LocalNetwork> GetNetworks() =>
            [new LocalNetwork(Ipv4Range.TryParse(range, out var parsed) ? parsed : throw new ArgumentException(range), "Wi-Fi", string.Empty)];
    }

    /// <summary>A list of makers that knows none of the test devices, so the device findings stay as they are.</summary>
    private static readonly VendorDirectory NoKnownMaker = LoadNoKnownMaker();

    private static ICheck Single(FakeNeighbors neighbors, FakeProber prober, string[]? own = null, NetworkCheckOptions? options = null, bool withoutMakers = false) =>
        Discovery(NetworkChecks.Create(neighbors, prober, () => [.. (own ?? []).Select(IPAddress.Parse)], options ?? Fast, withoutMakers ? null : NoKnownMaker, () => NoKnownMaker.DownloadedAt.AddDays(1)));

    private static VendorDirectory LoadNoKnownMaker()
    {
        using var folder = new TemporaryFolder();
        return VendorDirectoryTests.Saved(folder, new VendorEntry("FFFFFE", "Nobody"));
    }

    private static CheckContext Context(string value, TargetKind kind = TargetKind.Network)
    {
        var target = new Target(kind, value);
        return new(target, Profile.Individual(), new ScopeDeclaration("Mario Rossi", OperatorRole.Owner, [target], new DateTimeOffset(2026, 12, 11, 10, 0, 0, TimeSpan.FromHours(1))));
    }
}
