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


using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using ScudoDigitale.Core;

namespace ScudoDigitale.Checks.Network.Tests;

/// <summary>Names, greetings and UPnP, with devices and a router that live in memory.</summary>
public sealed class NamesAndUpnpTests
{
    private const string Range = "192.168.0.0/24";

    private static readonly NetworkCheckOptions Fast = new() { SettleDelay = TimeSpan.Zero };

    private static readonly Uri Description = new("http://192.168.0.1:5000/rootDesc.xml");

    private static readonly Uri Control = new("http://192.168.0.1:5000/ctl/IPConn");

    private static readonly int Tried = PortCatalog.For(industrial: false).Count;

    [Fact]
    public async Task Discovery_WhenDevicesSayWhoTheyAre_ShouldNameThemAndGiveTheModel()
    {
        var udp = new FakeUdp().Named("192.168.0.9", "Printer-Office.local").Upnp("192.168.0.1", Description);
        var router = new FakeRouter().Describe(Description, UpnpXml.Router(control: "/ctl/IPConn"));
        var checks = Create(new FakeProber().Open("192.168.0.1", 80).Open("192.168.0.9", 80), udp: udp, router: router);

        using var culture = new UiCulture("en-US");
        var findings = Executed(await checks[0].RunAsync(Context(), TestContext.Current.CancellationToken));

        Assert.Equal(["Device on the network: 192.168.0.1 (Home Router)", "Device on the network: 192.168.0.9 (Printer-Office)"], findings.Select(f => f.Title));
        Assert.StartsWith("Model: ACME AR-100, from its UPnP description. Hardware address", findings[0].Evidence, StringComparison.Ordinal);
        Assert.StartsWith("Hardware address", findings[1].Evidence, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Discovery_WhenADeviceHasBothNames_ShouldPreferItsHostName()
    {
        var udp = new FakeUdp().Named("192.168.0.1", "gateway.local").Upnp("192.168.0.1", Description);
        var router = new FakeRouter().Describe(Description, UpnpXml.Router(control: "/ctl/IPConn"));
        var checks = Create(new FakeProber().Open("192.168.0.1", 80), udp: udp, router: router);

        using var culture = new UiCulture("en-US");
        var findings = Executed(await checks[0].RunAsync(Context(), TestContext.Current.CancellationToken));

        Assert.Equal("Device on the network: 192.168.0.1 (gateway)", Assert.Single(findings).Title);
    }

    [Fact]
    public async Task Discovery_WhenADescriptionCannotBeRead_ShouldGoOnWithoutIt()
    {
        var huge = new Uri("http://192.168.0.1:5000/huge.xml");
        var failing = new Uri("http://192.168.0.9:5000/desc.xml");
        var udp = new FakeUdp().Upnp("192.168.0.1", Description, huge).Upnp("192.168.0.9", failing);
        var router = new FakeRouter().Describe(Description, UpnpXml.Router(control: "/ctl/IPConn"), HttpStatusCode.NotFound).Describe(huge, Oversized());
        router.Failing.Add(failing);
        var checks = Create(new FakeProber().Open("192.168.0.1", 80).Open("192.168.0.9", 80), udp: udp, router: router);

        using var culture = new UiCulture("en-US");
        var findings = Executed(await checks[0].RunAsync(Context(), TestContext.Current.CancellationToken));

        Assert.Equal(["Device on the network: 192.168.0.1", "Device on the network: 192.168.0.9"], findings.Select(f => f.Title));
        Assert.Equal(3, router.Sent.Count);
    }

    [Fact]
    public async Task Discovery_WhenADescriptionDoesNotAnswerInTime_ShouldGoOnWithoutIt()
    {
        var udp = new FakeUdp().Upnp("192.168.0.1", Description);
        var router = new FakeRouter { Delay = TimeSpan.FromSeconds(30) }.Describe(Description, UpnpXml.Router(control: "/ctl/IPConn"));
        var checks = Create(new FakeProber().Open("192.168.0.1", 80), udp: udp, router: router, options: Fast with { ReadTimeout = TimeSpan.FromMilliseconds(100) });

        using var culture = new UiCulture("en-US");
        var findings = Executed(await checks[0].RunAsync(Context(), TestContext.Current.CancellationToken));

        Assert.Equal("Device on the network: 192.168.0.1", Assert.Single(findings).Title);
    }

    [Fact]
    public async Task Discovery_WhenTheNamesTakeTooLong_ShouldSayHowManyDevicesWereNotAsked()
    {
        var neighbors = new FakeNeighbors(("192.168.0.1", "3c-22-fb-10-20-01"), ("192.168.0.2", "3c-22-fb-10-20-02"), ("192.168.0.3", "3c-22-fb-10-20-03"));
        var udp = new FakeUdp { Delay = TimeSpan.FromMilliseconds(40) };
        var options = Fast with { MaxConcurrentConnections = 1, PortScanBudget = TimeSpan.FromMilliseconds(50) };
        var checks = NetworkChecks.Create(neighbors, new FakeProber(), () => [], options, udp: udp);

        using var culture = new UiCulture("en-US");
        var findings = Executed(await checks[0].RunAsync(Context("192.168.0.0/29"), TestContext.Current.CancellationToken));

        var note = findings.Single(f => f.Title == "Names incomplete");
        Assert.Equal(("192.168.0.0/29", "2 devices were not asked for their name: the names stop being asked after 0 minutes, so that the run ends."), (note.Target, note.Evidence));
        var failed = Assert.IsType<CheckResult.Failed>(await checks[3].RunAsync(Context("192.168.0.0/29"), TestContext.Current.CancellationToken));
        Assert.StartsWith("No router offering port forwarding by UPnP was found, but not every device could be asked", failed.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OpenPorts_WhenServicesSayWhatTheyAre_ShouldShowItNextToThePort()
    {
        var prober = new FakeProber().Open("192.168.0.9", 22, 80, 9100);
        var reader = new FakeReader().Says("192.168.0.9", 22, "SSH-2.0-OpenSSH_9.6").Says("192.168.0.9", 80, "nginx");
        var udp = new FakeUdp().Named("192.168.0.9", "Printer");
        var checks = Create(prober, reader: reader, udp: udp);

        using var culture = new UiCulture("en-US");
        var finding = Assert.Single(Executed(await checks[1].RunAsync(Context(), TestContext.Current.CancellationToken)));

        Assert.Equal("Open ports on 192.168.0.9 (Printer)", finding.Title);
        Assert.Equal($"Of the {Tried} common ports tried, it accepts connections on: 22 (SSH: SSH-2.0-OpenSSH_9.6), 80 (HTTP: nginx), 9100 (JetDirect).", finding.Evidence);
        Assert.Equal([("192.168.0.9", 22, ServiceProbe.Greeting), ("192.168.0.9", 80, ServiceProbe.Http)], reader.Asked.Order());
    }

    [Fact]
    public async Task PortScan_WhenServicesSayWhatTheyAre_ShouldKeepProductAndVersionForTheVulnerabilities()
    {
        var reader = new FakeReader().Says("192.168.0.9", 21, "(vsFTPd 3.0.3)");
        var inspector = new NetworkInspector(new FakeNeighbors(), new FakeProber().Open("192.168.0.9", 80, 21), () => [], Fast, reader);
        Assert.True(Ipv4Range.TryParse(Range, out var range));

        var scan = await inspector.ScanPortsAsync(range, TestContext.Current.CancellationToken);

        var greeting = Assert.Single(Assert.Single(scan.Devices).Greetings);
        Assert.Equal((21, new Software("vsFTPd", "3.0.3")), (greeting.Port, Assert.Single(greeting.Software)));
    }

    [Fact]
    public async Task RiskyServices_WhenTheDeviceHasAName_ShouldNameItInTheTitle()
    {
        var checks = Create(new FakeProber().Open("192.168.0.2", 80, 23), udp: new FakeUdp().Named("192.168.0.2", "switch"));

        using var culture = new UiCulture("en-US");
        var finding = Assert.Single(Executed(await checks[2].RunAsync(Context(), TestContext.Current.CancellationToken)));

        Assert.Equal(("Telnet open on 192.168.0.2 (switch)", "192.168.0.2"), (finding.Title, finding.Target));
    }

    [Fact]
    public async Task Upnp_WhenTheRouterForwardsPorts_ShouldReportItAndEachPortWithItsSeverity()
    {
        var router = Router(
            "203.0.113.7",
            UpnpXml.Mapping(3389, "TCP", "192.168.0.20", 3389, description: "Remote desktop"),
            UpnpXml.Mapping(8080, "TCP", "192.168.0.9", 80),
            UpnpXml.Mapping(5000, "UDP", "192.168.0.9", 5000, enabled: "0"),
            UpnpXml.Mapping(4000, "TCP", "10.9.9.9", 4000));
        var checks = Create(new FakeProber().Open("192.168.0.1", 80), udp: new FakeUdp().Upnp("192.168.0.1", Description), router: router);

        using var culture = new UiCulture("en-US");
        var findings = Executed(await checks[3].RunAsync(Context(), TestContext.Current.CancellationToken));

        Assert.Equal(
            [
                ("192.168.0.1 (Home Router) opens ports on request (UPnP)", "192.168.0.1", Severity.Medium, Confidence.Certain),
                ("Port 3389/TCP forwarded to 192.168.0.20", "192.168.0.20", Severity.High, Confidence.Certain),
                ("Port 8080/TCP forwarded to 192.168.0.9", "192.168.0.9", Severity.Medium, Confidence.Certain),
                ("Port 5000/UDP forwarded to 192.168.0.9", "192.168.0.9", Severity.Info, Confidence.Certain),
                ("Port 4000/TCP forwarded to 10.9.9.9", "192.168.0.1", Severity.Medium, Confidence.Certain),
            ],
            findings.Select(f => (f.Title, f.Target, f.Severity, f.Confidence)));
        Assert.Equal($"It offers the UPnP service urn:schemas-upnp-org:service:WANIPConnection:1 at {Control}. It reports 203.0.113.7 as its address on the internet.", findings[0].Evidence);
        Assert.StartsWith("Any program on a device of the network, malware included", findings[0].Risk, StringComparison.Ordinal);
        Assert.StartsWith("Turn off UPnP in the settings of the router", findings[0].Fix, StringComparison.Ordinal);
        Assert.Equal("The router 192.168.0.1 forwards port 3389 (TCP) from any address on the internet to port 3389 of 192.168.0.20. The program that asked for it described it as \"Remote desktop\".", findings[1].Evidence);
        Assert.Equal("The router 192.168.0.1 forwards port 5000 (UDP) from any address on the internet to port 5000 of 192.168.0.9. The forwarding is disabled.", findings[3].Evidence);
        Assert.StartsWith("Whoever reaches the address of the router on the internet", findings[1].Risk, StringComparison.Ordinal);
        Assert.StartsWith("If the forwarding is not needed", findings[1].Fix, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Upnp_WhenAsked_ShouldSendOnlyTheReadOnlyQueriesToTheRouter()
    {
        var router = Router("203.0.113.7", UpnpXml.Mapping(8080, "TCP", "192.168.0.9", 80));
        var checks = Create(new FakeProber().Open("192.168.0.1", 80), udp: new FakeUdp().Upnp("192.168.0.1", Description), router: router);

        await checks[3].RunAsync(Context(), TestContext.Current.CancellationToken);

        var posts = router.Sent.Where(s => s.Method == HttpMethod.Post).ToArray();
        Assert.Equal(
            ["GetExternalIPAddress", "GetGenericPortMappingEntry", "GetGenericPortMappingEntry"],
            posts.Select(p => p.Action!.Split('#')[1].TrimEnd('"')));
        Assert.All(posts, p => Assert.Equal(Control, p.Uri));
        Assert.All(posts, p => Assert.StartsWith("\"urn:schemas-upnp-org:service:WANIPConnection:1#", p.Action, StringComparison.Ordinal));
        Assert.Contains("<NewPortMappingIndex>1</NewPortMappingIndex>", posts[2].Body, StringComparison.Ordinal);
        Assert.Equal(["GetExternalIPAddress", "GetGenericPortMappingEntry"], NetworkInspector.Actions);
    }

    [Fact]
    public async Task Upnp_WhenTheRouterIsBehindAnotherNetwork_ShouldLowerTheSeverity()
    {
        var router = Router("100.64.12.34", UpnpXml.Mapping(3389, "TCP", "192.168.0.20", 3389));
        var checks = Create(new FakeProber().Open("192.168.0.1", 80), udp: new FakeUdp().Upnp("192.168.0.1", Description), router: router);

        using var culture = new UiCulture("en-US");
        var findings = Executed(await checks[3].RunAsync(Context(), TestContext.Current.CancellationToken));

        Assert.Equal([Severity.Low, Severity.Low], findings.Select(f => f.Severity));
        Assert.EndsWith("It reports 100.64.12.34 as its address on the internet, which is not public: the router is itself behind another one (for example the provider's), so what it forwards may not be reachable from the internet.", findings[0].Evidence, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Upnp_WhenTheRouterDoesNotAnswerTheQueries_ShouldStillReportTheServiceAsProbable()
    {
        var router = Router(null);
        router.Mute = true;
        var checks = Create(new FakeProber().Open("192.168.0.1", 80), udp: new FakeUdp().Upnp("192.168.0.1", Description), router: router);

        using var culture = new UiCulture("en-US");
        var finding = Assert.Single(Executed(await checks[3].RunAsync(Context(), TestContext.Current.CancellationToken)));

        Assert.Equal((Severity.Medium, Confidence.Probable), (finding.Severity, finding.Confidence));
        Assert.EndsWith("It did not answer the read-only queries, so its forwarded ports are unknown.", finding.Evidence, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Upnp_WhenTheRouterAnswersWithoutItsAddress_ShouldSayOnlyWhatItOffers()
    {
        var checks = Create(new FakeProber().Open("192.168.0.1", 80), udp: new FakeUdp().Upnp("192.168.0.1", Description), router: Router(null));

        using var culture = new UiCulture("en-US");
        var finding = Assert.Single(Executed(await checks[3].RunAsync(Context(), TestContext.Current.CancellationToken)));

        Assert.Equal(($"It offers the UPnP service urn:schemas-upnp-org:service:WANIPConnection:1 at {Control}.", Severity.Medium), (finding.Evidence, finding.Severity));
    }

    [Fact]
    public async Task Upnp_WhenTheRouterForwardsManyPorts_ShouldReadTheFirst32AndSaySo()
    {
        var router = Router("203.0.113.7", [.. Enumerable.Range(1000, 40).Select(p => UpnpXml.Mapping(p, "TCP", "192.168.0.9", p))]);
        var checks = Create(new FakeProber().Open("192.168.0.1", 80), udp: new FakeUdp().Upnp("192.168.0.1", Description), router: router);

        using var culture = new UiCulture("en-US");
        var findings = Executed(await checks[3].RunAsync(Context(), TestContext.Current.CancellationToken));

        Assert.Equal(1 + NetworkInspector.MaxMappings, findings.Count);
        Assert.EndsWith("Only the first 32 forwarded ports were read.", findings[0].Evidence, StringComparison.Ordinal);
        Assert.Equal(1 + NetworkInspector.MaxMappings, router.Sent.Count(s => s.Method == HttpMethod.Post));
    }

    [Fact]
    public async Task Upnp_WhenAnEntryCannotBeRead_ShouldStopThere()
    {
        var router = Router("203.0.113.7", UpnpXml.Mapping(8080, "TCP", "192.168.0.9", 80), "<NewExternalPort>x</NewExternalPort>", UpnpXml.Mapping(9090, "TCP", "192.168.0.9", 90));
        var checks = Create(new FakeProber().Open("192.168.0.1", 80), udp: new FakeUdp().Upnp("192.168.0.1", Description), router: router);

        var findings = Executed(await checks[3].RunAsync(Context(), TestContext.Current.CancellationToken));

        Assert.Equal(2, findings.Count);
    }

    [Fact]
    public async Task Upnp_WhenNoDeviceOffersIt_ShouldPass()
    {
        var checks = Create(new FakeProber().Open("192.168.0.1", 80), udp: new FakeUdp().Named("192.168.0.1", "router"));

        Assert.Empty(Executed(await checks[3].RunAsync(Context(), TestContext.Current.CancellationToken)));
        Assert.Equal(("NET-UPNP-001", CheckArea.Network, TargetKind.Network, ScopeRequirement.ActiveOwnedOnly, false), (checks[3].Id, checks[3].Area, checks[3].AppliesTo, checks[3].Scope, checks[3].IsInventory));
        using var culture = new UiCulture("it-IT");
        Assert.Equal("Inoltro delle porte via UPnP", checks[3].Title);
    }

    [Fact]
    public async Task Upnp_WhenTheDevicesCouldNotBeFound_ShouldFail()
    {
        var checks = NetworkChecks.Create(new FakeNeighbors(), new FakeProber { Default = TcpProbeResult.Blocked }, () => [], Fast);

        using var culture = new UiCulture("en-US");
        var failed = Assert.IsType<CheckResult.Failed>(await checks[3].RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken));

        Assert.StartsWith("The devices could not be found, so no router was asked: None of the 2 connection attempts", failed.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Upnp_WhenTheListOfDevicesIsPartial_ShouldNotPassButReportARouterItFound()
    {
        var prober = new FakeProber().Open("192.168.0.1", 80);
        prober.PortAnswers[(IPAddress.Parse("192.168.0.2"), 80)] = TcpProbeResult.Blocked;

        using var culture = new UiCulture("en-US");
        var nothing = NetworkChecks.Create(new FakeNeighbors(), prober, () => [], Fast);
        var failed = Assert.IsType<CheckResult.Failed>(await nothing[3].RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken));
        Assert.EndsWith("The list of devices is incomplete (see the check of the devices): the devices it misses were not tried.", failed.Error, StringComparison.Ordinal);

        var found = Create(prober, udp: new FakeUdp().Upnp("192.168.0.1", Description), router: Router("203.0.113.7"));
        var findings = Executed(await found[3].RunAsync(Context("192.168.0.0/30"), TestContext.Current.CancellationToken));
        Assert.Equal([("UPnP check incomplete", "192.168.0.0/30"), ("192.168.0.1 (Home Router) opens ports on request (UPnP)", "192.168.0.1")], findings.Select(f => (f.Title, f.Target)));
    }

    [Fact]
    public async Task Upnp_WhenTheTargetIsNotANetwork_ShouldFail()
    {
        var checks = Create(new FakeProber());

        Assert.IsType<CheckResult.Failed>(await checks[3].RunAsync(Context("example.com", TargetKind.Domain), TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentNullException>(() => checks[3].RunAsync(null!, TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task AllChecks_WhenDevicesPointElsewhere_ShouldContactOnlyAddressesOfTheRange()
    {
        var outside = new Uri("http://10.0.0.1:5000/rootDesc.xml");
        var named = new Uri("http://router.lan:5000/rootDesc.xml");
        var udp = new FakeUdp().Upnp("192.168.0.1", Description, outside, named);
        var router = new FakeRouter().Describe(Description, UpnpXml.Router(control: "http://10.0.0.1/ctl")).Describe(outside, UpnpXml.Router(control: "/ctl"));
        var checks = Create(new FakeProber().Open("192.168.0.1", 80, 23), reader: new FakeReader(), udp: udp, router: router, own: "192.168.0.14");

        foreach (var check in checks)
        {
            await check.RunAsync(Context("192.168.0.0/28"), TestContext.Current.CancellationToken);
        }

        Assert.True(Ipv4Range.TryParse("192.168.0.0/28", out var range));
        Assert.All(udp.Sent, s => Assert.True(range.Contains(s.Address) && s.Port is DeviceNames.MdnsPort or DeviceNames.SsdpPort, s.ToString()));
        Assert.DoesNotContain(udp.Sent, s => s.Address.Equals(IPAddress.Parse("192.168.0.14")));
        Assert.Equal([Description], router.Sent.Select(s => s.Uri));
    }

    [Fact]
    public async Task Upnp_WhenAGatewayPointsOutsideTheRange_ShouldNotAskIt()
    {
        var outside = new Uri("http://10.0.0.1/ctl");
        var router = new FakeRouter { Control = outside, External = "203.0.113.7" };
        var inspector = new NetworkInspector(new FakeNeighbors(), new FakeProber(), () => [], Fast, http: router);
        Assert.True(Ipv4Range.TryParse(Range, out var range));

        var state = await inspector.ReadGatewayAsync(new UpnpGateway(outside, "urn:schemas-upnp-org:service:WANIPConnection:1"), range, TestContext.Current.CancellationToken);

        Assert.Equal((false, null, 0), (state.Answered, state.ExternalAddress, state.Mappings.Count));
        Assert.Empty(router.Sent);
        await Assert.ThrowsAsync<ArgumentNullException>(() => inspector.ReadGatewayAsync(null!, range, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Timeouts_WhenAsked_ShouldCoverTheNamesAndTheQueriesToTheRouters()
    {
        var checks = NetworkChecks.Create(new FakeNeighbors(), new FakeProber(), () => [], new NetworkCheckOptions());

        // 2 minutes for the sweep, 10 of budget, 2 x 1 s of mDNS and SSDP, 2 x 2 s of descriptions.
        var names = TimeSpan.FromMinutes(12) + TimeSpan.FromSeconds(6);
        Assert.Equal(names, checks[0].Timeout);
        Assert.Equal(names + TimeSpan.FromSeconds(2 * 33), checks[3].Timeout);
    }

    [Fact]
    public void Timeout_OfThePortChecks_ShouldAlsoCoverTheGreetings()
    {
        var checks = NetworkChecks.Create(new FakeNeighbors(), new FakeProber(), () => [], new NetworkCheckOptions());
        var asked = PortCatalog.For(false).Count(p => PortCatalog.ProbeOf(p.Number) != ServiceProbe.None);

        // The sweep, the budget, 94 ports / 8 at a time x 500 ms, then the ports asked / 8 x 2 s.
        var expected = TimeSpan.FromMinutes(12) + TimeSpan.FromMilliseconds(500 * 12) + TimeSpan.FromSeconds(2 * Math.Ceiling(asked / 8.0));
        Assert.Equal((expected, expected), (checks[1].Timeout, checks[2].Timeout));
        Assert.Equal(25, asked);
    }

    [Fact]
    public void Timeout_WhenTheNamesTakeLongerThanThePorts_ShouldBeTheirs()
    {
        var options = new NetworkCheckOptions { ConnectTimeout = TimeSpan.FromMilliseconds(1), ReadTimeout = TimeSpan.FromMilliseconds(1), AnswerWait = TimeSpan.FromSeconds(10), MaxConnectionsPerDevice = 64 };
        var checks = NetworkChecks.Create(new FakeNeighbors(), new FakeProber(), () => [], options);

        Assert.Equal(checks[0].Timeout, checks[1].Timeout);
    }

    [Theory]
    [InlineData(21, ServiceProbe.Greeting)]
    [InlineData(22, ServiceProbe.Greeting)]
    [InlineData(2222, ServiceProbe.Greeting)]
    [InlineData(23, ServiceProbe.Greeting)]
    [InlineData(587, ServiceProbe.Greeting)]
    [InlineData(110, ServiceProbe.Greeting)]
    [InlineData(143, ServiceProbe.Greeting)]
    [InlineData(80, ServiceProbe.Http)]
    [InlineData(8080, ServiceProbe.Http)]
    [InlineData(5000, ServiceProbe.Http)]
    [InlineData(49152, ServiceProbe.Http)]
    [InlineData(443, ServiceProbe.None)]
    [InlineData(445, ServiceProbe.None)]
    [InlineData(12345, ServiceProbe.None)]
    public void ProbeOf_WhenAPortIsOpen_ShouldAskOnlyTheServicesThatSayWhatTheyAre(int port, ServiceProbe expected) =>
        Assert.Equal(expected, PortCatalog.ProbeOf(port));

    /// <summary>
    /// A description of more than 64 KB but fewer than 64 K characters, whose first 64 KB are still
    /// a whole document: only the limit on what is read can refuse it.
    /// </summary>
    private static string Oversized() =>
        UpnpXml.Router(control: "/ctl/IPConn").Replace("<root", "<!--" + new string('é', 20_000) + "--><root", StringComparison.Ordinal) + new string(' ', 30_000);

    private static FakeRouter Router(string? external, params string[] mappings) =>
        new FakeRouter { Control = Control, External = external, Mappings = [.. mappings] }.Describe(Description, UpnpXml.Router(control: "/ctl/IPConn"));

    private static IReadOnlyList<ICheck> Create(FakeProber prober, FakeReader? reader = null, FakeUdp? udp = null, FakeRouter? router = null, NetworkCheckOptions? options = null, string? own = null) =>
        NetworkChecks.Create(new FakeNeighbors(), prober, () => own is null ? [] : [IPAddress.Parse(own)], options ?? Fast, reader: reader, udp: udp, http: router ?? new FakeRouter());

    private static IReadOnlyList<Finding> Executed(CheckResult result) => Assert.IsType<CheckResult.Executed>(result).Findings;

    private static CheckContext Context(string value = Range, TargetKind kind = TargetKind.Network)
    {
        var target = new Target(kind, value);
        return new(target, Profile.Individual(), new ScopeDeclaration("Mario Rossi", OperatorRole.Owner, [target], new DateTimeOffset(2026, 12, 11, 10, 0, 0, TimeSpan.FromHours(1))));
    }
}

/// <summary>Answers mDNS and SSDP from memory, and remembers where every question went.</summary>
internal sealed class FakeUdp : IUdpExchange
{
    private readonly Dictionary<(string Address, int Port), byte[][]> answers = [];

    public ConcurrentQueue<IPEndPoint> Sent { get; } = new();

    /// <summary>Waited before answering, without listening to cancellation: a device does not answer faster when nobody waits.</summary>
    public TimeSpan Delay { get; init; }

    public FakeUdp Named(string address, string name)
    {
        answers[(address, DeviceNames.MdnsPort)] = [DeviceNamesTests.Answer(DeviceNames.ReverseName(IPAddress.Parse(address)), name)];
        return this;
    }

    public FakeUdp Upnp(string address, params Uri[] locations)
    {
        answers[(address, DeviceNames.SsdpPort)] = [.. locations.Select(l => Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: {l}\r\n\r\n"))];
        return this;
    }

    public async Task<IReadOnlyList<byte[]>> ExchangeAsync(IPEndPoint target, byte[] request, TimeSpan wait, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Sent.Enqueue(target);
        if (Delay > TimeSpan.Zero)
        {
            await Task.Delay(Delay, CancellationToken.None);
        }

        return answers.TryGetValue((target.Address.ToString(), target.Port), out var found) ? found : [];
    }
}

/// <summary>What the services say, from memory.</summary>
internal sealed class FakeReader : IServiceReader
{
    private readonly Dictionary<(string Address, int Port), string> texts = [];

    public ConcurrentBag<(string Address, int Port, ServiceProbe Probe)> Asked { get; } = [];

    public FakeReader Says(string address, int port, string text)
    {
        texts[(address, port)] = text;
        return this;
    }

    public Task<string?> ReadAsync(IPAddress address, int port, ServiceProbe probe, TimeSpan timeout, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Asked.Add((address.ToString(), port, probe));
        return Task.FromResult(texts.GetValueOrDefault((address.ToString(), port)));
    }
}

/// <summary>A UPnP router in memory: its descriptions, and the answers to the read-only queries.</summary>
internal sealed partial class FakeRouter : HttpMessageHandler
{
    private readonly Dictionary<Uri, (string Body, HttpStatusCode Status)> documents = [];

    public ConcurrentQueue<(HttpMethod Method, Uri Uri, string? Action, string Body)> Sent { get; } = new();

    public HashSet<Uri> Failing { get; } = [];

    public Uri? Control { get; init; }

    public string? External { get; init; }

    public IReadOnlyList<string> Mappings { get; init; } = [];

    public bool Mute { get; set; }

    public TimeSpan Delay { get; init; }

    public FakeRouter Describe(Uri location, string body, HttpStatusCode status = HttpStatusCode.OK)
    {
        documents[location] = (body, status);
        return this;
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? string.Empty : await request.Content.ReadAsStringAsync(cancellationToken);
        var action = request.Headers.TryGetValues("SOAPAction", out var values) ? values.Single() : null;
        Sent.Enqueue((request.Method, request.RequestUri!, action, body));
        if (Delay > TimeSpan.Zero)
        {
            await Task.Delay(Delay, cancellationToken);
        }

        if (Failing.Contains(request.RequestUri!))
        {
            throw new HttpRequestException("connection reset");
        }

        if (request.Method == HttpMethod.Get && documents.TryGetValue(request.RequestUri!, out var document))
        {
            return new HttpResponseMessage(document.Status) { Content = new StringContent(document.Body) };
        }

        if (request.Method != HttpMethod.Post || request.RequestUri != Control || Mute)
        {
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        }

        if (action!.EndsWith("#GetExternalIPAddress\"", StringComparison.Ordinal))
        {
            return Ok(UpnpXml.Envelope($"<NewExternalIPAddress>{External}</NewExternalIPAddress>"));
        }

        var index = int.Parse(Index().Match(body).Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        return index < Mappings.Count ? Ok(UpnpXml.Envelope(Mappings[index])) : new HttpResponseMessage(HttpStatusCode.InternalServerError) { Content = new StringContent("<errorCode>713</errorCode>") };
    }

    private static HttpResponseMessage Ok(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body) };

    [GeneratedRegex("<NewPortMappingIndex>(\\d+)</NewPortMappingIndex>")]
    private static partial Regex Index();
}
