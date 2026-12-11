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
using System.Net.Sockets;
using System.Text;

namespace ScudoDigitale.Checks.Network.Tests;

/// <summary>The messages of mDNS, SSDP and UPnP: from memory, and on this computer's loopback address only.</summary>
public sealed class DeviceNamesTests
{
    private static readonly IPAddress Printer = IPAddress.Parse("192.168.0.9");

    private static readonly IPAddress Router = IPAddress.Parse("192.168.0.1");

    [Fact]
    public void ReverseQuery_WhenBuilt_ShouldAskThePtrOfTheReverseNameWithAUnicastAnswer()
    {
        byte[] expected = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, .. Labels("9.0.168.192.in-addr.arpa"), 0, 0, 12, 0x80, 1];

        Assert.Equal(expected, DeviceNames.ReverseQuery(Printer));
    }

    [Fact]
    public void ReverseAnswer_WhenTheDeviceNamesItself_ShouldGiveTheNameWithoutLocal()
    {
        Assert.Equal("Printer-Office", DeviceNames.ReverseAnswer(Answer("9.0.168.192.in-addr.arpa", "Printer-Office.local"), Printer));
        Assert.Equal("nas", DeviceNames.ReverseAnswer(Answer("9.0.168.192.IN-ADDR.ARPA", "nas"), Printer));
    }

    [Fact]
    public void ReverseAnswer_WhenTheNameIsCompressed_ShouldFollowThePointers()
    {
        // The question holds "Office-Mac.local"; the answer points to it (RFC 1035, 4.1.4).
        byte[] message =
        [
            0, 0, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0,
            .. Labels("Office-Mac.local"), 0, 0, 1, 0, 1,
            .. Labels("9.0.168.192.in-addr.arpa"), 0, 0, 12, 0x80, 1, 0, 0, 0, 120, 0, 2, 0xC0, 12,
        ];

        Assert.Equal("Office-Mac", DeviceNames.ReverseAnswer(message, Printer));
    }

    [Fact]
    public void ReverseAnswer_WhenTheMessageIsAQuestion_ShouldBeIgnored()
    {
        var question = Answer("9.0.168.192.in-addr.arpa", "spoofed.local");
        question[2] = 0;

        Assert.Null(DeviceNames.ReverseAnswer(question, Printer));
    }

    [Fact]
    public void ReverseAnswer_WhenTheAnswerIsAboutSomethingElse_ShouldBeIgnored()
    {
        Assert.Null(DeviceNames.ReverseAnswer(Answer("10.0.168.192.in-addr.arpa", "other.local"), Printer));
        Assert.Null(DeviceNames.ReverseAnswer(Answer("9.0.168.192.in-addr.arpa", "x.local", type: 1), Printer));
    }

    [Theory]
    [InlineData(new byte[] { 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 })]
    [InlineData(new byte[] { 0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12 })]
    [InlineData(new byte[] { 0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 9, 1, 2 })]
    [InlineData(new byte[] { 0, 0, 0x84 })]
    public void ReverseAnswer_WhenTheMessageIsNotAProperAnswer_ShouldBeIgnored(byte[] message) =>
        Assert.Null(DeviceNames.ReverseAnswer(message, Printer));

    [Fact]
    public void ReverseAnswer_WhenTheNameIsEmptyOrTooLong_ShouldCleanIt()
    {
        Assert.Null(DeviceNames.ReverseAnswer(Answer("9.0.168.192.in-addr.arpa", "\u0001.local"), Printer));
        Assert.Equal(new string('a', 63), DeviceNames.ReverseAnswer(Answer("9.0.168.192.in-addr.arpa", new string('a', 63) + "." + new string('b', 20)), Printer)![..63]);
        Assert.Equal(63, DeviceNames.ReverseAnswer(Answer("9.0.168.192.in-addr.arpa", new string('a', 63) + "." + new string('b', 20)), Printer)!.Length);
    }

    [Fact]
    public void Search_WhenBuilt_ShouldAskTheDeviceItselfForItsRootDevice() =>
        Assert.Equal("M-SEARCH * HTTP/1.1\r\nHOST: 192.168.0.9:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n", Encoding.ASCII.GetString(DeviceNames.Search(Printer)));

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLocation:  http://192.168.0.1:49152/desc.xml \r\n\r\n", "http://192.168.0.1:49152/desc.xml")]
    [InlineData("HTTP/1.1 200 OK\r\nLOCATION: http://router.lan/desc.xml\r\n\r\n", "http://router.lan/desc.xml")]
    [InlineData("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n", null)]
    [InlineData("NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.0.1/desc.xml\r\n\r\n", null)]
    public void Location_WhenAnSsdpAnswerArrives_ShouldGiveItsLocationHeader(string answer, string? expected) =>
        Assert.Equal(expected, DeviceNames.Location(Encoding.ASCII.GetBytes(answer)));

    [Theory]
    [InlineData("http://192.168.0.1:49152/desc.xml", "http://192.168.0.1:49152/desc.xml")]
    [InlineData("http://192.168.0.2/desc.xml", null)]
    [InlineData("http://192.168.0.14:8080/x", null)]
    [InlineData("http://10.0.0.1/desc.xml", null)]
    [InlineData("http://192.168.0.1@10.0.0.1/desc.xml", null)]
    [InlineData("http://router.lan/desc.xml", null)]
    [InlineData("https://192.168.0.1/desc.xml", null)]
    [InlineData("not an address", null)]
    public void OnDevice_WhenADevicePointsSomewhere_ShouldAcceptOnlyAnHttpAddressOfItself(string text, string? expected) =>
        Assert.Equal(expected, DeviceNames.OnDevice(text, null, Router)?.ToString());

    [Fact]
    public void Description_WhenARouterDescribesItself_ShouldGiveNameModelAndItsPortForwardingServices()
    {
        var details = DeviceNames.Description(UpnpXml.Router(control: "/ctl/IPConn", ppp: "http://192.168.0.1:5000/ctl/PPP"), new Uri("http://192.168.0.1:5000/rootDesc.xml"), Router)!;

        Assert.Equal(("Home Router", "ACME AR-100"), (details.Name, details.Model));
        Assert.Equal(
            [
                new UpnpGateway(new Uri("http://192.168.0.1:5000/ctl/IPConn"), "urn:schemas-upnp-org:service:WANIPConnection:1"),
                new UpnpGateway(new Uri("http://192.168.0.1:5000/ctl/PPP"), "urn:schemas-upnp-org:service:WANPPPConnection:1"),
            ],
            details.Gateways);
    }

    [Fact]
    public void Description_WhenNamesAreAccentedOrAddressesLong_ShouldKeepThemWhole()
    {
        var control = "/ctl/" + new string('x', 150);
        var xml = UpnpXml.Router(control: control).Replace("Home Router", "Stampante dell’Ufficio \u202Eevil", StringComparison.Ordinal);

        var details = DeviceNames.Description(xml, new Uri("http://192.168.0.1:5000/rootDesc.xml"), Router)!;

        Assert.Equal("Stampante dell’Ufficio evil", details.Name);
        Assert.Equal(new Uri("http://192.168.0.1:5000" + control), Assert.Single(details.Gateways).Control);
    }

    [Fact]
    public void Description_WhenItHasAUrlBase_ShouldResolveRelativeAddressesFromIt()
    {
        var details = DeviceNames.Description(UpnpXml.Router(control: "ctl", urlBase: "http://192.168.0.1:8000/upnp/"), new Uri("http://192.168.0.1:5000/rootDesc.xml"), Router)!;

        Assert.Equal(new Uri("http://192.168.0.1:8000/upnp/ctl"), Assert.Single(details.Gateways).Control);
    }

    [Theory]
    [InlineData("http://10.0.0.1/ctl")]
    [InlineData("http://192.168.0.2/ctl")]
    [InlineData("http://router.lan/ctl")]
    [InlineData("https://192.168.0.1/ctl")]
    public void Description_WhenAServiceIsOutsideTheRange_ShouldLeaveItOut(string control) =>
        Assert.Empty(DeviceNames.Description(UpnpXml.Router(control: control), new Uri("http://192.168.0.1:5000/rootDesc.xml"), Router)!.Gateways);

    [Theory]
    [InlineData("ACME", "ACME AR-100", "ACME AR-100")]
    [InlineData("ACME", "AR-100", "ACME AR-100")]
    [InlineData("ACME", null, "ACME")]
    [InlineData(null, "AR-100", "AR-100")]
    [InlineData(null, null, null)]
    public void Description_WhenMakerAndModelAreGiven_ShouldNameEachOnce(string? maker, string? model, string? expected) =>
        Assert.Equal(expected, DeviceNames.Description(UpnpXml.Device("urn:schemas-upnp-org:device:MediaServer:1", "Media", maker, model), new Uri("http://192.168.0.9/d.xml"), Printer)!.Model);

    [Fact]
    public void Description_WhenItIsTheWpsServiceOfAWiFiRouter_ShouldNotTakeItsGenericNameAsTheName()
    {
        var details = DeviceNames.Description(UpnpXml.Device("urn:schemas-wifialliance-org:device:WFADevice:1", "WPS Access Point", "SERCOMM", "VD5244BV2"), new Uri("http://192.168.0.1:49152/wps_device.xml"), Router)!;

        Assert.Equal((null, "SERCOMM VD5244BV2"), (details.Name, details.Model));
    }

    [Theory]
    [InlineData("not xml")]
    [InlineData("<root><specVersion/></root>")]
    [InlineData("<!DOCTYPE root [<!ENTITY x \"y\">]><root><device><friendlyName>&x;</friendlyName></device></root>")]
    public void Description_WhenTheTextIsNotADescription_ShouldBeIgnored(string xml) =>
        Assert.Null(DeviceNames.Description(xml, new Uri("http://192.168.0.1/d.xml"), Router));

    [Fact]
    public void Description_WhenTheDocumentIsHuge_ShouldBeRefused() =>
        Assert.Null(DeviceNames.Description($"<root><device><friendlyName>{new string('a', DeviceNames.MaxDocumentBytes)}</friendlyName></device></root>", new Uri("http://192.168.0.1/d.xml"), Router));

    [Fact]
    public void ExternalAddress_WhenTheRouterAnswers_ShouldReadIt()
    {
        Assert.Equal(IPAddress.Parse("203.0.113.7"), UpnpAnswers.ExternalAddress(UpnpXml.Envelope("<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>")));
        Assert.Null(UpnpAnswers.ExternalAddress(UpnpXml.Envelope("<NewExternalIPAddress></NewExternalIPAddress>")));
        Assert.Null(UpnpAnswers.ExternalAddress(UpnpXml.Envelope("<NewExternalIPAddress>2001:db8::1</NewExternalIPAddress>")));
        Assert.Null(UpnpAnswers.ExternalAddress("no xml"));
    }

    [Fact]
    public void Mapping_WhenTheRouterDescribesAForwardedPort_ShouldReadEveryField()
    {
        var mapping = UpnpAnswers.Mapping(UpnpXml.Envelope(UpnpXml.Mapping(3389, "tcp", "192.168.0.20", 3389, enabled: "1", description: "Remote desktop", remote: "198.51.100.4")));

        Assert.Equal(new PortMapping("TCP", 3389, "198.51.100.4", IPAddress.Parse("192.168.0.20"), 3389, true, "Remote desktop"), mapping);
        Assert.False(UpnpAnswers.Mapping(UpnpXml.Envelope(UpnpXml.Mapping(80, "UDP", "192.168.0.20", 8080, enabled: "0")))!.Enabled);
        Assert.False(UpnpAnswers.Mapping(UpnpXml.Envelope(UpnpXml.Mapping(80, "UDP", "192.168.0.20", 8080, enabled: "false")))!.Enabled);
    }

    [Theory]
    [InlineData(0, "TCP", "192.168.0.20", 80)]
    [InlineData(80, "TCP", "192.168.0.20", 70000)]
    [InlineData(80, "SCTP", "192.168.0.20", 80)]
    [InlineData(80, "TCP", "router", 80)]
    public void Mapping_WhenAFieldIsMissingOrWrong_ShouldBeIgnored(int external, string protocol, string client, int internalPort) =>
        Assert.Null(UpnpAnswers.Mapping(UpnpXml.Envelope(UpnpXml.Mapping(external, protocol, client, internalPort))));

    [Fact]
    public void Mapping_WhenTheAnswerIsNotXml_ShouldBeIgnored() =>
        Assert.Null(UpnpAnswers.Mapping("<s:Envelope"));

    [Theory]
    [InlineData("203.0.113.7", true)]
    [InlineData("8.8.8.8", true)]
    [InlineData("10.1.2.3", false)]
    [InlineData("172.16.0.1", false)]
    [InlineData("172.32.0.1", true)]
    [InlineData("192.168.1.1", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("100.127.255.254", false)]
    [InlineData("100.128.0.1", true)]
    [InlineData("127.0.0.1", false)]
    [InlineData("169.254.1.1", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("224.0.0.1", false)]
    [InlineData("240.0.0.1", false)]
    [InlineData("255.255.255.255", false)]
    [InlineData("223.255.255.254", true)]
    public void IsPublic_WhenTheRouterReportsAnAddress_ShouldTellWhetherTheInternetReachesIt(string address, bool expected) =>
        Assert.Equal(expected, UpnpAnswers.IsPublic(IPAddress.Parse(address)));

    [Fact]
    public async Task ExchangeAsync_WhenTheDeviceAnswers_ShouldKeepOnlyWhatComesFromItsAddress()
    {
        using var device = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));

        // macOS has only 127.0.0.1 on its loopback: there, the answer from another address is tried on Windows and Linux only.
        using var other = OtherLoopback();
        var target = (IPEndPoint)device.Client.LocalEndPoint!;
        var answering = Task.Run(async () =>
        {
            var question = await device.ReceiveAsync(TestContext.Current.CancellationToken);
            if (other is not null)
            {
                await other.SendAsync("from elsewhere"u8.ToArray(), question.RemoteEndPoint, TestContext.Current.CancellationToken);
            }

            await device.SendAsync(question.Buffer.Concat("!"u8.ToArray()).ToArray(), question.RemoteEndPoint, TestContext.Current.CancellationToken);
            await device.SendAsync("again"u8.ToArray(), question.RemoteEndPoint, TestContext.Current.CancellationToken);
        }, TestContext.Current.CancellationToken);

        var answers = await new UdpExchange().ExchangeAsync(target, "hello"u8.ToArray(), TimeSpan.FromMilliseconds(500), TestContext.Current.CancellationToken);
        await answering;

        Assert.Equal(["hello!", "again"], answers.Answers.Select(a => Encoding.ASCII.GetString(a)));
        Assert.False(answers.Blocked);
    }

    /// <summary>A socket on 127.0.0.2, or none where the system has no such address.</summary>
    private static UdpClient? OtherLoopback()
    {
        try
        {
            return new UdpClient(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0));
        }
        catch (SocketException)
        {
            return null;
        }
    }

    [Fact]
    public async Task ExchangeAsync_WhenTheDeviceSendsTooMuch_ShouldKeepAtMostSixteenAnswers()
    {
        using var device = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var answering = Task.Run(async () =>
        {
            var question = await device.ReceiveAsync(TestContext.Current.CancellationToken);
            for (var i = 0; i < 20; i++)
            {
                await device.SendAsync(new[] { (byte)i }, question.RemoteEndPoint, TestContext.Current.CancellationToken);
            }
        }, TestContext.Current.CancellationToken);

        var answers = await new UdpExchange().ExchangeAsync((IPEndPoint)device.Client.LocalEndPoint!, [1], TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        await answering;

        Assert.Equal(UdpExchange.MaxAnswers, answers.Answers.Count);
    }

    [Fact]
    public async Task ExchangeAsync_WhenNothingListens_ShouldGiveNoAnswer()
    {
        int port;
        using (var closed = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
        {
            port = ((IPEndPoint)closed.Client.LocalEndPoint!).Port;
        }

        var answers = await new UdpExchange().ExchangeAsync(new IPEndPoint(IPAddress.Loopback, port), [1], TimeSpan.FromMilliseconds(300), TestContext.Current.CancellationToken);

        Assert.Equal((0, false), (answers.Answers.Count, answers.Blocked));
    }

    [Theory]
    [InlineData(SocketError.AccessDenied, true)]
    [InlineData(SocketError.NetworkUnreachable, true)]
    [InlineData(SocketError.ConnectionReset, false)]
    public async Task ExchangeAsync_WhenTheQuestionCannotLeave_ShouldSayItWasStoppedHere(SocketError error, bool blocked)
    {
        var exchange = new UdpExchange((_, _, _, _) => throw new SocketException((int)error));

        var answers = await exchange.ExchangeAsync(new IPEndPoint(IPAddress.Loopback, 9), [1], TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken);

        Assert.Equal((0, blocked), (answers.Answers.Count, answers.Blocked));
    }

    [Fact]
    public async Task ExchangeAsync_WhenCancelled_ShouldThrow()
    {
        using var device = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new UdpExchange().ExchangeAsync((IPEndPoint)device.Client.LocalEndPoint!, [1], TimeSpan.FromSeconds(10), stop.Token));
        await Assert.ThrowsAsync<ArgumentNullException>(() => new UdpExchange().ExchangeAsync(null!, [1], TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentNullException>(() => new UdpExchange().ExchangeAsync((IPEndPoint)device.Client.LocalEndPoint!, null!, TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken));
    }

    /// <summary>An mDNS answer: one PTR record from <paramref name="owner"/> to <paramref name="target"/>.</summary>
    internal static byte[] Answer(string owner, string target, ushort type = 12)
    {
        var data = Labels(target).Append((byte)0).ToArray();
        return [0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, .. Labels(owner), 0, 0, (byte)type, 0x80, 1, 0, 0, 0, 120, 0, (byte)data.Length, .. data];
    }

    private static IEnumerable<byte> Labels(string name) =>
        name.Split('.').SelectMany(l => new[] { (byte)Encoding.UTF8.GetByteCount(l) }.Concat(Encoding.UTF8.GetBytes(l)));
}

/// <summary>UPnP documents as routers send them.</summary>
internal static class UpnpXml
{
    public static string Router(string control, string? ppp = null, string? urlBase = null) =>
        $"""
        <?xml version="1.0"?>
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          {(urlBase is null ? string.Empty : $"<URLBase>{urlBase}</URLBase>")}
          <device>
            <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
            <friendlyName>Home Router</friendlyName>
            <manufacturer>ACME</manufacturer>
            <modelName>AR-100</modelName>
            <deviceList><device>
              <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
              <serviceList><service>
                <serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
                <controlURL>/ctl/CmnIfCfg</controlURL>
              </service></serviceList>
              <deviceList><device>
                <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
                <serviceList>
                  <service>
                    <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
                    <controlURL>{control}</controlURL>
                  </service>
                  {(ppp is null ? string.Empty : $"<service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>{ppp}</controlURL></service>")}
                </serviceList>
              </device></deviceList>
            </device></deviceList>
          </device>
        </root>
        """;

    public static string Device(string type, string name, string? maker, string? model) =>
        $"<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device><deviceType>{type}</deviceType><friendlyName>{name}</friendlyName>{(maker is null ? string.Empty : $"<manufacturer>{maker}</manufacturer>")}{(model is null ? string.Empty : $"<modelName>{model}</modelName>")}</device></root>";

    public static string Envelope(string fields) =>
        $"<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:Response xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">{fields}</u:Response></s:Body></s:Envelope>";

    public static string Mapping(int external, string protocol, string client, int internalPort, string enabled = "1", string? description = null, string? remote = null) =>
        $"<NewRemoteHost>{remote}</NewRemoteHost><NewExternalPort>{external}</NewExternalPort><NewProtocol>{protocol}</NewProtocol><NewInternalPort>{internalPort}</NewInternalPort><NewInternalClient>{client}</NewInternalClient><NewEnabled>{enabled}</NewEnabled><NewPortMappingDescription>{description}</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>";
}
