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

/// <summary>The reading of what services say: from memory, and on this computer's loopback address only.</summary>
public sealed class ServiceReaderTests
{
    [Theory]
    [InlineData("220 (vsFTPd 3.0.3)\r\n", "(vsFTPd 3.0.3)")]
    [InlineData("220-Welcome to ProFTPD 1.3.5e\r\n220 ready\r\n", "Welcome to ProFTPD 1.3.5e")]
    [InlineData("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3")]
    [InlineData("+OK Dovecot ready.\r\n", "Dovecot ready.")]
    [InlineData("* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", "[CAPABILITY IMAP4rev1] Dovecot ready.")]
    [InlineData("\r\n-----------\r\n   ACME router  \r\nLogin:", "ACME router")]
    [InlineData("\r\n----\r\n2000\r\n", null)]
    [InlineData("", null)]
    public void Greeting_WhenAServiceGreets_ShouldKeepItsFirstLineWithALetter(string sent, string? expected) =>
        Assert.Equal(expected, ServiceText.Greeting(Encoding.ASCII.GetBytes(sent)));

    [Fact]
    public void Greeting_WhenTelnetNegotiatesFirst_ShouldLeaveTheCommandsOut()
    {
        byte[] sent = [0xFF, 0xFB, 0x01, 0xFF, 0xFD, 0x18, 0xFF, 0xFA, 0x18, 0x01, 0xFF, 0xF0, 0xFF, 0xF1, .. "Cisco 871\r\n"u8];

        Assert.Equal("Cisco 871", ServiceText.Greeting(sent));
    }

    [Theory]
    [InlineData(new byte[] { 0xFF, 0xFA, 0x18, (byte)'x' })]
    [InlineData(new byte[] { (byte)'o', (byte)'k', 0xFF })]
    public void Greeting_WhenTelnetIsCutShort_ShouldNotFail(byte[] sent) =>
        Assert.Equal(sent[0] == 0xFF ? null : "ok", ServiceText.Greeting(sent));

    [Fact]
    public void Greeting_WhenTheTextIsLongOrHasControlCharacters_ShouldCleanAndShortenIt()
    {
        var greeting = ServiceText.Greeting(Encoding.Latin1.GetBytes("220 " + new string('a', 200) + "\u0007é\r\n"))!;

        Assert.Equal(ServiceText.MaxLength, greeting.Length);
        Assert.EndsWith("a…", greeting, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nDate: x\r\nServer: Apache/2.4.41 (Ubuntu)\r\n\r\n", "Apache/2.4.41 (Ubuntu)")]
    [InlineData("HTTP/1.0 404 Not Found\r\nserver:   nginx\r\n\r\nServer: hidden", "nginx")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nServer: in the body", null)]
    [InlineData("HTTP/1.1 200 OK\r\nServer:\r\n\r\n", null)]
    [InlineData("SSH-2.0-OpenSSH_9.6\r\n", null)]
    [InlineData("RTSP/1.0 200 OK\r\nServer: camera\r\n\r\n", null)]
    public void ServerHeader_WhenAWebServerAnswers_ShouldKeepOnlyItsServerHeader(string sent, string? expected) =>
        Assert.Equal(expected, ServiceText.ServerHeader(Encoding.ASCII.GetBytes(sent)));

    [Theory]
    [InlineData("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3", "OpenSSH 9.6p1")]
    [InlineData("SSH-2.0-dropbear_2020.81", "dropbear 2020.81")]
    [InlineData("Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f", "Apache 2.4.41|OpenSSL 1.1.1f")]
    [InlineData("Linux/3.14 UPnP/1.0 miniupnpd/2.1", "Linux 3.14|miniupnpd 2.1")]
    [InlineData("(vsFTPd 3.0.3)", "vsFTPd 3.0.3")]
    [InlineData("Microsoft-IIS/10.0", "Microsoft-IIS 10.0")]
    [InlineData("nginx", "")]
    [InlineData("unspecified, UPnP/1.0, unspecified", "")]
    public void Software_WhenATextNamesPrograms_ShouldFindEachWithItsVersion(string text, string expected) =>
        Assert.Equal(expected, string.Join('|', new ServiceGreeting(22, text).Software.Select(s => $"{s.Product} {s.Version}")));

    [Theory]
    [InlineData("220 hello", false, false)]
    [InlineData("220 hello\r\n", false, true)]
    [InlineData("---\r\n", false, false)]
    [InlineData("HTTP/1.1 200 OK\r\nServer: x\r\n", true, false)]
    [InlineData("HTTP/1.1 200 OK\r\nServer: x\r\n\r\n", true, true)]
    public void IsComplete_WhenPartOfTheAnswerArrived_ShouldStopOnlyAtAFullLineOrAllHeaders(string sent, bool http, bool expected) =>
        Assert.Equal(expected, ServiceText.IsComplete(Encoding.ASCII.GetBytes(sent), http));

    [Fact]
    public async Task ReadAsync_WhenAServiceGreets_ShouldReadItsFirstLineAndSendNothing()
    {
        var sent = new TaskCompletionSource<int>();
        await using var server = Serve(async client =>
        {
            await client.SendAsync("220 (vsFTPd 3.0.3)\r\n220 more\r\n"u8.ToArray());
            var buffer = new byte[64];
            client.ReceiveTimeout = 1000;
            sent.SetResult(await client.ReceiveAsync(buffer));
        });

        var text = await new SocketServiceReader().ReadAsync(IPAddress.Loopback, server.Port, ServiceProbe.Greeting, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        Assert.Equal("(vsFTPd 3.0.3)", text);
        Assert.Equal(0, await sent.Task.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ReadAsync_WhenAWebServerAnswers_ShouldSendOnlyAHeadRequestAndKeepTheServerHeader()
    {
        var request = new TaskCompletionSource<string>();
        await using var server = Serve(async client =>
        {
            var buffer = new byte[1024];
            var read = await client.ReceiveAsync(buffer);
            request.SetResult(Encoding.ASCII.GetString(buffer, 0, read));
            await client.SendAsync("HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.59\r\n\r\n"u8.ToArray());
        });

        var text = await new SocketServiceReader().ReadAsync(IPAddress.Loopback, server.Port, ServiceProbe.Http, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        Assert.Equal("lighttpd/1.4.59", text);
        Assert.Equal($"HEAD / HTTP/1.0\r\nHost: 127.0.0.1:{server.Port}\r\nConnection: close\r\n\r\n", await request.Task);
    }

    [Fact]
    public async Task ReadAsync_WhenTheServiceSaysPartOfALineAndWaits_ShouldKeepWhatArrivedWhenTheTimeIsOver()
    {
        await using var server = Serve(async client =>
        {
            await client.SendAsync("Login banner of the device"u8.ToArray());
            await Task.Delay(TimeSpan.FromSeconds(5));
        });

        var text = await new SocketServiceReader().ReadAsync(IPAddress.Loopback, server.Port, ServiceProbe.Greeting, TimeSpan.FromMilliseconds(300), TestContext.Current.CancellationToken);

        Assert.Equal("Login banner of the device", text);
    }

    [Fact]
    public async Task ReadAsync_WhenTheServiceClosesWithoutAWord_ShouldSayNothing()
    {
        await using var server = Serve(_ => Task.CompletedTask);

        var text = await new SocketServiceReader().ReadAsync(IPAddress.Loopback, server.Port, ServiceProbe.Greeting, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);

        Assert.Null(text);
    }

    [Fact]
    public async Task ReadAsync_WhenNothingListens_ShouldSayNothing()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();

        Assert.Null(await new SocketServiceReader().ReadAsync(IPAddress.Loopback, port, ServiceProbe.Http, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ReadAsync_WhenThePortIsNotToBeAsked_ShouldNotConnect()
    {
        var connected = false;
        await using var server = Serve(_ =>
        {
            connected = true;
            return Task.CompletedTask;
        });

        Assert.Null(await new SocketServiceReader().ReadAsync(IPAddress.Loopback, server.Port, ServiceProbe.None, TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.False(connected);
    }

    [Fact]
    public async Task ReadAsync_WhenCancelled_ShouldThrow()
    {
        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new SocketServiceReader().ReadAsync(IPAddress.Loopback, 1, ServiceProbe.Greeting, TimeSpan.FromSeconds(1), stop.Token));
        await Assert.ThrowsAsync<ArgumentNullException>(() => new SocketServiceReader().ReadAsync(null!, 1, ServiceProbe.Greeting, TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task ReadAsync_WhenTheCallerGivesUpWhileReading_ShouldThrow()
    {
        await using var server = Serve(_ => Task.Delay(TimeSpan.FromSeconds(5)));
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new SocketServiceReader().ReadAsync(IPAddress.Loopback, server.Port, ServiceProbe.Greeting, TimeSpan.FromSeconds(10), stop.Token));
    }

    private static LoopbackServer Serve(Func<Socket, Task> talk) => new(talk);

    /// <summary>A TCP server on the loopback address that runs <c>talk</c> with its first client.</summary>
    private sealed class LoopbackServer : IAsyncDisposable
    {
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);
        private readonly Task serving;

        public LoopbackServer(Func<Socket, Task> talk)
        {
            listener.Start();
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            serving = Task.Run(async () =>
            {
                using var client = await listener.AcceptSocketAsync();
                try
                {
                    await talk(client);
                }
                catch (SocketException)
                {
                }
            });
        }

        public int Port { get; }

        public async ValueTask DisposeAsync()
        {
            listener.Stop();
            await Task.WhenAny(serving, Task.Delay(TimeSpan.FromSeconds(6)));
        }
    }
}
