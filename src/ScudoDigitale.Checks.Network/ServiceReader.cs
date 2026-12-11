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
using System.Text.RegularExpressions;

namespace ScudoDigitale.Checks.Network;

/// <summary>How the program asks an open port what software answers on it.</summary>
public enum ServiceProbe
{
    /// <summary>The port is not asked anything.</summary>
    None,

    /// <summary>The service greets first (FTP, SSH, Telnet, mail): its first line is read, nothing is sent.</summary>
    Greeting,

    /// <summary>A web server: a <c>HEAD /</c> request is sent and only the <c>Server</c> header is kept.</summary>
    Http,
}

/// <summary>A program and its version, as a service announces them.</summary>
/// <param name="Product">The name of the program, for example <c>OpenSSH</c>.</param>
/// <param name="Version">Its version, for example <c>8.9p1</c>.</param>
public sealed record Software(string Product, string Version);

/// <summary>What a service said about itself.</summary>
/// <param name="Port">The port.</param>
/// <param name="Text">Its greeting, or the <c>Server</c> header of a web server, cleaned and shortened.</param>
public sealed record ServiceGreeting(int Port, string Text)
{
    /// <summary>The programs and versions the text names, for the lookup of known vulnerabilities.</summary>
    public IReadOnlyList<Software> Software => ServiceText.Software(Text);
}

/// <summary>Reads what a service says about itself, without logging in.</summary>
public interface IServiceReader
{
    /// <summary>Connects, reads the greeting or the <c>Server</c> header, and closes the connection.</summary>
    /// <param name="address">The device.</param>
    /// <param name="port">The port, known to be open.</param>
    /// <param name="probe">What to read.</param>
    /// <param name="timeout">How long to wait.</param>
    /// <param name="cancellationToken">Stops the reading.</param>
    /// <returns>The text, cleaned; <see langword="null"/> when the service said nothing useful.</returns>
    Task<string?> ReadAsync(IPAddress address, int port, ServiceProbe probe, TimeSpan timeout, CancellationToken cancellationToken);
}

/// <summary>Reads with the sockets of the system.</summary>
public sealed class SocketServiceReader : IServiceReader
{
    /// <summary>The most bytes read from a greeting.</summary>
    internal const int GreetingBytes = 1024;

    /// <summary>The most bytes read from the headers of a web server.</summary>
    internal const int HeaderBytes = 8192;

    /// <inheritdoc />
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public async Task<string?> ReadAsync(IPAddress address, int port, ServiceProbe probe, TimeSpan timeout, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(address);
        cancellationToken.ThrowIfCancellationRequested();
        if (probe == ServiceProbe.None)
        {
            return null;
        }

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        var http = probe == ServiceProbe.Http;
        var buffer = new byte[http ? HeaderBytes : GreetingBytes];
        var read = 0;
        try
        {
            using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(new IPEndPoint(address, port), limit.Token).ConfigureAwait(false);
            if (http)
            {
                var request = Encoding.ASCII.GetBytes($"HEAD / HTTP/1.0\r\nHost: {address}:{port}\r\nConnection: close\r\n\r\n");
                await socket.SendAsync(request, limit.Token).ConfigureAwait(false);
            }

            while (read < buffer.Length)
            {
                var received = await socket.ReceiveAsync(buffer.AsMemory(read), limit.Token).ConfigureAwait(false);
                if (received == 0)
                {
                    break;
                }

                read += received;
                if (ServiceText.IsComplete(buffer.AsSpan(0, read), http))
                {
                    break;
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // Out of time: what arrived so far may still name the service.
        }
        catch (SocketException)
        {
            // The service closed or reset the connection: what arrived so far may still name it.
        }

        return http ? ServiceText.ServerHeader(buffer.AsSpan(0, read)) : ServiceText.Greeting(buffer.AsSpan(0, read));
    }
}

/// <summary>Turns what a service sent into a short, clean text, and finds the programs it names.</summary>
internal static partial class ServiceText
{
    /// <summary>The longest text kept: it ends up in the report.</summary>
    internal const int MaxLength = 120;

    /// <summary>IAC SE: the end of a Telnet subnegotiation.</summary>
    private static readonly byte[] SubnegotiationEnd = [0xFF, 0xF0];

    private static readonly string[] Protocols = ["UPnP", "HTTP", "DLNADOC", "DLNA", "SSH"];

    /// <summary>Whether enough has arrived: one full line of greeting, or every header.</summary>
    /// <param name="data">What arrived.</param>
    /// <param name="http">Whether it is a web server.</param>
    /// <returns>Whether to stop reading.</returns>
    public static bool IsComplete(ReadOnlySpan<byte> data, bool http) =>
        http ? data.IndexOf("\r\n\r\n"u8) >= 0 : Greeting(data) is not null && data.IndexOf((byte)'\n') >= 0;

    /// <summary>
    /// The first line of a greeting with a letter in it (banners often open with a line of dashes),
    /// without the Telnet negotiation and without the reply code (<c>220 </c>, <c>+OK </c>, <c>* OK </c>).
    /// </summary>
    /// <param name="data">What the service sent.</param>
    /// <returns>The line; <see langword="null"/> when there is none.</returns>
    public static string? Greeting(ReadOnlySpan<byte> data)
    {
        var text = new StringBuilder();
        for (var i = 0; i < data.Length; i++)
        {
            if (data[i] != 0xFF)
            {
                text.Append((char)data[i]);
                continue;
            }

            // A Telnet command: IAC, then a command, an option for WILL/WONT/DO/DONT, a block for SB.
            var command = i + 1 < data.Length ? data[i + 1] : 0;
            if (command == 0xFA)
            {
                var end = data[(i + 2)..].IndexOf(SubnegotiationEnd);
                i = end < 0 ? data.Length : i + 2 + end + 1;
            }
            else
            {
                i += command is >= 0xFB and <= 0xFE ? 2 : 1;
            }
        }

        foreach (var line in text.ToString().Split('\n'))
        {
            var clean = Clean(ReplyCode().Replace(line.TrimStart(), string.Empty));
            if (clean.Any(char.IsAsciiLetter))
            {
                return clean;
            }
        }

        return null;
    }

    /// <summary>The <c>Server</c> header of an HTTP answer.</summary>
    /// <param name="data">The answer, or its beginning.</param>
    /// <returns>The header, cleaned; <see langword="null"/> when the answer is not HTTP or has none.</returns>
    public static string? ServerHeader(ReadOnlySpan<byte> data)
    {
        var lines = Encoding.Latin1.GetString(data).Split("\r\n");
        if (!lines[0].StartsWith("HTTP/", StringComparison.Ordinal))
        {
            return null;
        }

        foreach (var line in lines.Skip(1).TakeWhile(l => l.Length > 0))
        {
            if (line.StartsWith("Server:", StringComparison.OrdinalIgnoreCase) && Clean(line["Server:".Length..]) is { Length: > 0 } server)
            {
                return server;
            }
        }

        return null;
    }

    /// <summary>The programs a text names with a version, such as <c>Apache/2.4.41</c> or <c>OpenSSH_8.9p1</c>.</summary>
    /// <param name="text">A greeting or a <c>Server</c> header.</param>
    /// <returns>The programs, in the order they appear; protocols such as <c>UPnP/1.0</c> are left out.</returns>
    public static IReadOnlyList<Software> Software(string text) =>
        [.. ProductVersion().Matches(SshPrefix().Replace(text, string.Empty))
            .Select(m => new Software(m.Groups[1].Value, m.Groups[2].Value))
            .Where(s => !Protocols.Contains(s.Product, StringComparer.OrdinalIgnoreCase))];

    /// <summary>Printable characters only, trimmed, at most <see cref="MaxLength"/> characters.</summary>
    /// <param name="text">Text sent by a device.</param>
    /// <returns>The clean text.</returns>
    public static string Clean(string text)
    {
        var clean = new string([.. text.Where(c => c is >= ' ' and < '\x7F')]).Trim();
        return clean.Length <= MaxLength ? clean : clean[..(MaxLength - 1)].TrimEnd() + "…";
    }

    [GeneratedRegex(@"\A(\d{3}[ -]|\+OK\b ?|\* OK\b ?)")]
    private static partial Regex ReplyCode();

    [GeneratedRegex(@"\ASSH-\d+\.\d+-")]
    private static partial Regex SshPrefix();

    [GeneratedRegex(@"(?<![\w.\-])([A-Za-z][A-Za-z0-9+\-]*?)[/_ ]v?(\d+(?:\.\d+)+[A-Za-z0-9.\-]*)")]
    private static partial Regex ProductVersion();
}
