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
using System.Net.NetworkInformation;
using System.Text;
using ScudoDigitale.Checks.Network.Resources;

namespace ScudoDigitale.Checks.Network;

/// <summary>A device found on the local network.</summary>
/// <param name="Address">Its IPv4 address.</param>
/// <param name="Mac">Its hardware address, when the ARP table has it; otherwise <see langword="null"/>.</param>
/// <param name="Answered">Whether it answered the connection attempt (accepted or refused it).</param>
/// <param name="IsThisComputer">Whether it is the computer running the check.</param>
public sealed record Device(IPAddress Address, PhysicalAddress? Mac, bool Answered, bool IsThisComputer);

/// <summary>What the sweep of one network found.</summary>
/// <param name="Range">The network swept.</param>
/// <param name="Devices">The devices, ordered by address.</param>
/// <param name="TableError">Why the ARP table could not be read; <see langword="null"/> when it was read at least once.</param>
/// <param name="Attempts">How many connection attempts were made.</param>
/// <param name="Blocked">How many of them were stopped on this computer and never reached the network.</param>
public sealed record NetworkSweep(Ipv4Range Range, IReadOnlyList<Device> Devices, string? TableError, int Attempts = 0, int Blocked = 0);

/// <summary>The ports a device accepted connections on.</summary>
/// <param name="Device">The device.</param>
/// <param name="Open">The ports of <see cref="PortCatalog"/> that accepted a connection, in ascending order.</param>
/// <param name="Greetings">What the services on those ports said about themselves, by port.</param>
public sealed record DevicePorts(Device Device, IReadOnlyList<int> Open, IReadOnlyList<ServiceGreeting> Greetings)
{
    /// <summary>Creates the record of a device whose services said nothing.</summary>
    /// <param name="device">The device.</param>
    /// <param name="open">The open ports.</param>
    public DevicePorts(Device device, IReadOnlyList<int> open)
        : this(device, open, [])
    {
    }
}

/// <summary>What the devices of one network said about themselves by mDNS and SSDP.</summary>
/// <param name="Range">The network.</param>
/// <param name="Devices">The details of the devices that answered, by address.</param>
/// <param name="Sweep">The sweep that found the devices.</param>
/// <param name="NotAsked">How many devices were not asked because the time ran out.</param>
/// <param name="Unread">
/// How many devices answered the UPnP search, or could not be searched, without their description
/// being read: no answer in time, an error, too many descriptions, an address that is not theirs,
/// or a search stopped on this computer. A router among them would not be seen.
/// </param>
public sealed record NetworkDetails(Ipv4Range Range, IReadOnlyDictionary<IPAddress, DeviceDetails> Devices, NetworkSweep Sweep, int NotAsked = 0, int Unread = 0)
{
    /// <summary>The address of a device, followed by its name when it has one: <c>192.168.0.9 (Printer)</c>.</summary>
    /// <param name="address">The device.</param>
    /// <returns>The label.</returns>
    public string Label(IPAddress address) =>
        Devices.TryGetValue(address, out var details) && details.Name is { } name ? $"{address} ({name})" : address.ToString();
}

/// <summary>A port the router forwards from the internet, as UPnP reports it.</summary>
/// <param name="Protocol">TCP or UDP.</param>
/// <param name="ExternalPort">The port open on the internet side.</param>
/// <param name="RemoteHost">The only internet address allowed, or <see langword="null"/> for any.</param>
/// <param name="InternalClient">The device the port leads to.</param>
/// <param name="InternalPort">The port on that device.</param>
/// <param name="Enabled">Whether the forwarding is active.</param>
/// <param name="Description">The description the program that asked for it gave.</param>
public sealed record PortMapping(string Protocol, int ExternalPort, string? RemoteHost, IPAddress InternalClient, int InternalPort, bool Enabled, string? Description);

/// <summary>What a UPnP router answered to the read-only queries.</summary>
/// <param name="Gateway">The service asked.</param>
/// <param name="Answered">Whether it answered at least one query.</param>
/// <param name="ExternalAddress">The address of the router on the internet side, as it reports it.</param>
/// <param name="Mappings">The forwarded ports, at most <see cref="NetworkInspector.MaxMappings"/>.</param>
/// <param name="Cut">Whether the list of forwarded ports stopped on an error before its end.</param>
/// <param name="Skipped">How many entries of the list could not be read and were skipped.</param>
public sealed record GatewayState(UpnpGateway Gateway, bool Answered, IPAddress? ExternalAddress, IReadOnlyList<PortMapping> Mappings, bool Cut = false, int Skipped = 0);

/// <summary>What the port scan of one network found.</summary>
/// <param name="Range">The network.</param>
/// <param name="Devices">Every device tried (this computer excluded), ordered by address.</param>
/// <param name="Attempts">How many connection attempts were made.</param>
/// <param name="Blocked">How many of them were stopped on this computer and never reached the network.</param>
/// <param name="Sweep">The sweep that found the devices: when it failed or is partial, so is the scan.</param>
/// <param name="PortsTried">How many ports were tried on each device.</param>
/// <param name="NotTried">How many devices were not tried because the time of the scan ran out.</param>
public sealed record PortScan(Ipv4Range Range, IReadOnlyList<DevicePorts> Devices, int Attempts, int Blocked, NetworkSweep Sweep, int PortsTried, int NotTried = 0);

/// <summary>
/// Sweeps each network once per run and shares the result among the network checks. The sweep
/// sends one TCP connection attempt to every host address of the network, and only of that
/// network, and reads the ARP table after every <see cref="TableReadInterval"/> addresses and at
/// the end: the systems drop old entries when the table grows (on Linux above 512 entries), so one
/// read at the end of a large network would lose the devices found first. The sweep runs on its
/// own and is stopped when every check waiting for it has given up (cancelled or timed out), so
/// no attempt is sent for a run that nobody follows any more.
/// </summary>
internal sealed class NetworkInspector
{
    /// <summary>How many addresses are tried between two reads of the ARP table.</summary>
    internal const int TableReadInterval = 128;

    private readonly Dictionary<Ipv4Range, Shared<NetworkSweep>> sweeps = [];
    private readonly Dictionary<Ipv4Range, Shared<PortScan>> portScans = [];
    private readonly Dictionary<Ipv4Range, Shared<NetworkDetails>> details = [];
    private readonly INeighborSource neighbors;
    private readonly ITcpProber prober;
    private readonly IServiceReader reader;
    private readonly IUdpExchange udp;
    private readonly HttpClient? http;
    private readonly Func<IReadOnlyCollection<IPAddress>> ownAddresses;

    /// <summary>The connection attempts open at once in the whole run, over every network.</summary>
    private readonly SemaphoreSlim open;

    /// <summary>Creates the inspector.</summary>
    /// <param name="neighbors">Reads the ARP table.</param>
    /// <param name="prober">Sends the connection attempts.</param>
    /// <param name="ownAddresses">The addresses of this computer, never probed.</param>
    /// <param name="options">Port, timeouts and concurrency.</param>
    /// <param name="reader">Reads the greetings of the services; <see langword="null"/> to read none.</param>
    /// <param name="udp">Sends the mDNS and SSDP questions; <see langword="null"/> to send none.</param>
    /// <param name="http">Reads the UPnP descriptions and asks the routers; <see langword="null"/> to read none.</param>
    public NetworkInspector(INeighborSource neighbors, ITcpProber prober, Func<IReadOnlyCollection<IPAddress>> ownAddresses, NetworkCheckOptions options, IServiceReader? reader = null, IUdpExchange? udp = null, HttpMessageHandler? http = null)
    {
        this.neighbors = neighbors;
        this.prober = prober;
        this.reader = reader ?? Silent.Instance;
        this.udp = udp ?? Silent.Instance;
        this.http = http is null ? null : new HttpClient(http, disposeHandler: false) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };
        this.ownAddresses = ownAddresses;
        Options = options;
        open = new SemaphoreSlim(options.MaxConcurrentConnections);
    }

    /// <summary>The most forwarded ports read from one router.</summary>
    public const int MaxMappings = 32;

    /// <summary>The most UPnP descriptions read from one device: a router may describe its router, its media server and more.</summary>
    public const int MaxDescriptions = 4;

    /// <summary>The UPnP actions the program sends: queries only, never a change (ADR-009).</summary>
    internal static readonly string[] Actions = ["GetExternalIPAddress", "GetGenericPortMappingEntry"];

    /// <summary>Port, timeouts and concurrency.</summary>
    public NetworkCheckOptions Options { get; }

    /// <summary>
    /// How long a check waiting for the names may take: the sweep, the time the names go on being
    /// asked, and the devices still being asked then.
    /// </summary>
    public TimeSpan DetailsTimeout =>
        TimeSpan.FromMinutes(2) + Options.PortScanBudget + (Options.AnswerWait * 2) + (Options.ReadTimeout * MaxDescriptions);

    /// <summary>How long the check of UPnP may take: the names, then the queries to the routers.</summary>
    public TimeSpan GatewayTimeout => DetailsTimeout + (Options.ReadTimeout * (MaxMappings + 1));

    /// <summary>
    /// How long a check waiting for the port scan may take: the sweep, the time the scan goes on
    /// starting devices, and the devices still running then.
    /// </summary>
    public TimeSpan PortScanTimeout
    {
        get
        {
            var ports = PortCatalog.For(Options.IncludeIndustrialPorts);
            var perDevice = (double)Math.Min(Options.MaxConnectionsPerDevice, Options.MaxConcurrentConnections);
            return TimeSpan.FromMinutes(2) + Options.PortScanBudget
                + (Options.ConnectTimeout * Math.Ceiling(ports.Count / perDevice))
                + (Options.ReadTimeout * Math.Ceiling(ports.Count(p => PortCatalog.ProbeOf(p.Number) != ServiceProbe.None) / perDevice));
        }
    }

    /// <summary>
    /// The sweep of a network, done once per run. When the last caller waiting for a sweep that
    /// has not ended gives up, the sweep is stopped and forgotten: a later caller starts a new one.
    /// </summary>
    /// <param name="range">The network, already allowed by the scope guard.</param>
    /// <param name="cancellationToken">Stops waiting.</param>
    /// <returns>The sweep.</returns>
    public Task<NetworkSweep> SweepAsync(Ipv4Range range, CancellationToken cancellationToken) =>
        ShareAsync(sweeps, range, stop => RunSweepAsync(range, stop), cancellationToken);

    /// <summary>
    /// The port scan of a network, done once per run like the sweep, which it waits for: every
    /// port of <see cref="PortCatalog"/> is tried on every device the sweep found, except this
    /// computer, with at most <see cref="NetworkCheckOptions.MaxConnectionsPerDevice"/> attempts
    /// open on one device at a time.
    /// </summary>
    /// <param name="range">The network, already allowed by the scope guard.</param>
    /// <param name="cancellationToken">Stops waiting.</param>
    /// <returns>The scan.</returns>
    public Task<PortScan> ScanPortsAsync(Ipv4Range range, CancellationToken cancellationToken) =>
        ShareAsync(portScans, range, stop => RunPortScanAsync(range, stop), cancellationToken);

    /// <summary>
    /// The names, models and UPnP services of the devices of a network, asked once per run like
    /// the sweep, which it waits for: an mDNS question and an SSDP search are sent to each device
    /// found, except this computer, and the UPnP descriptions it points to inside the range are read.
    /// </summary>
    /// <param name="range">The network, already allowed by the scope guard.</param>
    /// <param name="cancellationToken">Stops waiting.</param>
    /// <returns>The details.</returns>
    public Task<NetworkDetails> DetailsAsync(Ipv4Range range, CancellationToken cancellationToken) =>
        ShareAsync(details, range, stop => RunDetailsAsync(range, stop), cancellationToken);

    /// <summary>
    /// The names when they could be asked, the bare addresses otherwise: names only decorate the
    /// findings, so an error while asking them must not make a check fail.
    /// </summary>
    /// <param name="names">The task of <see cref="DetailsAsync"/>.</param>
    /// <param name="sweep">The sweep the check already has.</param>
    /// <returns>The details, or none.</returns>
    /// <exception cref="OperationCanceledException">The check was cancelled.</exception>
    public static async Task<NetworkDetails> NamesOrNoneAsync(Task<NetworkDetails> names, NetworkSweep sweep)
    {
        ArgumentNullException.ThrowIfNull(names);
        ArgumentNullException.ThrowIfNull(sweep);
        try
        {
            return await names.ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return new NetworkDetails(sweep.Range, new Dictionary<IPAddress, DeviceDetails>(), sweep);
        }
    }

    /// <summary>
    /// Asks a UPnP router, with read-only queries, for its address on the internet side and the
    /// ports it forwards. Every address asked is inside <paramref name="range"/>.
    /// </summary>
    /// <param name="gateway">The service, from <see cref="DetailsAsync"/>.</param>
    /// <param name="range">The authorized range.</param>
    /// <param name="cancellationToken">Stops the queries.</param>
    /// <returns>What the router answered.</returns>
    public async Task<GatewayState> ReadGatewayAsync(UpnpGateway gateway, Ipv4Range range, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(gateway);
        if (!IPAddress.TryParse(gateway.Control.Host, out var host) || !range.Contains(host))
        {
            return new GatewayState(gateway, false, null, []);
        }

        var answered = false;
        IPAddress? external = null;
        if (await SoapAsync(gateway, Actions[0], string.Empty, cancellationToken).ConfigureAwait(false) is { Status: 200 } address)
        {
            answered = true;
            external = UpnpAnswers.ExternalAddress(address.Body);
        }

        var mappings = new List<PortMapping>();
        var (cut, skipped) = (false, 0);
        for (var index = 0; index < MaxMappings; index++)
        {
            var entry = await SoapAsync(gateway, Actions[1], $"<NewPortMappingIndex>{index}</NewPortMappingIndex>", cancellationToken).ConfigureAwait(false);
            if (entry is { Status: 200 })
            {
                answered = true;
                if (UpnpAnswers.Mapping(entry.Value.Body) is { } mapping)
                {
                    mappings.Add(mapping);
                }
                else
                {
                    skipped++;
                }

                continue;
            }

            // Only "no such entry" (713, 714) ends the list; a timeout or another error cuts it.
            if (entry is { } fault && UpnpAnswers.IsEndOfList(fault.Body))
            {
                answered = true;
            }
            else
            {
                cut = true;
            }

            break;
        }

        return new GatewayState(gateway, answered, external, mappings, cut, skipped);
    }

    /// <summary>
    /// Runs <paramref name="start"/> once per range and shares its result. When the last caller
    /// waiting for a run that has not ended gives up, the run is stopped and forgotten.
    /// </summary>
    private static async Task<T> ShareAsync<T>(Dictionary<Ipv4Range, Shared<T>> runs, Ipv4Range range, Func<CancellationToken, Task<T>> start, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Shared<T> run;
        lock (runs)
        {
            if (!runs.TryGetValue(range, out run!))
            {
                run = new Shared<T>();
                run.Task = start(run.Stop.Token);
                runs[range] = run;
            }

            run.Waiting++;
        }

        try
        {
            return await run.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            lock (runs)
            {
                if (--run.Waiting == 0 && !run.Task.IsCompleted)
                {
                    run.Stop.Cancel();
                    runs.Remove(range);
                }
            }
        }
    }

    private async Task<PortScan> RunPortScanAsync(Ipv4Range range, CancellationToken stop)
    {
        await Task.Yield();
        var sweep = await SweepAsync(range, stop).ConfigureAwait(false);

        // The sweep keeps to the range; checked again because these attempts go to many ports.
        var devices = sweep.Devices.Where(d => !d.IsThisComputer && range.Contains(d.Address)).ToArray();
        var ports = PortCatalog.For(Options.IncludeIndustrialPorts);
        var perDevice = Math.Min(Options.MaxConnectionsPerDevice, Options.MaxConcurrentConnections);
        var found = new DevicePorts?[devices.Length];
        var (blocked, notTried) = (0, 0);
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var byDevice = new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Options.MaxConcurrentConnections / perDevice), CancellationToken = stop };
        await Parallel.ForEachAsync(Enumerable.Range(0, devices.Length), byDevice, async (i, token) =>
        {
            // Past the budget no device is started, so that a large network ends with what was found.
            if (System.Diagnostics.Stopwatch.GetElapsedTime(started) > Options.PortScanBudget)
            {
                Interlocked.Increment(ref notTried);
                return;
            }

            var accepted = new ConcurrentBag<int>();
            var byPort = new ParallelOptions { MaxDegreeOfParallelism = perDevice, CancellationToken = token };
            await Parallel.ForEachAsync(ports, byPort, async (port, attempt) =>
            {
                switch (await ProbeAsync(devices[i].Address, port.Number, attempt).ConfigureAwait(false))
                {
                    case TcpProbeResult.Open:
                        accepted.Add(port.Number);
                        break;
                    case TcpProbeResult.Blocked:
                        Interlocked.Increment(ref blocked);
                        break;
                }
            }).ConfigureAwait(false);
            var greetings = new ConcurrentBag<ServiceGreeting>();
            await Parallel.ForEachAsync(accepted.Where(p => PortCatalog.ProbeOf(p) != ServiceProbe.None), byPort, async (port, attempt) =>
            {
                if (await ReadAsync(devices[i].Address, port, attempt).ConfigureAwait(false) is { } text)
                {
                    greetings.Add(new ServiceGreeting(port, text));
                }
            }).ConfigureAwait(false);
            found[i] = new DevicePorts(devices[i], [.. accepted.Order()], [.. greetings.OrderBy(g => g.Port)]);
        }).ConfigureAwait(false);

        var tried = found.OfType<DevicePorts>().ToArray();
        return new PortScan(range, tried, tried.Length * ports.Count, blocked, sweep, ports.Count, notTried);
    }

    /// <summary>One attempt, within the limit of attempts open at once in the whole run.</summary>
    private Task<TcpProbeResult> ProbeAsync(IPAddress address, int port, CancellationToken cancellationToken) =>
        LimitedAsync(() => prober.ProbeAsync(address, port, Options.ConnectTimeout, cancellationToken), cancellationToken);

    /// <summary>Reads what the service on an open port says, within the same limit.</summary>
    private Task<string?> ReadAsync(IPAddress address, int port, CancellationToken cancellationToken) =>
        LimitedAsync(() => reader.ReadAsync(address, port, PortCatalog.ProbeOf(port), Options.ReadTimeout, cancellationToken), cancellationToken);

    /// <summary>Runs one exchange with a device within the limit of exchanges open at once in the whole run.</summary>
    private async Task<T> LimitedAsync<T>(Func<Task<T>> exchange, CancellationToken cancellationToken)
    {
        await open.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await exchange().ConfigureAwait(false);
        }
        finally
        {
            open.Release();
        }
    }

    private async Task<NetworkDetails> RunDetailsAsync(Ipv4Range range, CancellationToken stop)
    {
        await Task.Yield();
        var sweep = await SweepAsync(range, stop).ConfigureAwait(false);
        var devices = sweep.Devices.Where(d => !d.IsThisComputer && range.Contains(d.Address)).ToArray();
        var found = new ConcurrentDictionary<IPAddress, DeviceDetails>();
        var (notAsked, unread) = (0, 0);
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        var parallel = new ParallelOptions { MaxDegreeOfParallelism = Options.MaxConcurrentConnections, CancellationToken = stop };
        await Parallel.ForEachAsync(devices, parallel, async (device, token) =>
        {
            if (System.Diagnostics.Stopwatch.GetElapsedTime(started) > Options.PortScanBudget)
            {
                Interlocked.Increment(ref notAsked);
                return;
            }

            var (answer, unreadHere) = await AskAsync(device.Address, token).ConfigureAwait(false);
            if (answer is not null)
            {
                found[device.Address] = answer;
            }

            if (unreadHere)
            {
                Interlocked.Increment(ref unread);
            }
        }).ConfigureAwait(false);

        return new NetworkDetails(range, found, sweep, notAsked, unread);
    }

    /// <summary>
    /// Asks one device for its name by mDNS, then for its UPnP description by SSDP; says whether
    /// something it pointed to was left unread.
    /// </summary>
    private async Task<(DeviceDetails? Details, bool Unread)> AskAsync(IPAddress address, CancellationToken cancellationToken)
    {
        var mdns = await LimitedAsync(() => udp.ExchangeAsync(new IPEndPoint(address, DeviceNames.MdnsPort), DeviceNames.ReverseQuery(address), Options.AnswerWait, cancellationToken), cancellationToken).ConfigureAwait(false);
        var name = mdns.Answers.Select(m => DeviceNames.ReverseAnswer(m, address)).FirstOrDefault(n => n is not null);

        var ssdp = await LimitedAsync(() => udp.ExchangeAsync(new IPEndPoint(address, DeviceNames.SsdpPort), DeviceNames.Search(address), Options.AnswerWait, cancellationToken), cancellationToken).ConfigureAwait(false);
        var locations = ssdp.Answers.Select(DeviceNames.Location).OfType<string>().Distinct().ToArray();
        var allowed = locations.Select(l => DeviceNames.OnDevice(l, null, address)).OfType<Uri>().Distinct().ToArray();
        var unread = ssdp.Blocked || allowed.Length < locations.Length || allowed.Length > MaxDescriptions;
        var described = new List<DeviceDetails>();
        foreach (var location in allowed.Take(MaxDescriptions))
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, location);
            if (await FetchAsync(request, cancellationToken).ConfigureAwait(false) is { Status: 200 } answer
                && DeviceNames.Description(answer.Body, location, address) is { } description)
            {
                described.Add(description);
            }
            else
            {
                unread = true;
            }
        }

        var model = described.Select(d => d.Model).FirstOrDefault(m => m is not null);
        name ??= described.Select(d => d.Name).FirstOrDefault(n => n is not null);
        UpnpGateway[] gateways = [.. described.SelectMany(d => d.Gateways).Distinct()];
        return (name is null && model is null && gateways.Length == 0 ? null : new DeviceDetails(name, model, gateways), unread);
    }

    /// <summary>Sends one read-only UPnP action; the status and the answer, or <see langword="null"/> when none came.</summary>
    private async Task<(int Status, string Body)?> SoapAsync(UpnpGateway gateway, string action, string arguments, CancellationToken cancellationToken)
    {
        var body = $"<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{gateway.ServiceType}\">{arguments}</u:{action}></s:Body></s:Envelope>";
        using var request = new HttpRequestMessage(HttpMethod.Post, gateway.Control) { Content = new StringContent(body, Encoding.UTF8, "text/xml") };
        request.Headers.TryAddWithoutValidation("SOAPAction", $"\"{gateway.ServiceType}#{action}\"");
        return await FetchAsync(request, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// One HTTP exchange with a device, within the limit and <see cref="NetworkCheckOptions.ReadTimeout"/>,
    /// reading at most <see cref="DeviceNames.MaxDocumentBytes"/>. Redirections are not followed
    /// and no proxy is used, so the request reaches only the address of the range.
    /// </summary>
    private async Task<(int Status, string Body)?> FetchAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (http is null)
        {
            return null;
        }

        return await LimitedAsync<(int, string)?>(
            async () =>
            {
                using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                limit.CancelAfter(Options.ReadTimeout);
                try
                {
                    using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, limit.Token).ConfigureAwait(false);
                    await using var stream = await response.Content.ReadAsStreamAsync(limit.Token).ConfigureAwait(false);
                    var buffer = new byte[DeviceNames.MaxDocumentBytes + 1];
                    var read = 0;
                    int received;
                    while (read < buffer.Length && (received = await stream.ReadAsync(buffer.AsMemory(read), limit.Token).ConfigureAwait(false)) > 0)
                    {
                        read += received;
                    }

                    return read > DeviceNames.MaxDocumentBytes ? null : ((int)response.StatusCode, Encoding.UTF8.GetString(buffer, 0, read));
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
                {
                    return null;
                }
                catch (HttpRequestException)
                {
                    return null;
                }
                catch (IOException)
                {
                    return null;
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    private async Task<NetworkSweep> RunSweepAsync(Ipv4Range range, CancellationToken stop)
    {
        await Task.Yield();
        var own = ownAddresses().Where(range.Contains).ToHashSet();
        var answered = new HashSet<IPAddress>();
        var macs = new Dictionary<IPAddress, PhysicalAddress>();
        var (attempts, blocked, reads) = (0, 0, 0);
        string? error = null;
        var parallel = new ParallelOptions { MaxDegreeOfParallelism = Options.MaxConcurrentConnections, CancellationToken = stop };
        foreach (var chunk in range.HostAddresses().Where(a => !own.Contains(a)).Chunk(TableReadInterval))
        {
            var results = new TcpProbeResult[chunk.Length];
            await Parallel.ForEachAsync(Enumerable.Range(0, chunk.Length), parallel, async (i, token) =>
                results[i] = await ProbeAsync(chunk[i], Options.DiscoveryPort, token).ConfigureAwait(false)).ConfigureAwait(false);
            attempts += chunk.Length;
            blocked += results.Count(r => r == TcpProbeResult.Blocked);
            answered.UnionWith(chunk.Where((_, i) => results[i] is TcpProbeResult.Open or TcpProbeResult.Closed));
            Merge(await ReadTableAsync(stop).ConfigureAwait(false));
        }

        await Task.Delay(Options.SettleDelay, stop).ConfigureAwait(false);
        Merge(await ReadTableAsync(stop).ConfigureAwait(false));

        var devices = answered.Concat(macs.Keys).Distinct()
            .Select(a => new Device(a, macs.GetValueOrDefault(a), answered.Contains(a), false))
            .Concat(own.Select(a => new Device(a, null, false, true)))
            .OrderBy(d => Ipv4Range.ToNumber(d.Address))
            .ToArray();
        return new NetworkSweep(range, devices, reads > 0 ? null : error, attempts, blocked);

        void Merge((IReadOnlyList<Neighbor> Table, string? Error) read)
        {
            if (read.Error is not null)
            {
                error = read.Error;
                return;
            }

            reads++;
            foreach (var entry in read.Table.Where(n => range.Contains(n.Address) && !own.Contains(n.Address)))
            {
                macs.TryAdd(entry.Address, entry.Mac);
            }
        }
    }

    /// <summary>
    /// Reads the ARP table; a failure becomes a reason, because the attempts that answered are
    /// still worth listing. Only the messages of this module are shown as they are: they are
    /// localized, while those of the system may not be.
    /// </summary>
    private async Task<(IReadOnlyList<Neighbor> Table, string? Error)> ReadTableAsync(CancellationToken stop)
    {
        try
        {
            return (await neighbors.ReadAsync(stop).ConfigureAwait(false), null);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            throw;
        }
        catch (PlatformNotSupportedException)
        {
            return ([], Strings.NeighborTableUnsupported);
        }
        catch (InvalidOperationException e)
        {
            return ([], e.Message);
        }
        catch (Exception)
        {
            return ([], Strings.NeighborTableNotRead);
        }
    }

    /// <summary>Asks nothing and hears nothing: used when no reader or exchange is given.</summary>
    private sealed class Silent : IServiceReader, IUdpExchange
    {
        public static readonly Silent Instance = new();

        public Task<string?> ReadAsync(IPAddress address, int port, ServiceProbe probe, TimeSpan timeout, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(null);

        public Task<UdpAnswers> ExchangeAsync(IPEndPoint target, byte[] request, TimeSpan wait, CancellationToken cancellationToken) =>
            Task.FromResult(new UdpAnswers([]));
    }

    /// <summary>A run in progress or done, with who is waiting for it.</summary>
    private sealed class Shared<T>
    {
        public CancellationTokenSource Stop { get; } = new();

        public Task<T> Task { get; set; } = null!;

        public int Waiting { get; set; }
    }
}
