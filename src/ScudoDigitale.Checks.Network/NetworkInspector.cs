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
public sealed record DevicePorts(Device Device, IReadOnlyList<int> Open);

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
    private readonly INeighborSource neighbors;
    private readonly ITcpProber prober;
    private readonly Func<IReadOnlyCollection<IPAddress>> ownAddresses;

    /// <summary>The connection attempts open at once in the whole run, over every network.</summary>
    private readonly SemaphoreSlim open;

    /// <summary>Creates the inspector.</summary>
    /// <param name="neighbors">Reads the ARP table.</param>
    /// <param name="prober">Sends the connection attempts.</param>
    /// <param name="ownAddresses">The addresses of this computer, never probed.</param>
    /// <param name="options">Port, timeouts and concurrency.</param>
    public NetworkInspector(INeighborSource neighbors, ITcpProber prober, Func<IReadOnlyCollection<IPAddress>> ownAddresses, NetworkCheckOptions options)
    {
        this.neighbors = neighbors;
        this.prober = prober;
        this.ownAddresses = ownAddresses;
        Options = options;
        open = new SemaphoreSlim(options.MaxConcurrentConnections);
    }

    /// <summary>Port, timeouts and concurrency.</summary>
    public NetworkCheckOptions Options { get; }

    /// <summary>
    /// How long a check waiting for the port scan may take: the sweep, the time the scan goes on
    /// starting devices, and the devices still running then.
    /// </summary>
    public TimeSpan PortScanTimeout =>
        TimeSpan.FromMinutes(2) + Options.PortScanBudget
        + Options.ConnectTimeout * Math.Ceiling(PortCatalog.For(Options.IncludeIndustrialPorts).Count / (double)Math.Min(Options.MaxConnectionsPerDevice, Options.MaxConcurrentConnections));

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
        var found = new IReadOnlyList<int>?[devices.Length];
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
            found[i] = [.. accepted.Order()];
        }).ConfigureAwait(false);

        var tried = devices.Select((d, i) => (d, found[i])).Where(x => x.Item2 is not null).Select(x => new DevicePorts(x.d, x.Item2!)).ToArray();
        return new PortScan(range, tried, tried.Length * ports.Count, blocked, sweep, ports.Count, notTried);
    }

    /// <summary>One attempt, within the limit of attempts open at once in the whole run.</summary>
    private async Task<TcpProbeResult> ProbeAsync(IPAddress address, int port, CancellationToken cancellationToken)
    {
        await open.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return await prober.ProbeAsync(address, port, Options.ConnectTimeout, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            open.Release();
        }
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

    /// <summary>A run in progress or done, with who is waiting for it.</summary>
    private sealed class Shared<T>
    {
        public CancellationTokenSource Stop { get; } = new();

        public Task<T> Task { get; set; } = null!;

        public int Waiting { get; set; }
    }
}
