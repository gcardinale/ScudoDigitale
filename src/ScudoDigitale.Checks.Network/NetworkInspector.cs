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

    private readonly Dictionary<Ipv4Range, Sweep> sweeps = [];
    private readonly INeighborSource neighbors;
    private readonly ITcpProber prober;
    private readonly Func<IReadOnlyCollection<IPAddress>> ownAddresses;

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
    }

    /// <summary>Port, timeouts and concurrency.</summary>
    public NetworkCheckOptions Options { get; }

    /// <summary>
    /// The sweep of a network, done once per run. When the last caller waiting for a sweep that
    /// has not ended gives up, the sweep is stopped and forgotten: a later caller starts a new one.
    /// </summary>
    /// <param name="range">The network, already allowed by the scope guard.</param>
    /// <param name="cancellationToken">Stops waiting.</param>
    /// <returns>The sweep.</returns>
    public async Task<NetworkSweep> SweepAsync(Ipv4Range range, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Sweep sweep;
        lock (sweeps)
        {
            if (!sweeps.TryGetValue(range, out sweep!))
            {
                sweep = new Sweep();
                sweep.Task = RunSweepAsync(range, sweep.Stop.Token);
                sweeps[range] = sweep;
            }

            sweep.Waiting++;
        }

        try
        {
            return await sweep.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            lock (sweeps)
            {
                if (--sweep.Waiting == 0 && !sweep.Task.IsCompleted)
                {
                    sweep.Stop.Cancel();
                    sweeps.Remove(range);
                }
            }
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
                results[i] = await prober.ProbeAsync(chunk[i], Options.DiscoveryPort, Options.ConnectTimeout, token).ConfigureAwait(false)).ConfigureAwait(false);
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

    /// <summary>A sweep in progress or done, with who is waiting for it.</summary>
    private sealed class Sweep
    {
        public CancellationTokenSource Stop { get; } = new();

        public Task<NetworkSweep> Task { get; set; } = null!;

        public int Waiting { get; set; }
    }
}
