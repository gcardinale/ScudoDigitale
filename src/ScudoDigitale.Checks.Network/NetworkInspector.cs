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
/// <param name="TableError">Why the ARP table could not be read; <see langword="null"/> when it was read.</param>
public sealed record NetworkSweep(Ipv4Range Range, IReadOnlyList<Device> Devices, string? TableError);

/// <summary>
/// Sweeps each network once per run and shares the result among the network checks. The sweep
/// sends one TCP connection attempt to every host address of the network, and only of that
/// network, then reads the ARP table the attempts have filled. It runs without the token of the
/// first caller (it is bounded by the connection timeouts); every caller waits with its own token.
/// </summary>
internal sealed class NetworkInspector
{
    private readonly ConcurrentDictionary<Ipv4Range, Lazy<Task<NetworkSweep>>> cache = new();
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

    /// <summary>The sweep of a network, done once per run.</summary>
    /// <param name="range">The network, already allowed by the scope guard.</param>
    /// <param name="cancellationToken">Stops waiting.</param>
    /// <returns>The sweep.</returns>
    public Task<NetworkSweep> SweepAsync(Ipv4Range range, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return cache.GetOrAdd(range, r => new Lazy<Task<NetworkSweep>>(() => RunSweepAsync(r))).Value.WaitAsync(cancellationToken);
    }

    private async Task<NetworkSweep> RunSweepAsync(Ipv4Range range)
    {
        var own = ownAddresses().Where(range.Contains).ToHashSet();
        var answered = new ConcurrentBag<IPAddress>();
        var parallel = new ParallelOptions { MaxDegreeOfParallelism = Options.MaxConcurrentConnections };
        await Parallel.ForEachAsync(range.HostAddresses().Where(a => !own.Contains(a)), parallel, async (address, token) =>
        {
            if (await prober.ProbeAsync(address, Options.DiscoveryPort, Options.ConnectTimeout, token).ConfigureAwait(false) != TcpProbeResult.NoAnswer)
            {
                answered.Add(address);
            }
        }).ConfigureAwait(false);
        await Task.Delay(Options.SettleDelay).ConfigureAwait(false);

        var (table, error) = await ReadTableAsync().ConfigureAwait(false);
        var macs = table.Where(n => range.Contains(n.Address) && !own.Contains(n.Address))
            .GroupBy(n => n.Address)
            .ToDictionary(g => g.Key, g => g.First().Mac);
        var devices = answered.Concat(macs.Keys).Distinct()
            .Select(a => new Device(a, macs.GetValueOrDefault(a), answered.Contains(a), false))
            .Concat(own.Select(a => new Device(a, null, false, true)))
            .OrderBy(d => Ipv4Range.ToNumber(d.Address))
            .ToArray();
        return new NetworkSweep(range, devices, error);
    }

    /// <summary>Reads the ARP table; a failure becomes a reason, because the attempts that answered are still worth listing.</summary>
    private async Task<(IReadOnlyList<Neighbor> Table, string? Error)> ReadTableAsync()
    {
        try
        {
            return (await neighbors.ReadAsync(CancellationToken.None).ConfigureAwait(false), null);
        }
        catch (PlatformNotSupportedException)
        {
            return ([], Strings.NeighborTableUnsupported);
        }
        catch (Exception e)
        {
            return ([], e.Message);
        }
    }
}
