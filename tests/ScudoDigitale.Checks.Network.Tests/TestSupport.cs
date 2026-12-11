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
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;

namespace ScudoDigitale.Checks.Network.Tests;

/// <summary>Sets the culture and UI culture for the current async flow and restores it on dispose.</summary>
internal sealed class UiCulture : IDisposable
{
    private readonly CultureInfo previous = CultureInfo.CurrentCulture;
    private readonly CultureInfo previousUi = CultureInfo.CurrentUICulture;

    public UiCulture(string name)
    {
        CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(name);
        CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(name);
    }

    public void Dispose()
    {
        CultureInfo.CurrentCulture = previous;
        CultureInfo.CurrentUICulture = previousUi;
    }
}

/// <summary>
/// Records every connection attempt instead of sending it. Addresses in <see cref="Answers"/>
/// get that answer; every other address gets no answer.
/// </summary>
internal sealed class FakeProber : ITcpProber
{
    private int running;

    public Dictionary<IPAddress, TcpProbeResult> Answers { get; } = [];

    public ConcurrentQueue<(IPAddress Address, int Port, TimeSpan Timeout)> Attempts { get; } = new();

    public TimeSpan Delay { get; init; }

    public TcpProbeResult Default { get; init; } = TcpProbeResult.NoAnswer;

    public int MaxRunning { get; private set; }

    private readonly ConcurrentQueue<(int Index, int Running)> starts = new();

    private int started;

    private readonly Dictionary<IPAddress, int> perAddress = [];

    /// <summary>The most attempts open at once on one address.</summary>
    public int MaxRunningOnOneAddress { get; private set; }

    /// <summary>The most attempts open at once among those started after the first <paramref name="skip"/>.</summary>
    public int MaxRunningAfter(int skip) => starts.Where(s => s.Index > skip).Max(s => s.Running);

    /// <summary>Answers for one port of one address, before <see cref="Answers"/>.</summary>
    public Dictionary<(IPAddress Address, int Port), TcpProbeResult> PortAnswers { get; } = [];

    public FakeProber Open(string address, params int[] ports)
    {
        foreach (var port in ports)
        {
            PortAnswers[(IPAddress.Parse(address), port)] = TcpProbeResult.Open;
        }

        return this;
    }

    public FakeProber Answer(string address, TcpProbeResult result = TcpProbeResult.Closed)
    {
        Answers[IPAddress.Parse(address)] = result;
        return this;
    }

    public async Task<TcpProbeResult> ProbeAsync(IPAddress address, int port, TimeSpan timeout, CancellationToken cancellationToken)
    {
        Attempts.Enqueue((address, port, timeout));
        var now = Interlocked.Increment(ref running);
        starts.Enqueue((Interlocked.Increment(ref started), now));
        int onAddress;
        lock (perAddress)
        {
            onAddress = perAddress[address] = perAddress.GetValueOrDefault(address) + 1;
            MaxRunningOnOneAddress = Math.Max(MaxRunningOnOneAddress, onAddress);
        }
        lock (Answers)
        {
            MaxRunning = Math.Max(MaxRunning, now);
        }

        try
        {
            // Like the real prober, a stopped sweep stops the attempt.
            await Task.Delay(Delay, cancellationToken);
        }
        finally
        {
            Interlocked.Decrement(ref running);
            lock (perAddress)
            {
                perAddress[address]--;
            }
        }

        return PortAnswers.TryGetValue((address, port), out var byPort) ? byPort : Answers.GetValueOrDefault(address, Default);
    }
}

/// <summary>A neighbour table in memory, or one that cannot be read.</summary>
internal sealed class FakeNeighbors : INeighborSource
{
    private readonly Neighbor[] entries;

    public FakeNeighbors(params (string Address, string Mac)[] entries) =>
        this.entries = [.. entries.Select(e => new Neighbor(IPAddress.Parse(e.Address), Mac(e.Mac)))];

    public Exception? Failure { get; init; }

    /// <summary>When set, read n (from 1) gives this answer instead: entries, or null to fail with <see cref="Failure"/>.</summary>
    public Func<int, (string Address, string Mac)[]?>? PerRead { get; init; }

    public int Reads { get; private set; }

    public Task<IReadOnlyList<Neighbor>> ReadAsync(CancellationToken cancellationToken)
    {
        Reads++;
        if (PerRead is not null)
        {
            var answer = PerRead(Reads);
            return answer is null
                ? Task.FromException<IReadOnlyList<Neighbor>>(Failure!)
                : Task.FromResult<IReadOnlyList<Neighbor>>([.. answer.Select(e => new Neighbor(IPAddress.Parse(e.Address), Mac(e.Mac)))]);
        }

        return Failure is null ? Task.FromResult<IReadOnlyList<Neighbor>>(entries) : Task.FromException<IReadOnlyList<Neighbor>>(Failure);
    }

    public static PhysicalAddress Mac(string text) =>
        NeighborTable.TryParseMac(text, out var mac) ? mac : throw new ArgumentException(text);
}
