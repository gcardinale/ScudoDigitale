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

namespace ScudoDigitale.Checks.Network;

/// <summary>
/// Limits of the network checks. The defaults are cautious: one connection attempt per address,
/// at most 64 at a time, so that a <c>/22</c> is swept in a few seconds without flooding fragile
/// home devices.
/// </summary>
public sealed record NetworkCheckOptions
{
    private readonly int discoveryPort = 80;
    private readonly TimeSpan connectTimeout = TimeSpan.FromMilliseconds(500);
    private readonly int maxConcurrentConnections = 64;
    private readonly TimeSpan settleDelay = TimeSpan.FromSeconds(1);
    private readonly int maxConnectionsPerDevice = 8;

    /// <summary>
    /// The TCP port of the connection attempt sent to every address to find the devices. Default 80.
    /// Any port works: the attempt makes the system ask on the network who has the address (ARP),
    /// and the answer lands in the ARP table even when nothing listens on the port.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is outside 1-65535.</exception>
    public int DiscoveryPort
    {
        get => discoveryPort;
        init => discoveryPort = value is >= 1 and <= 65535
            ? value
            : throw new ArgumentOutOfRangeException(nameof(DiscoveryPort), value, "Must be from 1 to 65535.");
    }

    /// <summary>How long one connection attempt waits for an answer. Default 500 ms, at most 10 seconds.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is zero, negative or above 10 seconds.</exception>
    public TimeSpan ConnectTimeout
    {
        get => connectTimeout;
        init => connectTimeout = value > TimeSpan.Zero && value <= TimeSpan.FromSeconds(10)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(ConnectTimeout), value, "Must be positive and at most 10 seconds.");
    }

    /// <summary>How many connection attempts may be open at the same time. Default 64, at most 256.</summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is outside 1-256.</exception>
    public int MaxConcurrentConnections
    {
        get => maxConcurrentConnections;
        init => maxConcurrentConnections = value is >= 1 and <= 256
            ? value
            : throw new ArgumentOutOfRangeException(nameof(MaxConcurrentConnections), value, "Must be from 1 to 256.");
    }

    /// <summary>
    /// How many connection attempts of the port check may be open on one device at the same time.
    /// Default 8, at most 64: printers, cameras and other small devices may stop answering when
    /// they get many connections at once.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is outside 1-64.</exception>
    public int MaxConnectionsPerDevice
    {
        get => maxConnectionsPerDevice;
        init => maxConnectionsPerDevice = value is >= 1 and <= 64
            ? value
            : throw new ArgumentOutOfRangeException(nameof(MaxConnectionsPerDevice), value, "Must be from 1 to 64.");
    }

    /// <summary>
    /// How long to wait after the last attempt before reading the ARP table, so that the late
    /// answers are in it. Default 1 second, at most 10 seconds; zero is allowed.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">The value is negative or above 10 seconds.</exception>
    public TimeSpan SettleDelay
    {
        get => settleDelay;
        init => settleDelay = value >= TimeSpan.Zero && value <= TimeSpan.FromSeconds(10)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(SettleDelay), value, "Must be from 0 to 10 seconds.");
    }
}
