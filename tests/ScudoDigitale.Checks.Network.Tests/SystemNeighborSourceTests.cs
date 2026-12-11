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

using System.Runtime.InteropServices;

namespace ScudoDigitale.Checks.Network.Tests;

public sealed class SystemNeighborSourceTests
{
    [Fact]
    public void SourceFor_WhenLinux_ShouldReadTheKernelFile()
    {
        Assert.Equal(new SystemNeighborSource.NeighborTableSource("/proc/net/arp", null), SystemNeighborSource.SourceFor(OSPlatform.Linux, "unused"));
    }

    [Fact]
    public void SourceFor_WhenWindows_ShouldRunArpFromTheSystemFolder()
    {
        var source = SystemNeighborSource.SourceFor(OSPlatform.Windows, Path.Combine("C:", "Windows", "System32"));

        Assert.Equal(Path.Combine("C:", "Windows", "System32", "arp.exe"), source!.Path);
        Assert.Equal("-a", source.Arguments);
    }

    [Fact]
    public void SourceFor_WhenMacOs_ShouldRunArpByItsFullPathWithoutNames()
    {
        Assert.Equal(new SystemNeighborSource.NeighborTableSource("/usr/sbin/arp", "-an"), SystemNeighborSource.SourceFor(OSPlatform.OSX, "unused"));
    }

    [Fact]
    public void SourceFor_WhenAnotherSystem_ShouldSayItIsNotSupported()
    {
        Assert.Null(SystemNeighborSource.SourceFor(OSPlatform.FreeBSD, "unused"));
    }

    [Fact]
    public async Task ReadAsync_WhenRunOnThisComputer_ShouldReadTheTableWithoutSendingAnything()
    {
        // Reads the table the system already has; the entries depend on the machine.
        var entries = await new SystemNeighborSource().ReadAsync(TestContext.Current.CancellationToken);

        Assert.All(entries, e => Assert.True(NeighborTable.IsUnicast(e.Mac)));
    }

    [Fact]
    public async Task RunAsync_WhenTheProgramPrints_ShouldReturnWhatItPrinted()
    {
        var (path, arguments) = Shell("echo printed");

        var output = await SystemNeighborSource.RunAsync(path, arguments, TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        Assert.Equal("printed", output.Trim());
    }

    [Fact]
    public async Task RunAsync_WhenTheProgramPrintsAndFails_ShouldStillReturnWhatItPrinted()
    {
        // arp -a ends with code 1 on Windows when one of the interfaces has no entries.
        var (path, arguments) = OperatingSystem.IsWindows() ? Shell("echo partial& exit 1") : Shell("echo partial; exit 1");

        var output = await SystemNeighborSource.RunAsync(path, arguments, TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);

        Assert.Equal("partial", output.Trim());
    }

    [Fact]
    public async Task RunAsync_WhenTheProgramFailsSilently_ShouldSayWhy()
    {
        var (path, arguments) = Shell("exit 3");
        using var culture = new UiCulture("en-US");

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => SystemNeighborSource.RunAsync(path, arguments, TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken));

        Assert.Contains("ended with code 3", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WhenTheProgramDoesNotEnd_ShouldStopItAndSaySo()
    {
        var (path, arguments) = Sleep();
        using var culture = new UiCulture("it-IT");

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => SystemNeighborSource.RunAsync(path, arguments, TimeSpan.FromMilliseconds(300), TestContext.Current.CancellationToken));

        Assert.Contains("non ha risposto entro 0,3 secondi", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAsync_WhenTheUserStops_ShouldStopTheProgramAndThrow()
    {
        var (path, arguments) = Sleep();
        using var stop = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => SystemNeighborSource.RunAsync(path, arguments, TimeSpan.FromSeconds(30), stop.Token));
    }

    private static (string Path, string Arguments) Shell(string command) =>
        OperatingSystem.IsWindows()
            ? (Path.Combine(Environment.SystemDirectory, "cmd.exe"), $"/c {command}")
            : ("/bin/sh", $"-c \"{command}\"");

    /// <summary>Waits about ten seconds; on Windows by pinging this computer's own loopback address.</summary>
    private static (string Path, string Arguments) Sleep() =>
        OperatingSystem.IsWindows() ? Shell("ping -n 10 127.0.0.1 >nul") : Shell("sleep 10");
}
