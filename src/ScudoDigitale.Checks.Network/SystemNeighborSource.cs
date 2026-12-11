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

using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using ScudoDigitale.Checks.Network.Resources;

namespace ScudoDigitale.Checks.Network;

/// <summary>
/// Reads the neighbour table with what every system already has: the file <c>/proc/net/arp</c> on
/// Linux, the <c>arp</c> program on Windows and macOS, started by its full path so that a program
/// with the same name elsewhere on the PATH is never run.
/// </summary>
public sealed class SystemNeighborSource : INeighborSource
{
    private static readonly TimeSpan ProgramTimeout = TimeSpan.FromSeconds(10);

    /// <inheritdoc />
    public async Task<IReadOnlyList<Neighbor>> ReadAsync(CancellationToken cancellationToken)
    {
        var source = SourceFor(CurrentPlatform(), Environment.SystemDirectory)
            ?? throw new PlatformNotSupportedException("No known way to read the ARP table on this system.");
        var text = source.Arguments is null
            ? await File.ReadAllTextAsync(source.Path, cancellationToken).ConfigureAwait(false)
            : await RunAsync(source.Path, source.Arguments, ProgramTimeout, cancellationToken).ConfigureAwait(false);
        return NeighborTable.Parse(text);
    }

    /// <summary>Where the table comes from on a system.</summary>
    /// <param name="platform">The system.</param>
    /// <param name="systemDirectory">The Windows system folder (<c>C:\Windows\System32</c>).</param>
    /// <returns>A file to read (no arguments) or a program to run; <see langword="null"/> when the system is not supported.</returns>
    internal static NeighborTableSource? SourceFor(OSPlatform platform, string systemDirectory)
    {
        if (platform == OSPlatform.Linux)
        {
            return new("/proc/net/arp", null);
        }

        if (platform == OSPlatform.Windows)
        {
            return new(Path.Combine(systemDirectory, "arp.exe"), "-a");
        }

        return platform == OSPlatform.OSX ? new("/usr/sbin/arp", "-an") : null;
    }

    private static OSPlatform CurrentPlatform() =>
        new[] { OSPlatform.Linux, OSPlatform.Windows, OSPlatform.OSX }.FirstOrDefault(RuntimeInformation.IsOSPlatform, OSPlatform.Create("other"));

    /// <summary>
    /// Runs the program and returns what it prints. Its input is closed at once: a program that
    /// inherited this process's input could wait on it forever.
    /// </summary>
    /// <param name="path">Full path of the program.</param>
    /// <param name="arguments">Its arguments.</param>
    /// <param name="timeout">How long it may run; then it is stopped.</param>
    /// <param name="cancellationToken">Stops the program and the wait.</param>
    /// <returns>What the program printed.</returns>
    /// <exception cref="InvalidOperationException">The program printed nothing and failed, or did not end in time; the message is localized.</exception>
    internal static async Task<string> RunAsync(string path, string arguments, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var start = new ProcessStartInfo(path, arguments)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        using var process = Process.Start(start) ?? throw new InvalidOperationException(Format(Strings.TableProgramNotStarted, path));
        process.StandardInput.Close();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        var output = process.StandardOutput.ReadToEndAsync(limit.Token);
        var error = process.StandardError.ReadToEndAsync(limit.Token);
        try
        {
            await process.WaitForExitAsync(limit.Token).ConfigureAwait(false);
            return process.ExitCode == 0 || (await output.ConfigureAwait(false)).Length > 0
                ? await output.ConfigureAwait(false)
                : throw new InvalidOperationException(Format(Strings.TableProgramFailed, path, process.ExitCode, (await error.ConfigureAwait(false)).Trim()));
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            Observe(output);
            Observe(error);
            cancellationToken.ThrowIfCancellationRequested();
            throw new InvalidOperationException(Format(Strings.TableProgramTimedOut, path, timeout.TotalSeconds));
        }
    }

    /// <summary>Observes a read that is given up, so that its failure is not reported as an unobserved exception.</summary>
    private static void Observe(Task task) =>
        _ = task.ContinueWith(t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

    private static string Format(string format, params object?[] arguments) =>
        string.Format(CultureInfo.CurrentCulture, format, arguments);

    /// <summary>A file to read or a program to run to get the neighbour table.</summary>
    /// <param name="Path">Full path of the file or of the program.</param>
    /// <param name="Arguments">Arguments of the program; <see langword="null"/> for a file.</param>
    internal sealed record NeighborTableSource(string Path, string? Arguments);
}
