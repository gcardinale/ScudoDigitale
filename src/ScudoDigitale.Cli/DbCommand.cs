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

using System.CommandLine;
using System.Globalization;
using ScudoDigitale.Checks.Network;
using ScudoDigitale.Cli.Resources;
using ScudoDigitale.Core;

namespace ScudoDigitale.Cli;

/// <summary>
/// <c>scudo db update</c>: downloads, on the user's request only, the public data the checks use
/// offline. Today the list of makers of network devices from the IEEE (ADR-010); the CVE database
/// of v1.0 will be added here.
/// </summary>
internal static class DbCommand
{
    /// <summary>Exit code when a download failed; the previous data is kept.</summary>
    public const int DownloadFailed = 5;

    /// <summary>Builds the <c>db</c> command with its <c>update</c> subcommand.</summary>
    /// <param name="services">Download client, data folder and clock.</param>
    /// <returns>The command.</returns>
    public static Command Create(CliServices services)
    {
        var update = new Command("update", Strings.DbUpdateDescription);
        update.SetAction((parseResult, cancellationToken) => UpdateAsync(parseResult.InvocationConfiguration, services, cancellationToken));
        return new Command("db", Strings.DbDescription) { update };
    }

    /// <summary>
    /// The client of the real downloads: it says who is downloading, gives up after two minutes
    /// per list and follows no redirection, so that it contacts only the declared IEEE addresses.
    /// </summary>
    /// <returns>A new client.</returns>
    internal static HttpClient CreateClient()
    {
        var http = new HttpClient(CreateHandler()) { Timeout = TimeSpan.FromMinutes(2) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"Mozilla/5.0 (compatible; ScudoDigitale/{ProgramVersion.Current}; +{Attribution.Website})");
        return http;
    }

    /// <summary>The connection handler of <see cref="CreateClient"/>.</summary>
    /// <returns>A handler that follows no redirection.</returns>
    internal static SocketsHttpHandler CreateHandler() => new() { AllowAutoRedirect = false };

    private static async Task<int> UpdateAsync(InvocationConfiguration console, CliServices services, CancellationToken cancellationToken)
    {
        var path = Path.Combine(services.DataFolder ?? DataFolder.Path, VendorDirectory.FileName);
        console.Output.WriteLine(Strings.VendorsDownloading);
        using var http = (services.CreateDownloadClient ?? CreateClient)();
        try
        {
            var count = await VendorRegistry.UpdateAsync(http, path, services.Now(), cancellationToken).ConfigureAwait(false);
            console.Output.WriteLine(string.Format(CultureInfo.CurrentCulture, Strings.VendorsUpdated, count, path));
            return 0;
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            console.Error.WriteLine(string.Format(CultureInfo.CurrentCulture, Strings.DbUpdateFailed, e.Message));
            return DownloadFailed;
        }
    }
}
