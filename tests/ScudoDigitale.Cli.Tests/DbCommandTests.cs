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

using System.Globalization;
using System.Net;
using ScudoDigitale.Checks.Network;
using ScudoDigitale.Core;

namespace ScudoDigitale.Cli.Tests;

/// <summary>The downloads are answered from memory: nothing goes to the network.</summary>
public sealed class DbCommandTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 11, 11, 37, 0, TimeSpan.FromHours(1));

    private readonly string folder = Path.Combine(Path.GetTempPath(), "scudo-cli-tests-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        if (Directory.Exists(folder))
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public async Task DbUpdate_WhenTheListsDownload_ShouldSaveTheMakersAndSayWhere()
    {
        var handler = new Lists();

        using var culture = new UiCulture("it-IT");
        var (exitCode, output, error) = await RunAsync(handler, "db", "update");

        var path = Path.Combine(folder, VendorDirectory.FileName);
        Assert.Equal(0, exitCode);
        Assert.Empty(error);
        Assert.Equal($"Scaricamento dall'IEEE dell'elenco dei produttori dei dispositivi di rete…{Environment.NewLine}Elenco dei produttori aggiornato: 26000 prefissi, salvati in {path}.{Environment.NewLine}", output);
        Assert.Equal(Now, VendorDirectory.Load(path)!.DownloadedAt);
        Assert.Equal(3, handler.Requests);
    }

    [Fact]
    public async Task DbUpdate_WhenADownloadFails_ShouldExitWithFiveAndKeepThePreviousList()
    {
        var path = Path.Combine(folder, VendorDirectory.FileName);
        VendorDirectory.Write(path, [new VendorEntry("081605", "Old")], Now.AddDays(-30));

        using var culture = new UiCulture("en-US");
        var (exitCode, _, error) = await RunAsync(new Lists { Failing = true }, "db", "update");

        Assert.Equal(DbCommand.DownloadFailed, exitCode);
        Assert.StartsWith("Update failed: https://standards-oui.ieee.org/oui/oui.csv could not be downloaded (HTTP 503).", error, StringComparison.Ordinal);
        Assert.Equal(Now.AddDays(-30), VendorDirectory.Load(path)!.DownloadedAt);
    }

    [Fact]
    public async Task DbUpdate_WhenTheFolderCannotBeWritten_ShouldExitWithFive()
    {
        // A file where the data folder should be.
        File.WriteAllText(folder, "not a folder");
        try
        {
            using var culture = new UiCulture("en-US");
            var (exitCode, _, error) = await RunAsync(new Lists(), "db", "update");

            Assert.Equal(DbCommand.DownloadFailed, exitCode);
            Assert.StartsWith("Update failed: ", error, StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(folder);
        }
    }

    [Fact]
    public async Task DbUpdateHelp_WhenAsked_ShouldSayItIsTheOnlyCommandThatConnectsToTheIeee()
    {
        using var culture = new UiCulture("en-US");
        var (exitCode, output, _) = await RunAsync(new Lists(), "db", "update", "--help");

        Assert.Equal(0, exitCode);
        Assert.Contains("It is the only command that connects to the IEEE", output, StringComparison.Ordinal);
    }

    [Fact]
    public void CreateClient_WhenBuilt_ShouldSayWhoIsDownloadingAndNotWaitForever()
    {
        using var http = DbCommand.CreateClient();

        Assert.Equal(TimeSpan.FromMinutes(2), http.Timeout);
        Assert.Contains($"ScudoDigitale/{ProgramVersion.Current}; +{Attribution.Website}", http.DefaultRequestHeaders.UserAgent.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void CreateHandler_WhenBuilt_ShouldFollowNoRedirection()
    {
        using var handler = DbCommand.CreateHandler();

        Assert.False(handler.AllowAutoRedirect);
    }

    private async Task<(int ExitCode, string Output, string Error)> RunAsync(Lists handler, params string[] args)
    {
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        using var error = new StringWriter(CultureInfo.InvariantCulture);
        var services = new CliServices(_ => [], _ => [], _ => null, () => Now, () => "tester", CreateDownloadClient: () => new HttpClient(handler), DataFolder: folder);
        var exitCode = await CliApp.RunAsync(args, output, error, services, TestContext.Current.CancellationToken);
        return (exitCode, output.ToString(), error.ToString());
    }

    private sealed class Lists : HttpMessageHandler
    {
        public bool Failing { get; init; }

        public int Requests { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests++;
            if (Failing)
            {
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
            }

            var (_, digits, minimum) = VendorRegistry.Sources.Single(s => s.Address == request.RequestUri);
            var rows = Enumerable.Range(0, minimum).Select(i => $"X,{i.ToString($"X{digits}", CultureInfo.InvariantCulture)},Maker {i},x");
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(string.Join('\n', ["Registry,Assignment,Organization Name,Organization Address", .. rows])) });
        }
    }

    private sealed class UiCulture : IDisposable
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
}
