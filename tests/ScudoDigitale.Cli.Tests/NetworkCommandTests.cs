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
using ScudoDigitale.Checks.Network;
using ScudoDigitale.Core;

namespace ScudoDigitale.Cli.Tests;

/// <summary><c>scudo scan --network</c>: choice of the network, confirmation and scope guard (ADR-009).</summary>
public sealed class NetworkCommandTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 11, 10, 0, 0, TimeSpan.FromHours(1));

    [Fact]
    public async Task Scan_WhenNetworkHasNoValueAndOneNetworkFits_ShouldShowItsAdapterAskAndCheckIt()
    {
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks(("192.168.1.0/24", "Wi-Fi", "Intel(R) Wi-Fi 6E AX211"), ("10.0.0.0/16", "Ethernet", "Realtek"));

        using var culture = new UiCulture("en-US");
        SeenOptions.Clear();
        var (exitCode, output, error) = await RunAsync(attached, [check], "y\n", "scan", "--network");

        Assert.Equal(0, exitCode);
        Assert.Empty(error);
        Assert.Contains("Network to check: 192.168.1.0/24. Adapters of this computer on it:\n  - \"Wi-Fi\" (Intel(R) Wi-Fi 6E AX211)\nOn every device found, 94 common ports will be tried with a TCP connection. Of the open ones, the greeting of the service is read and web servers are asked for their headers only; every device is asked for its name (mDNS, SSDP) and routers for the ports they forward (UPnP, read-only queries). No password is tried and nothing is changed.\nCheck this network?", Normalize(output), StringComparison.Ordinal);
        Assert.DoesNotContain("industrial", output, StringComparison.Ordinal);
        Assert.False(Assert.Single(SeenOptions).IncludeIndustrialPorts);
        Assert.DoesNotContain("Realtek", output, StringComparison.Ordinal);
        Assert.Contains("Answer yes only if it is yours or you are authorized to check it. [y/N]", output, StringComparison.Ordinal);
        Assert.DoesNotContain("WARNING", output, StringComparison.Ordinal);
        Assert.Contains("Checking 192.168.1.0/24 (Local network, 1 checks)", output, StringComparison.Ordinal);
        Assert.Contains("an attached network is not necessarily yours", output, StringComparison.Ordinal);
        Assert.Contains("== Local network — 192.168.1.0/24 ==", output, StringComparison.Ordinal);
        Assert.Equal(["Network:192.168.1.0/24"], check.Targets);
    }

    [Fact]
    public async Task Scan_WhenAdapterLooksLikeAVpn_ShouldWarnBeforeAsking()
    {
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks(("10.212.134.0/24", "Ethernet 3", "Fortinet SSL VPN Virtual Ethernet Adapter"));

        using var culture = new UiCulture("it-IT");
        var (exitCode, output, _) = await RunAsync(attached, [check], "sì\n", "scan", "--network");

        Assert.Equal(0, exitCode);
        var text = Normalize(output);
        Assert.Contains(
            "Rete da controllare: 10.212.134.0/24. Schede di questo computer su questa rete:\n  - «Ethernet 3» (Fortinet SSL VPN Virtual Ethernet Adapter)\n  ATTENZIONE: una scheda su questa rete sembra una VPN.",
            text,
            StringComparison.Ordinal);
        Assert.True(text.IndexOf("ATTENZIONE", StringComparison.Ordinal) < text.IndexOf("[s/N]", StringComparison.Ordinal));
        Assert.Contains("== Rete locale — 10.212.134.0/24 ==", output, StringComparison.Ordinal);
        Assert.Single(check.Targets);
    }

    [Theory]
    [InlineData("n\n")]
    [InlineData("\n")]
    [InlineData("")]
    [InlineData("maybe\n")]
    public async Task Scan_WhenOperatorDoesNotConfirm_ShouldStopBeforeAnyCheck(string answer)
    {
        var check = new ActiveNetworkCheck();

        using var culture = new UiCulture("en-US");
        var (exitCode, _, error) = await RunAsync(new FakeNetworks(("192.168.1.0/24", "Wi-Fi", string.Empty)), [check], answer, "scan", "--network", "192.168.1.0/24");

        Assert.Equal(ScanCommand.NetworkNotConfirmed, exitCode);
        Assert.Contains("The network was not confirmed: nothing was checked.", error, StringComparison.Ordinal);
        Assert.Empty(check.Targets);
    }

    [Theory]
    [InlineData("Y")]
    [InlineData(" yes ")]
    [InlineData("s")]
    [InlineData("SI")]
    public async Task Scan_WhenAnswerIsYesInEnglishOrItalian_ShouldCheckTheNetwork(string answer)
    {
        var check = new ActiveNetworkCheck();

        using var culture = new UiCulture("en-US");
        var (exitCode, _, _) = await RunAsync(new FakeNetworks(("192.168.1.0/24", "Wi-Fi", string.Empty)), [check], answer + "\n", "scan", "--network", "192.168.1.0/24");

        Assert.Equal(0, exitCode);
        Assert.Single(check.Targets);
    }

    [Fact]
    public async Task Scan_WhenYesIsGiven_ShouldNotAskButStillShowAdapterAndWarning()
    {
        var check = new ActiveNetworkCheck();
        var input = new CountingReader();

        using var culture = new UiCulture("en-US");
        var (exitCode, output, _) = await RunAsync(new FakeNetworks(("192.168.1.0/24", "wg0", "wg0")), [check], input, "scan", "--network", "192.168.1.0/24", "--yes");

        Assert.Equal(0, exitCode);
        Assert.Equal(0, input.Reads);
        Assert.DoesNotContain("[y/N]", output, StringComparison.Ordinal);
        // A description equal to the name is not repeated.
        Assert.Contains("  - \"wg0\"\n", Normalize(output), StringComparison.Ordinal);
        Assert.Contains("WARNING: an adapter on this network looks like a VPN.", output, StringComparison.Ordinal);
        Assert.Single(check.Targets);
    }

    [Theory]
    [InlineData("192.168.1.300", "'192.168.1.300' is not a network")]
    [InlineData("192.168.1.1/24", "'192.168.1.1/24' is not a network")]
    [InlineData("8.8.8.0/24", "8.8.8.0/24 is not a private network")]
    [InlineData("100.64.0.0/24", "100.64.0.0/24 is not a private network")]
    [InlineData("10.0.0.0/21", "10.0.0.0/21 has more than 1024 addresses")]
    [InlineData("192.168.5.0/24", "192.168.5.0/24 is not a network this computer is attached to. Attached networks: 192.168.1.0/24 (adapter Wi-Fi), 10.0.0.0/16 (adapter Ethernet).")]
    public async Task Scan_WhenNetworkCannotBeChecked_ShouldRefuseBeforeAskingAnything(string value, string expected)
    {
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks(("192.168.1.0/24", "Wi-Fi", string.Empty), ("10.0.0.0/16", "Ethernet", string.Empty));

        using var culture = new UiCulture("en-US");
        var (exitCode, output, error) = await RunAsync(attached, [check], "y\n", "scan", "--network", value);

        Assert.Equal(ScanCommand.InvalidInput, exitCode);
        Assert.Contains(expected, error, StringComparison.Ordinal);
        Assert.Empty(output);
        Assert.Empty(check.Targets);
    }

    [Fact]
    public async Task Scan_WhenNetworksTogetherExceed1024Addresses_ShouldRefuseTheRun()
    {
        // Each /22 passes the guard on its own: only the total says the run is too large (ADR-009).
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks(("10.0.0.0/16", "Ethernet", string.Empty));

        using var culture = new UiCulture("en-US");
        var (exitCode, _, error) = await RunAsync(attached, [check], "y\n", "scan", "--network", "10.0.0.0/22", "--network", "10.0.4.0/24");

        Assert.Equal(ScanCommand.InvalidInput, exitCode);
        Assert.Contains("Together the networks have 1280 addresses: at most 1024 can be checked in one run.", error, StringComparison.Ordinal);
        Assert.Empty(check.Targets);
    }

    [Fact]
    public async Task Scan_WhenNetworksOverlap_ShouldMergeThemAndCountEachAddressOnce()
    {
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks(("10.0.0.0/16", "Ethernet", string.Empty));

        using var culture = new UiCulture("en-US");
        var (exitCode, _, _) = await RunAsync(
            attached,
            [check],
            "y\n",
            "scan", "--network", "10.0.1.0/24", "--network", "10.0.0.0/22", "--network", "10.0.0.0/22", "--network", "10.0.2.7");

        Assert.Equal(0, exitCode);
        Assert.Equal(["Network:10.0.0.0/22"], check.Targets);
    }

    [Fact]
    public async Task Scan_WhenNoAttachedNetworkFitsWhole_ShouldAskForAPartOfOne()
    {
        using var culture = new UiCulture("en-US");
        var (exitCode, _, error) = await RunAsync(new FakeNetworks(("10.0.0.0/16", "Ethernet", string.Empty)), [], "y\n", "scan", "--network");

        Assert.Equal(ScanCommand.InvalidInput, exitCode);
        Assert.Contains("No network of this computer can be checked as a whole", error, StringComparison.Ordinal);
        Assert.Contains("Attached networks: 10.0.0.0/16 (adapter Ethernet).", error, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("10.10.100.12/32")]
    [InlineData("10.10.100.12/31")]
    public async Task Scan_WhenAVpnGivesASingleAddress_ShouldStillProposeTheHomeNetwork(string vpn)
    {
        // FortiClient on 11/12/2026: a /32 on "Ethernet 5", the office networks only behind routes.
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks((vpn, "Ethernet 5", "Fortinet Virtual Ethernet Adapter (NDIS 6.30)"), ("192.168.0.0/24", "Wi-Fi", string.Empty));

        using var culture = new UiCulture("en-US");
        var (exitCode, output, _) = await RunAsync(attached, [check], "y\n", "scan", "--network");

        Assert.Equal(0, exitCode);
        Assert.Equal(["Network:192.168.0.0/24"], check.Targets);
        Assert.DoesNotContain("WARNING", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scan_WhenTheOnlyNetworkHasFourAddresses_ShouldStillProposeIt()
    {
        // The other side of the threshold: a /30 has two hosts besides this computer's address.
        var check = new ActiveNetworkCheck();

        using var culture = new UiCulture("en-US");
        var (exitCode, _, _) = await RunAsync(new FakeNetworks(("10.0.0.4/30", "Ethernet", string.Empty)), [check], "y\n", "scan", "--network");

        Assert.Equal(0, exitCode);
        Assert.Equal(["Network:10.0.0.4/30"], check.Targets);
    }

    [Fact]
    public async Task Scan_WhenASingleAddressIsGivenExplicitly_ShouldAcceptItWithItsAdapter()
    {
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks(("10.10.100.12/32", "Ethernet 5", "Fortinet Virtual Ethernet Adapter (NDIS 6.30)"));

        using var culture = new UiCulture("en-US");
        var (exitCode, output, _) = await RunAsync(attached, [check], "y\n", "scan", "--network", "10.10.100.12");

        Assert.Equal(0, exitCode);
        Assert.Contains("WARNING: an adapter on this network looks like a VPN.", output, StringComparison.Ordinal);
        Assert.Equal(["Network:10.10.100.12/32"], check.Targets);
    }

    [Fact]
    public async Task Scan_WhenTheOnlySmallNetworkIsPublic_ShouldNotProposeIt()
    {
        // A computer with a public address (a server, some business lines) is not on a local network.
        var check = new ActiveNetworkCheck();

        using var culture = new UiCulture("en-US");
        var (exitCode, _, error) = await RunAsync(new FakeNetworks(("203.0.113.0/24", "Ethernet", string.Empty)), [check], "y\n", "scan", "--network");

        Assert.Equal(ScanCommand.InvalidInput, exitCode);
        Assert.Contains("No network of this computer can be checked as a whole", error, StringComparison.Ordinal);
        Assert.Empty(check.Targets);
    }

    [Fact]
    public async Task Scan_WhenNoNetworkIsAttached_ShouldSaySo()
    {
        using var culture = new UiCulture("en-US");
        var (exitCode, _, error) = await RunAsync(new FakeNetworks(), [], "y\n", "scan", "--network");

        Assert.Equal(ScanCommand.InvalidInput, exitCode);
        Assert.Contains("Attached networks: this computer is not attached to any network.", error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scan_WhenSeveralNetworksFit_ShouldAskWhichOneInsteadOfCheckingThemAll()
    {
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks(("192.168.1.0/24", "Wi-Fi", string.Empty), ("172.20.112.0/20", "vEthernet (WSL)", string.Empty), ("10.8.0.0/24", "OpenVPN", string.Empty));

        using var culture = new UiCulture("en-US");
        var (exitCode, _, error) = await RunAsync(attached, [check], "y\n", "scan", "--network");

        Assert.Equal(ScanCommand.InvalidInput, exitCode);
        Assert.Contains("more than one network: 192.168.1.0/24 (adapter Wi-Fi), 10.8.0.0/24 (adapter OpenVPN). Choose which one", error, StringComparison.Ordinal);
        Assert.Empty(check.Targets);
    }

    [Fact]
    public async Task Scan_WhenComputerLeavesTheNetworkAfterTheConfirmation_ShouldNotRunTheActiveCheck()
    {
        // The guard reads the adapters again before the check: the choice made at the start does not authorize it.
        var check = new ActiveNetworkCheck();
        // Read 1: selection; read 2: the check after the confirmation; read 3: the guard, when the computer has left.
        var attached = new FakeNetworks(("192.168.1.0/24", "Wi-Fi", string.Empty)) { ChangeAfterReads = 2 };

        using var culture = new UiCulture("en-US");
        var (exitCode, output, _) = await RunAsync(attached, [check], "y\n", "scan", "--network", "192.168.1.0/24");

        Assert.Equal(0, exitCode);
        Assert.Empty(check.Targets);
        Assert.Contains("-- NET-TEST-001", output, StringComparison.Ordinal);
        Assert.True(attached.Reads >= 3);
    }

    [Fact]
    public async Task Scan_WhenVpnSharesTheRangeOfTheWifi_ShouldListBothAdaptersAndWarn()
    {
        // The VPN is listed after the Wi-Fi: it must not be hidden behind it (independent review, 11/12/2026).
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks(("192.168.1.0/24", "Wi-Fi", string.Empty), ("192.168.1.0/24", "Ethernet 3", "TAP-Windows Adapter V9"));

        using var culture = new UiCulture("en-US");
        var (exitCode, output, _) = await RunAsync(attached, [check], "y\n", "scan", "--network");

        Assert.Equal(0, exitCode);
        Assert.Contains("  - \"Wi-Fi\"\n  - \"Ethernet 3\" (TAP-Windows Adapter V9)\n  WARNING:", Normalize(output), StringComparison.Ordinal);
        Assert.Equal(["Network:192.168.1.0/24"], check.Targets);
    }

    [Fact]
    public async Task Scan_WhenAVpnHoldsPartOfTheRequestedNetwork_ShouldListItAndWarn()
    {
        var attached = new FakeNetworks(("192.168.1.0/24", "Wi-Fi", string.Empty), ("192.168.1.128/25", "ProtonVPN", string.Empty), ("192.168.2.0/24", "OpenVPN", string.Empty));

        using var culture = new UiCulture("en-US");
        var (_, output, _) = await RunAsync(attached, [], "y\n", "scan", "--network", "192.168.1.0/24");

        Assert.Contains("  - \"Wi-Fi\"\n  - \"ProtonVPN\"\n  WARNING:", Normalize(output), StringComparison.Ordinal);
        Assert.DoesNotContain("OpenVPN", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scan_WhenAVpnComesUpWhileTheQuestionWaits_ShouldCheckNothing()
    {
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks(("192.168.1.0/24", "Wi-Fi", string.Empty))
        {
            ChangeAfterReads = 1,
            Later = [("192.168.1.0/24", "Wi-Fi", string.Empty), ("192.168.1.0/24", "Ethernet 3", "Fortinet SSL VPN Virtual Ethernet Adapter")],
        };

        using var culture = new UiCulture("en-US");
        var (exitCode, _, error) = await RunAsync(attached, [check], "y\n", "scan", "--network", "192.168.1.0/24");

        Assert.Equal(ScanCommand.NetworkNotConfirmed, exitCode);
        Assert.Contains("The adapters on 192.168.1.0/24 changed after the confirmation: nothing was checked.", error, StringComparison.Ordinal);
        Assert.Empty(check.Targets);
    }

    [Fact]
    public async Task Scan_WhenTheAdapterGoesAwayWhileTheQuestionWaits_ShouldCheckNothing()
    {
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks(("192.168.1.0/24", "Wi-Fi", string.Empty)) { ChangeAfterReads = 1 };

        using var culture = new UiCulture("en-US");
        var (exitCode, _, error) = await RunAsync(attached, [check], "y\n", "scan", "--network");

        Assert.Equal(ScanCommand.NetworkNotConfirmed, exitCode);
        Assert.Contains("changed after the confirmation", error, StringComparison.Ordinal);
        Assert.Empty(check.Targets);
    }

    [Fact]
    public async Task Scan_WhenSeveralNetworksAreConfirmed_ShouldAskInThePlural()
    {
        var attached = new FakeNetworks(("10.0.0.0/16", "Ethernet", string.Empty));

        using var culture = new UiCulture("it-IT");
        var (exitCode, output, _) = await RunAsync(attached, [], "s\n", "scan", "--network", "10.0.1.0/24", "--network", "10.0.3.0/24");

        Assert.Equal(0, exitCode);
        Assert.Contains("Controllare queste reti?", output, StringComparison.Ordinal);
        Assert.Contains("al massimo 1024 indirizzi", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scan_WhenAdaptersCannotBeRead_ShouldSaySoInsteadOfCrashing()
    {
        var check = new ActiveNetworkCheck();

        using var culture = new UiCulture("en-US");
        var (exitCode, output, error) = await RunAsync(new FakeNetworks { ChangeAfterReads = 0, Failure = new InvalidOperationException("adapters unavailable") }, [check], "y\n", "scan", "--network");

        Assert.Equal(ScanCommand.InvalidInput, exitCode);
        Assert.Equal("The network adapters of this computer could not be read: adapters unavailable", error.Trim());
        Assert.Empty(output);
        Assert.Empty(check.Targets);
    }

    [Fact]
    public async Task Scan_WhenAdaptersCannotBeReadAfterTheConfirmation_ShouldCheckNothing()
    {
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks(("192.168.1.0/24", "Wi-Fi", string.Empty)) { ChangeAfterReads = 1, Failure = new InvalidOperationException("adapters unavailable") };

        using var culture = new UiCulture("en-US");
        var (exitCode, _, error) = await RunAsync(attached, [check], "y\n", "scan", "--network");

        Assert.Equal(ScanCommand.NetworkNotConfirmed, exitCode);
        Assert.Contains("could not be read: adapters unavailable", error, StringComparison.Ordinal);
        Assert.Empty(check.Targets);
    }

    [Fact]
    public async Task Help_WhenAsked_ShouldDescribeNetworkWithTheLimitsOfTheGuard()
    {
        using var culture = new UiCulture("en-US");
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        await CliApp.RunAsync(["scan", "--help"], output, TextWriter.Null, Services(new FakeNetworks(), null, new StringReader(string.Empty)), TestContext.Current.CancellationToken);

        var help = string.Join(' ', output.ToString().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        Assert.Contains("the only attached network that is private and at most /22 is proposed", help, StringComparison.Ordinal);
        Assert.Contains("at most /22 (1024 addresses)", help, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Scan_WhenNetworkIsNotAsked_ShouldNeitherReadTheAdaptersNorBuildNetworkChecks()
    {
        var attached = new FakeNetworks(("192.168.1.0/24", "Wi-Fi", string.Empty));
        var built = 0;

        using var culture = new UiCulture("en-US");
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        var services = Services(attached, () =>
        {
            built++;
            return [new ActiveNetworkCheck()];
        }, new StringReader(string.Empty));
        var exitCode = await CliApp.RunAsync(["scan", "--mail", "example.com"], output, TextWriter.Null, services, TestContext.Current.CancellationToken);

        Assert.Equal(0, exitCode);
        Assert.Equal(0, built);
        Assert.Equal(0, attached.Reads);
    }

    [Fact]
    public async Task Scan_WhenNoNetworkCheckExistsYet_ShouldStillDeclareTheNetwork()
    {
        var attached = new FakeNetworks(("192.168.1.0/24", "Wi-Fi", string.Empty));

        using var culture = new UiCulture("en-US");
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        var services = Services(attached, null, new StringReader("y\n"));
        var exitCode = await CliApp.RunAsync(["scan", "--network", "192.168.1.0/24"], output, TextWriter.Null, services, TestContext.Current.CancellationToken);

        Assert.Equal(0, exitCode);
        Assert.Contains("Checking 192.168.1.0/24 (Local network, 0 checks)", output.ToString(), StringComparison.Ordinal);
    }

    private static string Normalize(string text) => text.Replace("\r\n", "\n", StringComparison.Ordinal);

    private static Task<(int ExitCode, string Output, string Error)> RunAsync(FakeNetworks attached, ICheck[] checks, string input, params string[] args) =>
        RunAsync(attached, checks, new StringReader(input), args);

    private static async Task<(int ExitCode, string Output, string Error)> RunAsync(FakeNetworks attached, ICheck[] checks, TextReader input, params string[] args)
    {
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        using var error = new StringWriter(CultureInfo.InvariantCulture);
        var exitCode = await CliApp.RunAsync(args, output, error, Services(attached, () => checks, input), TestContext.Current.CancellationToken);

        // The banner is printed only once the request is valid: an empty output means nothing was declared.
        var text = output.ToString();
        return (exitCode, text.Contains(Attribution.Banner, StringComparison.Ordinal) ? text : string.Empty, error.ToString());
    }

    /// <summary>The options the network checks were built with; the tests of a class run one at a time.</summary>
    private static readonly System.Collections.Concurrent.ConcurrentQueue<ScudoDigitale.Checks.Network.NetworkCheckOptions> SeenOptions = new();

    [Theory]
    [InlineData("y\n", "--industrial")]
    [InlineData("", "--industrial", "--yes")]
    public async Task Scan_WhenIndustrialPortsAreAsked_ShouldWarnEvenWithYesAndPassTheOption(string answer, params string[] extra)
    {
        var check = new ActiveNetworkCheck();
        var attached = new FakeNetworks(("192.168.1.0/24", "Wi-Fi", "Intel(R) Wi-Fi 6E AX211"));
        SeenOptions.Clear();

        using var culture = new UiCulture("it-IT");
        var (exitCode, output, _) = await RunAsync(attached, [check], answer, ["scan", "--network", .. extra]);

        Assert.Equal(0, exitCode);
        Assert.Contains("Su ogni dispositivo trovato verranno provate 99 porte comuni con una connessione TCP. Delle porte aperte si legge il messaggio di benvenuto", output, StringComparison.Ordinal);
        Assert.Contains("Attenzione: verranno provate anche le porte dei dispositivi industriali.", output, StringComparison.Ordinal);
        Assert.True(Assert.Single(SeenOptions).IncludeIndustrialPorts);
    }

    private static CliServices Services(FakeNetworks attached, Func<IReadOnlyList<ICheck>>? networkChecks, TextReader input) =>
        new(_ => [], _ => [], _ => null, () => Now, () => "tester", input, attached, networkChecks is null ? null : options =>
        {
            SeenOptions.Enqueue(options);
            return networkChecks();
        });

    /// <summary>
    /// Attached networks. After <see cref="ChangeAfterReads"/> reads the computer has <see cref="Later"/>
    /// instead (none by default), or fails with <see cref="Failure"/> when it is set.
    /// </summary>
    private sealed class FakeNetworks(params (string Range, string Name, string Description)[] networks) : ILocalSubnetSource
    {
        public int ChangeAfterReads { get; init; } = int.MaxValue;

        public (string Range, string Name, string Description)[] Later { get; init; } = [];

        public Exception? Failure { get; init; }

        public int Reads { get; private set; }

        public IReadOnlyList<LocalNetwork> GetNetworks()
        {
            Reads++;
            if (Reads <= ChangeAfterReads)
            {
                return Build(networks);
            }

            return Failure is null ? Build(Later) : throw Failure;
        }

        private static LocalNetwork[] Build((string Range, string Name, string Description)[] list) =>
            [.. list.Select(n => new LocalNetwork(Ipv4Range.TryParse(n.Range, out var range) ? range : throw new ArgumentException(n.Range), n.Name, n.Description))];
    }

    /// <summary>An input that records whether anything was read from it.</summary>
    private sealed class CountingReader : TextReader
    {
        public int Reads { get; private set; }

        public override string? ReadLine()
        {
            Reads++;
            return null;
        }
    }

    /// <summary>An active check on the local network that records where it ran.</summary>
    private sealed class ActiveNetworkCheck : ICheck
    {
        public List<string> Targets { get; } = [];

        public string Id => "NET-TEST-001";

        public string Title => "Active network test";

        public CheckArea Area => CheckArea.Network;

        public TargetKind AppliesTo => TargetKind.Network;

        public ScopeRequirement Scope => ScopeRequirement.ActiveOwnedOnly;

        public Task<CheckResult> RunAsync(CheckContext context, CancellationToken cancellationToken)
        {
            lock (Targets)
            {
                Targets.Add(context.Target.ToString());
            }

            return Task.FromResult<CheckResult>(new CheckResult.Executed([]));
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
