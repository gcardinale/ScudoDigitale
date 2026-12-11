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

using ScudoDigitale.Core;

namespace ScudoDigitale.Checks.Network.Tests;

public sealed class LocalNetworkScopeGuardTests
{
    [Theory]
    [InlineData("192.168.1.0/24")]
    [InlineData("192.168.1.0/25")]
    [InlineData("192.168.1.42")]
    [InlineData("10.0.4.0/22")]
    [InlineData("10.0.5.0/24")]
    public async Task IsAuthorizedAsync_WhenRangeIsInsideAnAttachedPrivateNetwork_ShouldAuthorize(string range)
    {
        var guard = Guard("192.168.1.0/24", "10.0.4.0/22");

        Assert.True(await guard.IsAuthorizedAsync(Network(range), TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("192.168.2.0/24")]
    [InlineData("192.168.0.0/23")]
    [InlineData("10.0.0.0/22")]
    [InlineData("172.16.0.0/24")]
    public async Task IsAuthorizedAsync_WhenRangeIsNotInsideAnAttachedNetwork_ShouldRefuse(string range)
    {
        var guard = Guard("192.168.1.0/24", "10.0.4.0/22");

        Assert.False(await guard.IsAuthorizedAsync(Network(range), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task IsAuthorizedAsync_WhenSizeIsAtTheLimit_ShouldAcceptSlash22AndRefuseSlash21()
    {
        // Both sides of the limit, on a computer whose own network is larger than both.
        var guard = Guard("10.0.0.0/16");

        Assert.True(await guard.IsAuthorizedAsync(Network("10.0.0.0/22"), TestContext.Current.CancellationToken));
        Assert.False(await guard.IsAuthorizedAsync(Network("10.0.0.0/21"), TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("100.64.0.0/24", "100.64.0.0/10")]
    [InlineData("203.0.113.0/24", "203.0.113.0/24")]
    [InlineData("169.254.10.0/24", "169.254.0.0/16")]
    public async Task IsAuthorizedAsync_WhenAttachedNetworkIsNotPrivate_ShouldRefuse(string range, string attached)
    {
        // Carrier-grade NAT, public and link-local networks are attached, but they are not the user's LAN.
        var guard = Guard(attached);

        Assert.False(await guard.IsAuthorizedAsync(Network(range), TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData(TargetKind.Domain, "example.com")]
    [InlineData(TargetKind.Website, "https://192.168.1.1")]
    [InlineData(TargetKind.LocalMachine, "192.168.1.0/24")]
    [InlineData(TargetKind.Network, "192.168.1.0/24x")]
    [InlineData(TargetKind.Network, "192.168.1.1/24")]
    public async Task IsAuthorizedAsync_WhenTargetIsNotAValidNetworkRange_ShouldRefuseWithoutReadingAdapters(TargetKind kind, string value)
    {
        var source = new FakeSubnets("192.168.1.0/24");
        var guard = new LocalNetworkScopeGuard(source);

        Assert.False(await guard.IsAuthorizedAsync(new Target(kind, value), TestContext.Current.CancellationToken));
        Assert.Equal(0, source.Calls);
    }

    [Fact]
    public async Task IsAuthorizedAsync_WhenNoNetworkIsAttached_ShouldRefuse()
    {
        Assert.False(await Guard().IsAuthorizedAsync(Network("192.168.1.0/24"), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task IsAuthorizedAsync_WhenComputerChangesNetwork_ShouldReadAdaptersAgain()
    {
        var source = new FakeSubnets("192.168.1.0/24");
        var guard = new LocalNetworkScopeGuard(source);
        Assert.True(await guard.IsAuthorizedAsync(Network("192.168.1.0/24"), TestContext.Current.CancellationToken));

        source.Set("192.168.50.0/24");

        Assert.False(await guard.IsAuthorizedAsync(Network("192.168.1.0/24"), TestContext.Current.CancellationToken));
        Assert.Equal(2, source.Calls);
    }

    [Fact]
    public async Task IsAuthorizedAsync_WhenCancelled_ShouldThrowWithoutReadingAdapters()
    {
        var source = new FakeSubnets("192.168.1.0/24");
        var guard = new LocalNetworkScopeGuard(source);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => guard.IsAuthorizedAsync(Network("192.168.1.0/24"), new CancellationToken(canceled: true)));
        Assert.Equal(0, source.Calls);
    }

    [Fact]
    public async Task IsAuthorizedAsync_WhenTargetIsNull_ShouldThrow()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(
            () => Guard().IsAuthorizedAsync(null!, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Constructor_WhenSourceIsNull_ShouldThrow()
    {
        Assert.Throws<ArgumentNullException>(() => new LocalNetworkScopeGuard(null!));
    }

    [Fact]
    public async Task RunAsync_WhenEngineUsesTheGuard_ShouldRunActiveChecksOnlyOnTheLocalNetwork()
    {
        // The junction with the engine: the guard decides, the engine skips what the guard refuses.
        var engine = new CheckEngine(Guard("192.168.1.0/24"));
        var check = new ActiveNetworkCheck();
        var scope = new ScopeDeclaration(
            "Mario Rossi",
            OperatorRole.Owner,
            [Network("192.168.1.0/24"), Network("192.168.2.0/24")],
            new DateTimeOffset(2026, 12, 9, 10, 0, 0, TimeSpan.Zero));

        var runs = await engine.RunAsync([check], Profile.Individual(), scope, TestContext.Current.CancellationToken);

        Assert.IsType<CheckResult.Executed>(runs[0].Result);
        Assert.IsType<CheckResult.Skipped>(runs[1].Result);
        Assert.Equal(["192.168.1.0/24"], check.Probed);
    }

    [Fact]
    public async Task RunAsync_WhenAdaptersCannotBeRead_ShouldSkipTheActiveCheck()
    {
        var engine = new CheckEngine(new LocalNetworkScopeGuard(new ThrowingSubnets()));
        var check = new ActiveNetworkCheck();
        var scope = new ScopeDeclaration(
            "Mario Rossi",
            OperatorRole.Owner,
            [Network("192.168.1.0/24")],
            new DateTimeOffset(2026, 12, 9, 10, 0, 0, TimeSpan.Zero));

        var runs = await engine.RunAsync([check], Profile.Individual(), scope, TestContext.Current.CancellationToken);

        Assert.IsType<CheckResult.Skipped>(runs[0].Result);
        Assert.Empty(check.Probed);
    }

    private static Target Network(string value) => new(TargetKind.Network, value);

    private static LocalNetworkScopeGuard Guard(params string[] attached) => new(new FakeSubnets(attached));

    private sealed class FakeSubnets(params string[] ranges) : ILocalSubnetSource
    {
        private string[] ranges = ranges;

        public int Calls { get; private set; }

        public void Set(params string[] value) => ranges = value;

        public IReadOnlyList<LocalNetwork> GetNetworks()
        {
            Calls++;
            return [.. ranges.Select(r => new LocalNetwork(Ipv4Range.TryParse(r, out var range) ? range : throw new ArgumentException(r), "eth0", string.Empty))];
        }
    }

    private sealed class ThrowingSubnets : ILocalSubnetSource
    {
        public IReadOnlyList<LocalNetwork> GetNetworks() => throw new InvalidOperationException("adapters unavailable");
    }

    private sealed class ActiveNetworkCheck : ICheck
    {
        public List<string> Probed { get; } = [];

        public string Id => "NET-TEST-001";

        public string Title => "Active test check";

        public CheckArea Area => CheckArea.Network;

        public TargetKind AppliesTo => TargetKind.Network;

        public ScopeRequirement Scope => ScopeRequirement.ActiveOwnedOnly;

        public Task<CheckResult> RunAsync(CheckContext context, CancellationToken cancellationToken)
        {
            lock (Probed)
            {
                Probed.Add(context.Target.Value);
            }

            return Task.FromResult<CheckResult>(new CheckResult.Executed([]));
        }
    }
}
