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

namespace ScudoDigitale.Checks.Network.Tests;

public sealed class NetworkCheckOptionsTests
{
    [Fact]
    public void Defaults_WhenNothingIsSet_ShouldBeCautious()
    {
        var options = new NetworkCheckOptions();

        Assert.Equal(80, options.DiscoveryPort);
        Assert.Equal(TimeSpan.FromMilliseconds(500), options.ConnectTimeout);
        Assert.Equal(64, options.MaxConcurrentConnections);
        Assert.Equal(TimeSpan.FromSeconds(1), options.SettleDelay);
        Assert.Equal(8, options.MaxConnectionsPerDevice);
    }

    [Fact]
    public void ReadTimeoutAndAnswerWait_WhenNothingIsSet_ShouldBeTwoSecondsAndOne() =>
        Assert.Equal((TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(1)), (new NetworkCheckOptions().ReadTimeout, new NetworkCheckOptions().AnswerWait));

    [Theory]
    [InlineData(1)]
    [InlineData(10_000)]
    public void ReadTimeoutAndAnswerWait_WhenInRange_ShouldBeKept(int milliseconds)
    {
        var value = TimeSpan.FromMilliseconds(milliseconds);
        var options = new NetworkCheckOptions { ReadTimeout = value, AnswerWait = value };

        Assert.Equal((value, value), (options.ReadTimeout, options.AnswerWait));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(10_001)]
    public void ReadTimeoutAndAnswerWait_WhenOutOfRange_ShouldThrow(int milliseconds)
    {
        var value = TimeSpan.FromMilliseconds(milliseconds);

        Assert.Throws<ArgumentOutOfRangeException>(() => new NetworkCheckOptions { ReadTimeout = value });
        Assert.Throws<ArgumentOutOfRangeException>(() => new NetworkCheckOptions { AnswerWait = value });
    }

    [Theory]
    [InlineData(1, true)]
    [InlineData(30 * 60 * 1000, true)]
    [InlineData(30 * 60 * 1000 + 1, false)]
    [InlineData(0, false)]
    public void PortScanBudget_WhenSet_ShouldAcceptUpToHalfAnHourSoTheChecksStayUnderTheEngineLimit(int milliseconds, bool kept)
    {
        var value = TimeSpan.FromMilliseconds(milliseconds);

        if (kept)
        {
            Assert.Equal(value, new NetworkCheckOptions { PortScanBudget = value }.PortScanBudget);
        }
        else
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => new NetworkCheckOptions { PortScanBudget = value });
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(64)]
    public void MaxConnectionsPerDevice_WhenInRange_ShouldBeKept(int value) =>
        Assert.Equal(value, new NetworkCheckOptions { MaxConnectionsPerDevice = value }.MaxConnectionsPerDevice);

    [Theory]
    [InlineData(0)]
    [InlineData(65)]
    public void MaxConnectionsPerDevice_WhenOutOfRange_ShouldThrow(int value) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new NetworkCheckOptions { MaxConnectionsPerDevice = value });

    [Theory]
    [InlineData(1)]
    [InlineData(65535)]
    public void DiscoveryPort_WhenInRange_ShouldBeKept(int port) =>
        Assert.Equal(port, new NetworkCheckOptions { DiscoveryPort = port }.DiscoveryPort);

    [Theory]
    [InlineData(0)]
    [InlineData(65536)]
    public void DiscoveryPort_WhenOutOfRange_ShouldThrow(int port) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new NetworkCheckOptions { DiscoveryPort = port });

    [Theory]
    [InlineData(1)]
    [InlineData(10_000)]
    public void ConnectTimeout_WhenInRange_ShouldBeKept(int milliseconds) =>
        Assert.Equal(TimeSpan.FromMilliseconds(milliseconds), new NetworkCheckOptions { ConnectTimeout = TimeSpan.FromMilliseconds(milliseconds) }.ConnectTimeout);

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(10_001)]
    public void ConnectTimeout_WhenOutOfRange_ShouldThrow(int milliseconds) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new NetworkCheckOptions { ConnectTimeout = TimeSpan.FromMilliseconds(milliseconds) });

    [Theory]
    [InlineData(1)]
    [InlineData(256)]
    public void MaxConcurrentConnections_WhenInRange_ShouldBeKept(int value) =>
        Assert.Equal(value, new NetworkCheckOptions { MaxConcurrentConnections = value }.MaxConcurrentConnections);

    [Theory]
    [InlineData(0)]
    [InlineData(257)]
    public void MaxConcurrentConnections_WhenOutOfRange_ShouldThrow(int value) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new NetworkCheckOptions { MaxConcurrentConnections = value });

    [Theory]
    [InlineData(0)]
    [InlineData(10_000)]
    public void SettleDelay_WhenInRange_ShouldBeKept(int milliseconds) =>
        Assert.Equal(TimeSpan.FromMilliseconds(milliseconds), new NetworkCheckOptions { SettleDelay = TimeSpan.FromMilliseconds(milliseconds) }.SettleDelay);

    [Theory]
    [InlineData(-1)]
    [InlineData(10_001)]
    public void SettleDelay_WhenOutOfRange_ShouldThrow(int milliseconds) =>
        Assert.Throws<ArgumentOutOfRangeException>(() => new NetworkCheckOptions { SettleDelay = TimeSpan.FromMilliseconds(milliseconds) });
}
