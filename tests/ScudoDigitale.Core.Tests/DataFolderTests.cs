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

namespace ScudoDigitale.Core.Tests;

public sealed class DataFolderTests
{
    private static readonly string Temporary = Path.GetTempPath();

    [Fact]
    public void Resolve_WhenTheSystemNamesAFullPath_ShouldUseIt()
    {
        var applicationData = Path.Combine(Temporary, "apps");

        Assert.Equal(Path.Combine(applicationData, "ScudoDigitale"), DataFolder.Resolve(applicationData, Path.Combine(Temporary, "other")));
    }

    [Theory]
    [InlineData("")]
    [InlineData("relative")]
    public void Resolve_WhenTheSystemNamesNoFullPath_ShouldUseTheTemporaryFolder(string applicationData)
    {
        // A Linux service started without HOME: the folder must not depend on the current folder.
        Assert.Equal(Path.Combine(Temporary, "ScudoDigitale"), DataFolder.Resolve(applicationData, Temporary));
    }

    [Fact]
    public void Path_WhenRead_ShouldBeAFullPathEndingWithTheProgramName()
    {
        Assert.True(Path.IsPathFullyQualified(DataFolder.Path));
        Assert.Equal("ScudoDigitale", Path.GetFileName(DataFolder.Path));
    }
}
