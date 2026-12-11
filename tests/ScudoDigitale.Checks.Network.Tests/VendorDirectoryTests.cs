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

namespace ScudoDigitale.Checks.Network.Tests;

public sealed class VendorDirectoryTests
{
    private static readonly DateTimeOffset Downloaded = new(2026, 12, 11, 11, 37, 0, TimeSpan.FromHours(1));

    [Theory]
    [InlineData("08:16:05:25:44:70", "Vodafone Italia S.p.A.")]
    [InlineData("78:72:64:41:c3:35", "Seven Bits Maker")]
    [InlineData("78:72:64:af:00:01", "Twenty Eight Bits Maker")]
    [InlineData("78:72:64:af:00:99", "Twenty Eight Bits Maker")]
    [InlineData("70:b3:d5:12:34:56", "Thirty Six Bits Maker")]
    [InlineData("70:b3:d5:12:45:00", null)]
    [InlineData("00:00:01:00:00:01", null)]
    public void Find_WhenPrefixesOverlap_ShouldPreferTheLongest(string mac, string? expected)
    {
        using var folder = new TemporaryFolder();
        var directory = Saved(
            folder,
            new VendorEntry("081605", "Vodafone Italia S.p.A."),
            new VendorEntry("787264", "Twenty Four Bits Maker"),
            new VendorEntry("7872644", "Seven Bits Maker"),
            new VendorEntry("787264A", "Twenty Eight Bits Maker"),
            new VendorEntry("70B3D5123", "Thirty Six Bits Maker"));

        // 78:72:64:4… is the 28-bit block "7872644"; 78:72:64:a… is "787264A".
        Assert.Equal(expected, directory.Find(FakeNeighbors.Mac(mac)));
    }

    [Fact]
    public void Find_WhenTheAddressIsRandomized_ShouldNameNoMaker()
    {
        using var folder = new TemporaryFolder();

        // 0a: the "locally administered" bit is set, so the first bytes are not a maker's.
        Assert.Null(Saved(folder, new VendorEntry("0A1605", "Somebody")).Find(FakeNeighbors.Mac("0a:16:05:00:00:01")));
    }

    [Fact]
    public void WriteAndLoad_WhenRoundTripped_ShouldKeepEntriesDateAndOneEntryPerPrefix()
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, "sub", VendorDirectory.FileName);

        var written = VendorDirectory.Write(path, [new VendorEntry("081605", "First"), new VendorEntry("081605", "Second"), new VendorEntry("00206B", "KONICA MINOLTA")], Downloaded);
        var loaded = VendorDirectory.Load(path)!;

        Assert.Equal(2, written);
        Assert.Equal(2, loaded.Count);
        Assert.Equal(Downloaded, loaded.DownloadedAt);
        Assert.Equal("First", loaded.Find(FakeNeighbors.Mac("08:16:05:00:00:01")));
        Assert.Equal([path], Directory.GetFiles(Path.GetDirectoryName(path)!));
    }

    [Fact]
    public void Write_WhenTheEntriesFailHalfway_ShouldKeepThePreviousList()
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, VendorDirectory.FileName);
        VendorDirectory.Write(path, [new VendorEntry("081605", "Vodafone")], Downloaded);

        Assert.Throws<InvalidOperationException>(() => VendorDirectory.Write(path, Failing(), Downloaded.AddDays(1)));

        Assert.Equal(Downloaded, VendorDirectory.Load(path)!.DownloadedAt);
    }

    [Fact]
    public void Write_WhenTheDiskWriteFailsHalfway_ShouldKeepThePreviousListAndLeaveNothingBehind()
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, VendorDirectory.FileName);
        VendorDirectory.Write(path, [new VendorEntry("081605", "Vodafone")], Downloaded);
        var many = Enumerable.Range(0, 5000).Select(i => new VendorEntry(i.ToString("X6", CultureInfo.InvariantCulture), "Maker " + i));

        // A lone surrogate cannot be written as UTF-8: the write stops after thousands of lines.
        Assert.Throws<System.Text.EncoderFallbackException>(() => VendorDirectory.Write(path, [.. many, new VendorEntry("FFFFFF", "Broken \uD800")], Downloaded.AddDays(1)));

        Assert.Equal(Downloaded, VendorDirectory.Load(path)!.DownloadedAt);
        Assert.Equal([path], Directory.GetFiles(folder.Path));
    }

    [Fact]
    public void Load_WhenTheFileIsMissing_ShouldReturnNull()
    {
        using var folder = new TemporaryFolder();

        Assert.Null(VendorDirectory.Load(Path.Combine(folder.Path, VendorDirectory.FileName)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("081605\tVodafone\n")]
    [InlineData("# Scudo Digitale - makers of network devices, from the IEEE Registration Authority. Downloaded yesterday\n")]
    [InlineData("# Scudo Digitale - makers of network devices, from the IEEE Registration Authority. Downloaded 2026-12-11T10:37:00.0000000+00:00\n")]
    [InlineData("# Scudo Digitale - makers of network devices, from the IEEE Registration Authority. Downloaded 2026-12-11T10:37:00.0000000+00:00\n08160G\tNot hex\n081605\t\u0007\u001b\n")]
    public void Load_WhenTheFileIsNotAListOfMakers_ShouldReturnNull(string content)
    {
        using var folder = new TemporaryFolder();
        Directory.CreateDirectory(folder.Path);
        var path = Path.Combine(folder.Path, VendorDirectory.FileName);
        File.WriteAllText(path, content);

        Assert.Null(VendorDirectory.Load(path));
    }

    [Fact]
    public void Load_WhenSomeLinesAreDamaged_ShouldKeepTheGoodOnes()
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, VendorDirectory.FileName);
        VendorDirectory.Write(path, [new VendorEntry("081605", "Vodafone")], Downloaded);
        File.AppendAllLines(path, ["0816\tShort", "08160599999\tLong", "00206B\t", "no tab here", "\tNo prefix", "00206G\tNot hex", "00206b\t\u001b[31mKonica\u0007  Minolta", "48EA62\tHP"]);

        var loaded = VendorDirectory.Load(path)!;

        Assert.Equal(3, loaded.Count);
        Assert.Equal("[31mKonica Minolta", loaded.Find(FakeNeighbors.Mac("00:20:6b:4b:5d:ab")));
    }

    [Theory]
    [InlineData(0, false)]
    [InlineData(1, true)]
    public void Load_WhenTheFileIsLargerThanAnyListOfMakers_ShouldNotReadIt(long over, bool refused)
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, VendorDirectory.FileName);
        VendorDirectory.Write(path, [new VendorEntry("081605", "Vodafone")], Downloaded);
        using (var file = new FileStream(path, FileMode.Open, FileAccess.Write))
        {
            // Padded with zeros after the last line: a line that is not a maker.
            file.SetLength(VendorDirectory.MaxFileBytes + over);
        }

        Assert.Equal(refused, VendorDirectory.Load(path) is null);
    }

    [Fact]
    public void Write_WhenAnotherUpdateIsWritingAtTheSameTime_ShouldUseItsOwnTemporaryFile()
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, VendorDirectory.FileName);
        Directory.CreateDirectory(folder.Path);

        // The other update holds the temporary file a single shared name would give.
        using (var other = new FileStream(path + ".new", FileMode.Create, FileAccess.Write, FileShare.None))
        {
            VendorDirectory.Write(path, [new VendorEntry("081605", "Vodafone")], Downloaded);
        }

        Assert.Equal("Vodafone", VendorDirectory.Load(path)!.Find(FakeNeighbors.Mac("08:16:05:00:00:01")));
        Assert.Equal([path, path + ".new"], Directory.GetFiles(folder.Path).Order(StringComparer.Ordinal));
    }

    [Fact]
    public void Methods_WhenGivenNull_ShouldThrow()
    {
        using var folder = new TemporaryFolder();
        var directory = Saved(folder, new VendorEntry("081605", "Vodafone"));

        Assert.Throws<ArgumentNullException>(() => directory.Find(null!));
        Assert.Throws<ArgumentNullException>(() => VendorDirectory.Load(null!));
        Assert.Throws<ArgumentNullException>(() => VendorDirectory.Write(null!, [], Downloaded));
        Assert.Throws<ArgumentNullException>(() => VendorDirectory.Write("x", null!, Downloaded));
    }

    [Fact]
    public void DataFolder_WhenRead_ShouldBeTheProgramFolderInTheUserData()
    {
        Assert.Equal("ScudoDigitale", Path.GetFileName(ScudoDigitale.Core.DataFolder.Path));
        Assert.True(Path.IsPathRooted(ScudoDigitale.Core.DataFolder.Path), ScudoDigitale.Core.DataFolder.Path.ToString(CultureInfo.InvariantCulture));
    }

    internal static VendorDirectory Saved(TemporaryFolder folder, params VendorEntry[] entries)
    {
        var path = Path.Combine(folder.Path, VendorDirectory.FileName);
        VendorDirectory.Write(path, entries, Downloaded);
        return VendorDirectory.Load(path)!;
    }

    private static IEnumerable<VendorEntry> Failing()
    {
        yield return new VendorEntry("00206B", "Konica");
        throw new InvalidOperationException("disk gone");
    }
}
