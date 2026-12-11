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

using System.Net;

namespace ScudoDigitale.Checks.Network.Tests;

public sealed class VendorRegistryTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 11, 11, 37, 0, TimeSpan.FromHours(1));

    private static readonly Uri MaL = VendorRegistry.Sources[0].Address;
    private static readonly Uri MaM = VendorRegistry.Sources[1].Address;
    private static readonly Uri MaS = VendorRegistry.Sources[2].Address;

    [Fact]
    public void Sources_WhenRead_ShouldBeTheThreeIeeeListsOverHttps()
    {
        Assert.Equal(
            [("https://standards-oui.ieee.org/oui/oui.csv", 6, 20_000), ("https://standards-oui.ieee.org/oui28/mam.csv", 7, 3_000), ("https://standards-oui.ieee.org/oui36/oui36.csv", 9, 3_000)],
            VendorRegistry.Sources.Select(s => (s.Address.ToString(), s.Digits, s.Minimum)));
    }

    [Fact]
    public void Parse_WhenTheListIsTheIeeeFormat_ShouldReadPrefixAndMaker()
    {
        const string csv = "Registry,Assignment,Organization Name,Organization Address\r\n"
            + "MA-L,081605,Vodafone Italia S.p.A.,Via Lorenteggio 240 Milano  IT 20147 \r\n"
            + "MA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",\"No.388 Ning Qiao Road,Jin Qiao Pudong Shanghai\"\r\n"
            + "MA-L,00206b,\"KONICA  MINOLTA\nHOLDINGS, INC.\",\"Tokyo\"\r\n"
            + "MA-L,AABBCC,\"The \"\"Quoted\"\" Maker\",Somewhere";

        Assert.Equal(
            [("081605", "Vodafone Italia S.p.A."), ("286FB9", "Nokia Shanghai Bell Co., Ltd."), ("00206B", "KONICA MINOLTA HOLDINGS, INC."), ("AABBCC", "The \"Quoted\" Maker")],
            VendorRegistry.Parse(csv, 6).Select(e => (e.Prefix, e.Name)));
    }

    [Fact]
    public void Parse_WhenAQuoteIsInsideAnUnquotedField_ShouldKeepItAsACharacter()
    {
        // A stray quote must not open a quoted field and swallow the rows after it.
        const string csv = "MA-L,081605,Maker 5\" Ltd,x\nMA-L,081606,Next Maker,x\n";

        Assert.Equal([("081605", "Maker 5\" Ltd"), ("081606", "Next Maker")], VendorRegistry.Parse(csv, 6).Select(e => (e.Prefix, e.Name)));
    }

    [Fact]
    public void Parse_WhenANameHoldsControlCharacters_ShouldDropThem()
    {
        Assert.Equal("[31mRed Maker", Assert.Single(VendorRegistry.Parse("MA-L,081605,\u001b[31mRed\u0000 Maker\u0007,x", 6)).Name);
    }

    [Theory]
    [InlineData("MA-L,08160,Short,x")]
    [InlineData("MA-L,0816055,Long,x")]
    [InlineData("MA-L,08160G,Not hex,x")]
    [InlineData("MA-L,081605,,x")]
    [InlineData("MA-L,081605,   ,x")]
    [InlineData("MA-L,787264,IEEE Registration Authority,x")]
    [InlineData("MA-L,787265,ieee registration authority,x")]
    [InlineData("MA-L,787266,Private,x")]
    [InlineData("MA-L,787267")]
    [InlineData("")]
    public void Parse_WhenARowIsNotAMaker_ShouldLeaveItOut(string row)
    {
        Assert.Empty(VendorRegistry.Parse(row, 6));
    }

    [Fact]
    public void Parse_WhenGivenNull_ShouldThrow()
    {
        Assert.Throws<ArgumentNullException>(() => VendorRegistry.Parse(null!, 6));
    }

    [Fact]
    public async Task UpdateAsync_WhenTheThreeListsDownload_ShouldSaveThemAsOne()
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, VendorDirectory.FileName);
        var handler = Complete();

        var count = await VendorRegistry.UpdateAsync(new HttpClient(handler), path, Now, TestContext.Current.CancellationToken);

        var saved = VendorDirectory.Load(path)!;
        Assert.Equal(26_000, count);
        Assert.Equal([MaL, MaM, MaS], handler.Requests);
        Assert.Equal(Now, saved.DownloadedAt);
        Assert.Equal("Seven Bits Maker", saved.Find(FakeNeighbors.Mac("78:72:64:41:c3:35")));
        Assert.Equal("Thirty Six Bits Maker", saved.Find(FakeNeighbors.Mac("70:b3:d5:12:34:56")));
    }

    [Fact]
    public async Task UpdateAsync_WhenAListIsMissing_ShouldNameItAndKeepThePreviousFile()
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, VendorDirectory.FileName);
        VendorDirectory.Write(path, [new VendorEntry("081605", "Old")], Now.AddDays(-30));
        var handler = Complete().With(MaS, "gone", HttpStatusCode.NotFound);

        using var culture = new UiCulture("en-US");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => VendorRegistry.UpdateAsync(new HttpClient(handler), path, Now, TestContext.Current.CancellationToken));

        Assert.Equal("https://standards-oui.ieee.org/oui36/oui36.csv could not be downloaded (HTTP 404). The previous list of makers, if any, is kept.", error.Message);
        Assert.Equal("Old", VendorDirectory.Load(path)!.Find(FakeNeighbors.Mac("08:16:05:00:00:01")));
    }

    [Fact]
    public async Task UpdateAsync_WhenTheConnectionFails_ShouldSayWhyInTheUserLanguage()
    {
        using var folder = new TemporaryFolder();
        var handler = Complete().Throwing(MaL, new HttpRequestException("No such host is known."));

        using var culture = new UiCulture("it-IT");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => VendorRegistry.UpdateAsync(new HttpClient(handler), Path.Combine(folder.Path, "v.tsv"), Now, TestContext.Current.CancellationToken));

        Assert.Equal("Non è stato possibile scaricare https://standards-oui.ieee.org/oui/oui.csv (No such host is known.). L'elenco dei produttori precedente, se c'è, resta in uso.", error.Message);
    }

    [Fact]
    public async Task UpdateAsync_WhenTheServerDoesNotAnswerInTime_ShouldSaySo()
    {
        using var folder = new TemporaryFolder();
        var handler = Complete().Throwing(MaM, new TaskCanceledException("timeout"));

        using var culture = new UiCulture("en-US");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => VendorRegistry.UpdateAsync(new HttpClient(handler), Path.Combine(folder.Path, "v.tsv"), Now, TestContext.Current.CancellationToken));

        Assert.Contains("mam.csv could not be downloaded (no answer in time)", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UpdateAsync_WhenAListHoldsNoMaker_ShouldSayTheFormatMayHaveChanged()
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, VendorDirectory.FileName);
        var handler = Complete().With(MaM, "<html>maintenance</html>");

        using var culture = new UiCulture("en-US");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => VendorRegistry.UpdateAsync(new HttpClient(handler), path, Now, TestContext.Current.CancellationToken));

        Assert.StartsWith("https://standards-oui.ieee.org/oui28/mam.csv was downloaded but holds only 0 makers in the expected format, fewer than 3000", error.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(path));
    }

    [Theory]
    [InlineData(0, true)]
    [InlineData(1, false)]
    public async Task UpdateAsync_WhenAListIsShorterThanItsMinimum_ShouldNotReplaceTheSavedOne(int missing, bool saved)
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, VendorDirectory.FileName);
        var handler = Complete().With(MaM, List(7, VendorRegistry.Sources[1].Minimum - missing));

        using var culture = new UiCulture("en-US");
        var update = VendorRegistry.UpdateAsync(new HttpClient(handler), path, Now, TestContext.Current.CancellationToken);

        if (saved)
        {
            await update;
        }
        else
        {
            var error = await Assert.ThrowsAsync<InvalidOperationException>(() => update);
            Assert.Contains("holds only 2999 makers in the expected format, fewer than 3000: the download may be incomplete", error.Message, StringComparison.Ordinal);
        }

        Assert.Equal(saved, File.Exists(path));
    }

    [Fact]
    public async Task UpdateAsync_WhenTheServerSaysTheListIsTooLarge_ShouldStopBeforeReadingIt()
    {
        using var folder = new TemporaryFolder();
        var handler = Complete();
        handler.Answers[MaL] = () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new EndlessContent(declaredLength: VendorRegistry.MaxListBytes + 1L) };

        using var culture = new UiCulture("en-US");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => VendorRegistry.UpdateAsync(new HttpClient(handler), Path.Combine(folder.Path, "v.tsv"), Now, TestContext.Current.CancellationToken));

        Assert.Equal("https://standards-oui.ieee.org/oui/oui.csv is larger than 32 MB, far more than a list of makers: it was not saved. The previous list of makers, if any, is kept.", error.Message);
    }

    [Theory]
    [InlineData(1000, false)]
    [InlineData(999, true)]
    public async Task UpdateAsync_WhenTheBodyGrowsPastTheLimitWithoutSayingSo_ShouldStopAtTheLimit(int limit, bool tooLarge)
    {
        using var folder = new TemporaryFolder();
        var handler = Complete();
        var body = "Registry,Assignment,Organization Name,Organization Address\n" + new string('x', 1000 - 59);
        handler.Answers[MaL] = () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new EndlessContent(declaredLength: null, text: body) };

        using var culture = new UiCulture("en-US");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => VendorRegistry.UpdateAsync(new HttpClient(handler), Path.Combine(folder.Path, "v.tsv"), Now, limit, TestContext.Current.CancellationToken));

        Assert.Equal(tooLarge, error.Message.Contains("is larger than", StringComparison.Ordinal));
    }

    [Fact]
    public async Task UpdateAsync_WhenTheListHasMoved_ShouldNotFollowItAndSayWhere()
    {
        using var folder = new TemporaryFolder();
        var handler = Complete();
        handler.Answers[MaM] = () =>
        {
            var moved = new HttpResponseMessage(HttpStatusCode.MovedPermanently);
            moved.Headers.Location = new Uri("https://cdn.example.org/mam.csv");
            return moved;
        };

        using var culture = new UiCulture("en-US");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => VendorRegistry.UpdateAsync(new HttpClient(handler), Path.Combine(folder.Path, "v.tsv"), Now, TestContext.Current.CancellationToken));

        Assert.StartsWith("https://standards-oui.ieee.org/oui28/mam.csv has moved to https://cdn.example.org/mam.csv. The program does not follow it", error.Message, StringComparison.Ordinal);
        Assert.Equal([MaL, MaM], handler.Requests);
    }

    [Fact]
    public async Task UpdateAsync_WhenAMoveHasNoNewAddress_ShouldGiveTheStatus()
    {
        using var folder = new TemporaryFolder();
        var handler = Complete().With(MaL, string.Empty, HttpStatusCode.Found);

        using var culture = new UiCulture("en-US");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => VendorRegistry.UpdateAsync(new HttpClient(handler), Path.Combine(folder.Path, "v.tsv"), Now, TestContext.Current.CancellationToken));

        Assert.StartsWith("https://standards-oui.ieee.org/oui/oui.csv could not be downloaded (HTTP 302).", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UpdateAsync_WhenAClientFollowedARedirectToAnotherSite_ShouldRefuseWhatItGot()
    {
        using var folder = new TemporaryFolder();
        var handler = Complete();
        handler.Answers[MaS] = () => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(List(9, 3000)),
            RequestMessage = new HttpRequestMessage(HttpMethod.Get, "https://cdn.example.org/oui36.csv"),
        };

        using var culture = new UiCulture("en-US");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => VendorRegistry.UpdateAsync(new HttpClient(handler), Path.Combine(folder.Path, "v.tsv"), Now, TestContext.Current.CancellationToken));

        Assert.StartsWith("https://standards-oui.ieee.org/oui36/oui36.csv has moved to https://cdn.example.org/oui36.csv.", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UpdateAsync_WhenTheBodyStopsComing_ShouldGiveUpAtTheClientTimeout()
    {
        using var folder = new TemporaryFolder();
        var handler = Complete();
        handler.Answers[MaL] = () => new HttpResponseMessage(HttpStatusCode.OK) { Content = new EndlessContent(declaredLength: null, text: "Registry,", stall: true) };

        using var culture = new UiCulture("en-US");
        var update = VendorRegistry.UpdateAsync(new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(300) }, Path.Combine(folder.Path, "v.tsv"), Now, TestContext.Current.CancellationToken);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => update.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken));

        Assert.Contains("oui.csv could not be downloaded (no answer in time)", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task UpdateAsync_WhenTheUserStops_ShouldThrowWithoutSaving()
    {
        using var folder = new TemporaryFolder();
        var path = Path.Combine(folder.Path, VendorDirectory.FileName);
        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => VendorRegistry.UpdateAsync(new HttpClient(Complete()), path, Now, stop.Token));
        Assert.False(File.Exists(path));
    }

    [Fact]
    public async Task UpdateAsync_WhenGivenNull_ShouldThrow()
    {
        await Assert.ThrowsAsync<ArgumentNullException>(() => VendorRegistry.UpdateAsync(null!, "x", Now, TestContext.Current.CancellationToken));
        await Assert.ThrowsAsync<ArgumentNullException>(() => VendorRegistry.UpdateAsync(new HttpClient(Complete()), null!, Now, TestContext.Current.CancellationToken));
    }

    /// <summary>The three lists, each just long enough to be accepted, with a few known makers.</summary>
    internal static FakeHttpHandler Complete() =>
        new FakeHttpHandler()
            .With(MaL, List(6, 20_000, "MA-L,081605,Vodafone Italia S.p.A.,Milano", "MA-L,787264,IEEE Registration Authority,Piscataway"))
            .With(MaM, List(7, 3_000, "MA-M,7872644,Seven Bits Maker,x"))
            .With(MaS, List(9, 3_000, "MA-S,70B3D5123,Thirty Six Bits Maker,x"));

    /// <summary>An IEEE list holding <paramref name="makers"/> makers: the given rows first, then made-up ones.</summary>
    internal static string List(int digits, int makers, params string[] rows)
    {
        var known = VendorRegistry.Parse(string.Join('\n', rows), digits).Count;
        var filler = Enumerable.Range(0, makers - known).Select(i => $"X,F{i.ToString($"X{digits - 1}", System.Globalization.CultureInfo.InvariantCulture)},Maker {i},x");
        return string.Join('\n', ["Registry,Assignment,Organization Name,Organization Address", .. rows, .. filler]) + "\n";
    }

    /// <summary>A body that may declare a length, and may stop sending without ending.</summary>
    private sealed class EndlessContent(long? declaredLength, string text = "", bool stall = false) : HttpContent
    {
        protected override async Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context) =>
            await stream.WriteAsync(System.Text.Encoding.UTF8.GetBytes(text));

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromResult<Stream>(new Body(System.Text.Encoding.UTF8.GetBytes(text), stall));

        protected override bool TryComputeLength(out long length)
        {
            length = declaredLength ?? 0;
            return declaredLength is not null;
        }

        private sealed class Body(byte[] bytes, bool stall) : MemoryStream(bytes)
        {
            public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                var read = await base.ReadAsync(buffer, cancellationToken);
                if (read == 0 && stall)
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }

                return read;
            }
        }
    }
}
