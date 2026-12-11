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
using System.Text;
using ScudoDigitale.Checks.Network.Resources;

namespace ScudoDigitale.Checks.Network;

/// <summary>
/// Downloads the three lists of the IEEE Registration Authority and saves them as one
/// <see cref="VendorDirectory"/> (ADR-010). It runs only when the user asks (<c>scudo db update</c>).
/// </summary>
public static class VendorRegistry
{
    /// <summary>
    /// The IEEE lists: MA-L (24 bits), MA-M (28 bits), MA-S (36 bits), with the digits of their
    /// prefixes and the fewest makers a complete download holds. In December 2026 they held 40,127,
    /// 6,650 and 7,307: a list far shorter than that is incomplete, and is not saved.
    /// </summary>
    public static IReadOnlyList<(Uri Address, int Digits, int Minimum)> Sources { get; } =
    [
        (new Uri("https://standards-oui.ieee.org/oui/oui.csv"), 6, 20_000),
        (new Uri("https://standards-oui.ieee.org/oui28/mam.csv"), 7, 3_000),
        (new Uri("https://standards-oui.ieee.org/oui36/oui36.csv"), 9, 3_000),
    ];

    /// <summary>The largest list accepted, in bytes: in December 2026 the largest was under 4 MB.</summary>
    internal const int MaxListBytes = 32 * 1024 * 1024;

    private static readonly string[] NotMakers = ["IEEE Registration Authority", "Private"];

    /// <summary>
    /// Downloads the lists and replaces the saved one. Nothing is replaced unless every list was
    /// downloaded and read.
    /// </summary>
    /// <param name="http">The client to download with.</param>
    /// <param name="path">Where the list is saved.</param>
    /// <param name="now">The time of the download.</param>
    /// <param name="cancellationToken">Stops the download.</param>
    /// <returns>How many prefixes were saved.</returns>
    /// <exception cref="InvalidOperationException">A list could not be downloaded or read; the message is localized and names it.</exception>
    public static Task<int> UpdateAsync(HttpClient http, string path, DateTimeOffset now, CancellationToken cancellationToken) =>
        UpdateAsync(http, path, now, MaxListBytes, cancellationToken);

    /// <summary>Downloads the lists, accepting none larger than <paramref name="maxBytes"/>.</summary>
    internal static async Task<int> UpdateAsync(HttpClient http, string path, DateTimeOffset now, int maxBytes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(path);
        var entries = new List<VendorEntry>();
        foreach (var (address, digits, minimum) in Sources)
        {
            var parsed = Parse(await DownloadAsync(http, address, maxBytes, cancellationToken).ConfigureAwait(false), digits);
            if (parsed.Count < minimum)
            {
                throw new InvalidOperationException(Format(Strings.VendorListUnreadable, address, parsed.Count, minimum));
            }

            entries.AddRange(parsed);
        }

        return VendorDirectory.Write(path, entries, now);
    }

    /// <summary>
    /// Downloads one list as UTF-8 text. A redirection is not followed (the program contacts only
    /// the declared address), the size is capped, and the client's timeout covers the whole body.
    /// </summary>
    private static async Task<string> DownloadAsync(HttpClient http, Uri address, int maxBytes, CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        if (http.Timeout != Timeout.InfiniteTimeSpan)
        {
            limit.CancelAfter(http.Timeout);
        }

        try
        {
            using var response = await http.GetAsync(address, HttpCompletionOption.ResponseHeadersRead, limit.Token).ConfigureAwait(false);
            var final = response.RequestMessage?.RequestUri ?? address;
            if ((int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is { } location)
            {
                throw new InvalidOperationException(Format(Strings.VendorListMoved, address, new Uri(address, location)));
            }

            if (!string.Equals(final.Host, address.Host, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(Format(Strings.VendorListMoved, address, final));
            }

            if (!response.IsSuccessStatusCode)
            {
                throw new InvalidOperationException(Format(Strings.VendorDownloadFailed, address, $"HTTP {(int)response.StatusCode}"));
            }

            if (response.Content.Headers.ContentLength > maxBytes)
            {
                throw TooLarge(address, maxBytes);
            }

            var body = await response.Content.ReadAsStreamAsync(limit.Token).ConfigureAwait(false);
            await using (body.ConfigureAwait(false))
            {
                using var bytes = new MemoryStream();
                var buffer = new byte[81920];
                int read;
                while ((read = await body.ReadAsync(buffer, limit.Token).ConfigureAwait(false)) > 0)
                {
                    if (bytes.Length + read > maxBytes)
                    {
                        throw TooLarge(address, maxBytes);
                    }

                    bytes.Write(buffer, 0, read);
                }

                return Encoding.UTF8.GetString(bytes.GetBuffer(), 0, (int)bytes.Length);
            }
        }
        catch (HttpRequestException e)
        {
            throw new InvalidOperationException(Format(Strings.VendorDownloadFailed, address, e.Message), e);
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new InvalidOperationException(Format(Strings.VendorDownloadFailed, address, Strings.VendorDownloadTimedOut), e);
        }
    }

    private static InvalidOperationException TooLarge(Uri address, int maxBytes) =>
        new(Format(Strings.VendorListTooLarge, address, maxBytes / (1024 * 1024)));

    /// <summary>
    /// Reads one IEEE list (CSV: registry, assignment, organization name, address). Rows whose
    /// assignment is not <paramref name="digits"/> hexadecimal digits, and the names that are not
    /// makers, are left out.
    /// </summary>
    /// <param name="csv">The text of the list.</param>
    /// <param name="digits">The digits of its prefixes: 6, 7 or 9.</param>
    /// <returns>The prefixes and their makers.</returns>
    public static IReadOnlyList<VendorEntry> Parse(string csv, int digits)
    {
        ArgumentNullException.ThrowIfNull(csv);
        var entries = new List<VendorEntry>();
        foreach (var row in Rows(csv))
        {
            if (row.Count < 3)
            {
                continue;
            }

            var prefix = row[1].Trim().ToUpperInvariant();
            var name = VendorDirectory.Clean(row[2]);
            if (prefix.Length == digits && prefix.All(char.IsAsciiHexDigit) && name.Length > 0 && !NotMakers.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                entries.Add(new VendorEntry(prefix, name));
            }
        }

        return entries;
    }

    /// <summary>Splits CSV text into rows of fields: quoted fields may hold commas, line breaks and doubled quotes (RFC 4180).</summary>
    private static IEnumerable<List<string>> Rows(string csv)
    {
        var row = new List<string>();
        var field = new StringBuilder();
        var quoted = false;
        for (var i = 0; i < csv.Length; i++)
        {
            var c = csv[i];
            if (quoted)
            {
                if (c == '"' && i + 1 < csv.Length && csv[i + 1] == '"')
                {
                    field.Append('"');
                    i++;
                }
                else if (c == '"')
                {
                    quoted = false;
                }
                else
                {
                    field.Append(c);
                }
            }
            else if (c == '"' && field.Length == 0)
            {
                // Only a quote that opens a field starts a quoted field; elsewhere it is a character.
                quoted = true;
            }
            else if (c == ',')
            {
                row.Add(field.ToString());
                field.Clear();
            }
            else if (c == '\n')
            {
                row.Add(field.ToString().TrimEnd('\r'));
                field.Clear();
                yield return row;
                row = [];
            }
            else
            {
                field.Append(c);
            }
        }

        if (field.Length > 0 || row.Count > 0)
        {
            row.Add(field.ToString().TrimEnd('\r'));
            yield return row;
        }
    }

    private static string Format(string format, params object?[] arguments) =>
        string.Format(CultureInfo.CurrentCulture, format, arguments);
}
