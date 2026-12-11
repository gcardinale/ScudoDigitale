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
    /// <summary>The IEEE lists: MA-L (24 bits), MA-M (28 bits), MA-S (36 bits), with the digits of their prefixes.</summary>
    public static IReadOnlyList<(Uri Address, int Digits)> Sources { get; } =
    [
        (new Uri("https://standards-oui.ieee.org/oui/oui.csv"), 6),
        (new Uri("https://standards-oui.ieee.org/oui28/mam.csv"), 7),
        (new Uri("https://standards-oui.ieee.org/oui36/oui36.csv"), 9),
    ];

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
    public static async Task<int> UpdateAsync(HttpClient http, string path, DateTimeOffset now, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(path);
        var entries = new List<VendorEntry>();
        foreach (var (address, digits) in Sources)
        {
            string text;
            try
            {
                text = await http.GetStringAsync(address, cancellationToken).ConfigureAwait(false);
            }
            catch (HttpRequestException e)
            {
                throw new InvalidOperationException(Format(Strings.VendorDownloadFailed, address, e.StatusCode is { } code ? $"HTTP {(int)code}" : e.Message), e);
            }
            catch (TaskCanceledException e) when (!cancellationToken.IsCancellationRequested)
            {
                throw new InvalidOperationException(Format(Strings.VendorDownloadFailed, address, Strings.VendorDownloadTimedOut), e);
            }

            var parsed = Parse(text, digits);
            if (parsed.Count == 0)
            {
                throw new InvalidOperationException(Format(Strings.VendorListUnreadable, address));
            }

            entries.AddRange(parsed);
        }

        return VendorDirectory.Write(path, entries, now);
    }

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
            var name = string.Join(' ', row[2].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
            if (prefix.Length == digits && prefix.All(char.IsAsciiHexDigit) && name.Length > 0 && !NotMakers.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                entries.Add(new VendorEntry(prefix, name));
            }
        }

        return entries;
    }

    /// <summary>Splits CSV text into rows of fields: quoted fields may hold commas, line breaks and doubled quotes.</summary>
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
            else if (c == '"')
            {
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
