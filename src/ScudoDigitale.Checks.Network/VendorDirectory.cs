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
using System.Net.NetworkInformation;
using System.Text;

namespace ScudoDigitale.Checks.Network;

/// <summary>
/// The makers of network devices, read from the first 24, 28 or 36 bits of their hardware address
/// (ADR-010). The list comes from the IEEE Registration Authority through <c>scudo db update</c>
/// and is kept in <see cref="FileName"/>; it is never part of the program.
/// </summary>
public sealed class VendorDirectory
{
    /// <summary>The name of the file in the data folder.</summary>
    public const string FileName = "vendors.tsv";

    /// <summary>The largest file read: the list saved in December 2026 was 1.3 MB.</summary>
    internal const long MaxFileBytes = 32 * 1024 * 1024;

    private const string Header = "# Scudo Digitale - makers of network devices, from the IEEE Registration Authority. Downloaded ";

    private readonly Dictionary<string, string> byPrefix;

    private VendorDirectory(Dictionary<string, string> byPrefix, DateTimeOffset downloadedAt)
    {
        this.byPrefix = byPrefix;
        DownloadedAt = downloadedAt;
    }

    /// <summary>When the list was downloaded.</summary>
    public DateTimeOffset DownloadedAt { get; }

    /// <summary>How many prefixes the list holds.</summary>
    public int Count => byPrefix.Count;

    /// <summary>
    /// The maker of a hardware address: the longest prefix wins (36, then 28, then 24 bits). A
    /// randomized address has no maker.
    /// </summary>
    /// <param name="mac">The address.</param>
    /// <returns>The maker, or <see langword="null"/> when it is not known.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="mac"/> is <see langword="null"/>.</exception>
    public string? Find(PhysicalAddress mac)
    {
        ArgumentNullException.ThrowIfNull(mac);
        if (NeighborTable.IsRandomized(mac))
        {
            return null;
        }

        var hex = Convert.ToHexString(mac.GetAddressBytes());
        foreach (var digits in (int[])[9, 7, 6])
        {
            if (hex.Length >= digits && byPrefix.TryGetValue(hex[..digits], out var name))
            {
                return name;
            }
        }

        return null;
    }

    /// <summary>Reads the list saved by <see cref="Write"/>.</summary>
    /// <param name="path">The file.</param>
    /// <returns>
    /// The list, or <see langword="null"/> when the file does not exist, is larger than
    /// <see cref="MaxFileBytes"/>, or is not such a list with at least one maker.
    /// </returns>
    public static VendorDirectory? Load(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        List<string> lines = [];
        try
        {
            // Delete sharing lets "scudo db update" replace the file while a scan is reading it.
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            if (stream.Length > MaxFileBytes)
            {
                return null;
            }

            using var reader = new StreamReader(stream, Encoding.UTF8);
            while (reader.ReadLine() is { } line)
            {
                lines.Add(line);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }

        if (lines.Count == 0
            || !lines[0].StartsWith(Header, StringComparison.Ordinal)
            || !DateTimeOffset.TryParse(lines[0][Header.Length..], CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var downloadedAt))
        {
            return null;
        }

        var byPrefix = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in lines.Skip(1))
        {
            var tab = line.IndexOf('\t', StringComparison.Ordinal);
            if (tab is 6 or 7 or 9 && line[..tab].All(char.IsAsciiHexDigit) && Clean(line[(tab + 1)..]) is { Length: > 0 } name)
            {
                byPrefix.TryAdd(line[..tab].ToUpperInvariant(), name);
            }
        }

        return byPrefix.Count == 0 ? null : new VendorDirectory(byPrefix, downloadedAt);
    }

    /// <summary>
    /// A maker's name on one line: control characters (which could drive a terminal) are dropped
    /// and runs of white space become one space.
    /// </summary>
    /// <param name="name">The name as read.</param>
    /// <returns>The cleaned name; empty when nothing printable is left.</returns>
    internal static string Clean(string name) =>
        string.Join(' ', new string([.. name.Select(c => char.IsWhiteSpace(c) ? ' ' : c).Where(c => !char.IsControl(c))]).Split(' ', StringSplitOptions.RemoveEmptyEntries));

    /// <summary>
    /// Writes a list to a file, replacing it only once the new one is complete: a failure leaves
    /// the previous list in place.
    /// </summary>
    /// <param name="path">The file; its folder is created if needed.</param>
    /// <param name="entries">The prefixes (6, 7 or 9 upper-case hexadecimal digits) and their makers.</param>
    /// <param name="downloadedAt">When the list was downloaded.</param>
    /// <returns>How many prefixes were written.</returns>
    /// <exception cref="EncoderFallbackException">A name cannot be written as UTF-8; the previous list is kept.</exception>
    public static int Write(string path, IEnumerable<VendorEntry> entries, DateTimeOffset downloadedAt)
    {
        ArgumentNullException.ThrowIfNull(path);
        ArgumentNullException.ThrowIfNull(entries);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var unique = entries.DistinctBy(e => e.Prefix).OrderBy(e => e.Prefix, StringComparer.Ordinal).ToArray();
        // A name of its own, so that two updates at once never write into the same file.
        var temporary = $"{path}.{Guid.NewGuid():N}.new";
        try
        {
            File.WriteAllLines(
                temporary,
                [Header + downloadedAt.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture), .. unique.Select(e => $"{e.Prefix}\t{e.Name}")],
                new UTF8Encoding(false, throwOnInvalidBytes: true));
            File.Move(temporary, path, overwrite: true);
        }
        catch
        {
            try
            {
                File.Delete(temporary);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // The error that stopped the write is the one to report, not this one.
            }

            throw;
        }

        return unique.Length;
    }
}

/// <summary>One prefix of the IEEE lists and its maker.</summary>
/// <param name="Prefix">6 (MA-L), 7 (MA-M) or 9 (MA-S) upper-case hexadecimal digits.</param>
/// <param name="Name">The maker, on one line.</param>
public sealed record VendorEntry(string Prefix, string Name);
