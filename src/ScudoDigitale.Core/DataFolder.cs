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

namespace ScudoDigitale.Core;

/// <summary>
/// Where the program keeps the data it downloads on request (<c>scudo db update</c>): the
/// <c>ScudoDigitale</c> folder in the local application data folder of the user
/// (<c>%LOCALAPPDATA%</c> on Windows, <c>~/.local/share</c> on Linux, <c>~/Library/Application Support</c> on macOS).
/// When the system names no such folder (a Linux service started without <c>HOME</c>), the
/// temporary folder is used instead, so that the path never depends on the current folder.
/// </summary>
public static class DataFolder
{
    /// <summary>The full path of the folder; it may not exist yet.</summary>
    public static string Path { get; } =
        Resolve(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify), System.IO.Path.GetTempPath());

    /// <summary>The data folder under <paramref name="applicationData"/>, or under <paramref name="temporary"/> when the first is not a full path.</summary>
    /// <param name="applicationData">The local application data folder the system names; may be empty.</param>
    /// <param name="temporary">The temporary folder.</param>
    /// <returns>The full path of the data folder.</returns>
    internal static string Resolve(string applicationData, string temporary) =>
        System.IO.Path.Combine(System.IO.Path.IsPathFullyQualified(applicationData) ? applicationData : temporary, "ScudoDigitale");
}
