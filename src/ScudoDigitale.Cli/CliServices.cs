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

using ScudoDigitale.Checks.Email;
using ScudoDigitale.Checks.Network;
using ScudoDigitale.Checks.Web;
using ScudoDigitale.Core;

namespace ScudoDigitale.Cli;

/// <summary>
/// What the commands need from the outside world, so tests can replace the network, the clock and
/// the user name.
/// </summary>
/// <param name="CreateEmailChecks">Builds the email checks for one run.</param>
/// <param name="CreateWebChecks">Builds the website checks for one run.</param>
/// <param name="WebProxyFor">The proxy this computer uses to reach a site, if any.</param>
/// <param name="Now">The current time, for the scope declaration.</param>
/// <param name="DefaultOperator">Name used when <c>--operator</c> is not given.</param>
/// <param name="Input">Where the answers to the questionnaires and the confirmation of the network are read from; <see langword="null"/> for the console.</param>
/// <param name="LocalNetworks">The networks this computer is attached to; <see langword="null"/> to read the real adapters.</param>
/// <param name="CreateNetworkChecks">Builds the local network checks for one run with its options; <see langword="null"/> for none.</param>
/// <param name="CreateDownloadClient">Builds the client of <c>db update</c>; <see langword="null"/> for the real one.</param>
/// <param name="DataFolder">Where <c>db update</c> saves the data; <see langword="null"/> for <see cref="Core.DataFolder.Path"/>.</param>
internal sealed record CliServices(
    Func<EmailCheckOptions, IReadOnlyList<ICheck>> CreateEmailChecks,
    Func<WebCheckOptions, IReadOnlyList<ICheck>> CreateWebChecks,
    Func<string, string?> WebProxyFor,
    Func<DateTimeOffset> Now,
    Func<string> DefaultOperator,
    TextReader? Input = null,
    ILocalSubnetSource? LocalNetworks = null,
    Func<NetworkCheckOptions, IReadOnlyList<ICheck>>? CreateNetworkChecks = null,
    Func<HttpClient>? CreateDownloadClient = null,
    string? DataFolder = null)
{
    /// <summary>The real email, website and local network checks, the system clock and the user name of this computer.</summary>
    public static CliServices Default { get; } = new(EmailChecks.Create, WebChecks.Create, WebChecks.SystemProxyFor, () => DateTimeOffset.Now, () => Environment.UserName, CreateNetworkChecks: options => NetworkChecks.Create(options));
}
