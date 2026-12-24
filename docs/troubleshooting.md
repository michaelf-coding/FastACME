# Troubleshooting FastACME

[FastACME](../README.md) / Troubleshooting

First check the executable path, build, account, configuration directory and CA shown at startup. Use a staging configuration and a test name for reproduction.

## Startup and permissions

| Symptom | What to check |
| --- | --- |
| Missing project or filename too long | Use a short checkout path. Run `git -c core.longpaths=true submodule update --init --recursive` in the repository root. Build with the .NET 10 SDK. |
| Test endpoint error | Check `Acme.DefaultBaseUriTest`. With `--test` and no explicit server, a missing or invalid test endpoint stops startup. An explicit `--baseuri` takes precedence. Verify the destination before continuing. |
| ACME endpoint without HTTPS is refused | Use an `https://` endpoint. An `http://` endpoint on a host other than the local machine needs `Acme.AllowInsecureBaseUri`. |
| Edits to the build template have no effect | Check whether the client already copied settings to `%ProgramData%\FastACME\settings.json`. Review the active file before editing any values. |
| Network check fails | Verify name resolution, the configured directory, proxy and outbound policy for the executable you built. Confirm that HTTPS succeeds under the intended renewal identity. Keep certificate verification enabled. |
| Public suffix list refresh fails | Check connectivity to the configured suffix list source and whether the packaged data file is present. Check the detected zone carefully before making a DNS change. |
| Windows event logger cannot start | A limited user may lack permission to register the FastACME event source. Check console and file logs. Have an administrator review event logging separately. |
| No task configured | Expected during an isolated first run. Enable scheduling only after checking the existing jobs and testing the required permissions. |
| Automatic renewal not configured because the install folder fails the check | Before the scheduled task or cron job is created or updated, the client checks the executable and every folder above it up to the root of the volume. Each one has to be owned by the current user, SYSTEM, the Administrators group or TrustedInstaller on Windows, or by root or the current user on Linux, and must not grant write, delete or permission changes to other accounts or be a link. Install the program in a protected folder, such as `%ProgramFiles%` or a root-owned folder like `/opt`, or restrict the permissions of the folder named in the message. In interactive mode on Windows the client offers to restrict the program folder. Existing tasks keep running and log a warning on each run until this is resolved. |
| `ScheduledTask.AllowUnprotectedInstallPath` | When `true`, the scheduled task or cron job is created even if the install folder fails the check, and a warning is logged. An [update](updates.md) then also skips the check of the program and plugin folders. The default is `false`. |
| Configuration folder or file is owned by another account | The client only uses its configuration, log, cache and plugin folders and the files that it reads from them, such as `settings.json`, renewals, accounts, secrets and plugin assemblies, when they are owned by the current user, SYSTEM, the Administrators group or TrustedInstaller on Windows, or by root or the current user on Linux. Review the contents of the folder or file named in the error. If they are expected, have an administrator run `icacls "<path>" /setowner *S-1-5-32-544` on Windows or `chown root "<path>"` on Linux. Otherwise remove the folder or file and start again. |
| Unable to restrict the permissions of a folder or file | The client removes write, delete, change permissions and take ownership rights for other accounts from these folders and files. On Linux it removes group-write and all access for others. If this fails, run the client once as an administrator or root, or restrict the permissions of the path named in the error manually. |
| Renewal, cached file or plugin assembly is skipped | Each renewal file, cached order, key or certificate, `validation.json` and plugin assembly, and each folder between it and the configuration, cache or plugin folder, has to pass the same owner and permission check. A skipped order or certificate is requested again when it is needed, and the skipped file is then deleted and created with the permissions of its folder. Correct the owner or permissions of the path named in the error and run again. |
| Account, secret, reused private key or acme-dns registration fails the ownership and permission check | The client stops instead of replacing these files. Review the content of the file named in the error, correct the owner or permissions of the file and its folder and run again. This includes a `Secrets.Json.FilePath` outside the configuration folder, where the folder of the file is checked too. |
| `Security.FolderTrust` | `Enforce` (default) stops or skips folders and files that fail the owner and permission check. `Warn` logs a warning for each of them and continues, and logs a warning on every run while it is set. The global `settings.json` is always checked. |
| Service cannot read an exported key on Linux | Private key `.pem` files and `.pfx` archives are created with access for the account that runs the client only. Grant access to the service account from an installation script, or let the service read the files before it drops privileges. |
| FTP, REST or WebDav validation refuses the connection | For an FTPS server whose certificate does not pass validation, set its SHA-256 thumbprint with `--ftp-thumbprint`. A connection without TLS needs `Validation.AllowInsecureTransport`. |
| Czechia, Level27 or Webnames validation refuses the provider address | The base address set with `--apibaseuri`, `--apibaseurl` or `--apioverridebaseurl` has to start with `https://`. Edit the renewal, or set `Validation.AllowInsecureTransport` to use `http://`. |
| SFTP validation reports a changed host key | Confirm the new fingerprint with the server administrator. Then edit the renewal or the global validation options, or set the value with `--sftp-hostkey`. |
| SFTP host key when no fingerprint was provided | Interactive setup shows the key and asks for confirmation. Unattended setup stores the key that the server presents and logs its fingerprint. Provide the expected fingerprint with `--sftp-hostkey` for unattended use. Set `Validation.RequirePinnedHostKey` to `true` to refuse connections without a provided or confirmed key. |
| SFTP host key cannot be stored | Global validation options are saved when the first connection is made. If that fails, validation stops. Check the permissions of `validation.json` and that every plugin used in it is installed, or set the value with `--sftp-hostkey`. |
| E-mail notification is not sent and the log reports an unencrypted SMTP connection | Enable TLS with `Notification.Email.SmtpSecure` and a matching `SmtpSecureMode`. A server that only accepts a login without TLS needs `Notification.AllowInsecureAuthentication`. |
| A provider API or REST request fails with a redirect error | Provider API calls only follow redirects to HTTPS on the same host and port. Check that the configured endpoint is the current API address. |
| Missing renewal or disabled action | Compare the CA, user, client name and configuration root with those used when creating the renewal. A staging configuration can be empty even when production has saved renewals. |

## DNS validation

1. Check the exact challenge name. Inspect the CNAME chain and look for cycles, unexpected targets or delegation to a different zone. A target is only followed when it consists of letters, digits, hyphens and underscores separated by dots.
2. Confirm the expected TXT value on the authoritative servers. A hostname inside a zone can inherit the parent's nameservers without having its own NS records.
3. If the authoritative answer differs from a recursive resolver's answer, check the TTL and wait for cached results to expire. Review the [resolver policy](../DNS-01.md#resolver-policy) before changing retries.
4. If a write timed out, inspect the provider's current records. A request can succeed even if the reply never reaches the client. Preserve values belonging to other orders.

## Scripts

An installation script must exit with code `0` to report success. Older versions could mark a renewal successful after a nonzero exit. If a script uses nonzero codes for expected outcomes, update it to return `0` for those outcomes before upgrading. A missing script, startup failure, timeout or nonzero exit now fails the order even if later installation steps succeed. The pre- and post-execution hooks keep their existing behavior.

When a store fails, FastACME skips installation for that order. A failed store or installation also skips removal of the previous certificate. Files or bindings already updated remain changed. Check each destination before retrying.

Installation, validation, notification, secret and pre/post-execution scripts receive their parameters as configured, with each `{Token}` replaced by its value. Each value is encoded for the program that runs the script, so it arrives as one piece of text: PowerShell for `.ps1`, `sh` for `.sh`, the command processor for `.bat` and `.cmd`, and the program itself otherwise.

Each value is also available to the script as an environment variable named `FASTACME_` followed by the token name in capitals, for example `FASTACME_RENEWALID`, `FASTACME_CACHEPASSWORD` or `FASTACME_TOKEN`. Prefer the environment variables, especially for passwords and other secrets. Secrets from `{vault://...}` tokens are only passed as parameters.

| Symptom | What to check |
| --- | --- |
| A `.bat` or `.cmd` script does not start and the log names a token | Batch files only receive values made of letters, digits, spaces and `. _ - : \ / = , @ + *`. Read other values from the environment variable named in the log. |
| `{Errors}` differs from the logged errors | The `{Errors}` parameter only contains letters, digits, spaces and `. , : ; - _ / ( )`. Other characters are replaced by `?` and the text is cut to 1,000 characters. `FASTACME_ERRORS` contains the full text. |
| A value with a line break or another control character is refused | Read it from the environment variable named in the log. |
| PowerShell is not found | Set `Script.PowershellExecutablePath` to a full path. A file name without a folder also works: `powershell.exe` is taken from the Windows system folder and any other name is looked up in `PATH`. A relative path with a folder is refused. Shell scripts always run with `/bin/sh`. |
| PowerShell parameters are refused | A token cannot stand inside `$(...)` within a string or word, or after `--%`. Put the token in quotes as its own parameter, for example `-Name '{Token}'`, or read the environment variable. A value of up to three characters made only of `-` and `%` is refused and has to be read from the environment variable. |
| A token reaches a PowerShell script unchanged | A token directly after a backtick, inside `${...}` or after a variable name in a double-quoted string is passed as written. |
| An argument is empty | A token with an empty value is passed as an empty argument. |

## Collect a useful report

Use [FastACME issues](https://github.com/michaelf-coding/FastACME/issues/new/choose). Include the commit, OS, plugin, expected behavior, observed behavior and a minimal synthetic example. Exclude real domains, credentials, authorization headers, account files, private keys and raw logs. See the [security policy](../SECURITY.md) for confidential reports.
