# Report certificate status to your collector

[FastACME](../README.md) / [FastACME-Collector](https://github.com/michaelf-coding/FastACME-Collector)

Reporting is off by default. You can pair a machine, send a report on demand or run a separate reporting service. Renewal jobs keep their own schedule.

Reporting and remote management are part of [FastACME 2.6.0](https://github.com/michaelf-coding/FastACME/releases/tag/v2.6.0) and later. Pair the client with a collector running [FastACME-Collector 1.1.1](https://github.com/michaelf-coding/FastACME-Collector/releases/tag/v1.1.1). The two projects have independent release cycles. FastACME 2.5.0 and earlier do not include reporting. Check for `wacs --collector help` before pairing.

## Get the client

Download a client archive for your platform from the [release page](https://github.com/michaelf-coding/FastACME/releases/tag/v2.6.1) and verify it as described in [release verification](release-checks.md#verify-a-download). Extract it into its own directory.

To build from source instead, install Git and the .NET 10 SDK. Clone the repository with its submodules.

```sh
git -c core.longpaths=true clone --recurse-submodules https://github.com/michaelf-coding/FastACME.git
cd FastACME
```

Choose the publish command for your platform.

```sh
dotnet publish src/main/wacs.csproj -c Release -r win-x64 --self-contained true
dotnet publish src/main/wacs.csproj -c Release -r linux-x64 --self-contained true
```

Keep the contents of the relevant `src/main/bin/Release/net10.0/<runtime>/publish/` directory together. In either case, protect the executable, adjacent files and parent directories against changes by untrusted users. Back up existing settings before replacing files.

## Before pairing

1. Follow the [collector instructions](https://github.com/michaelf-coding/FastACME-Collector) to initialize and start the server. Get its reachable IP address and active **UDP reporting port**. The HTTPS dashboard and read API use different ports.
2. Allow outgoing UDP and return traffic between the client and that port. Keep both clocks synchronized. The collector accepts reports within five minutes of its clock.
3. On the collector, run its `key` command against the same data directory as the running server. Transfer the complete `fac1.` key privately. Each key pairs one identity and expires after 15 minutes if unused. Request a separate key for each test or machine.

**Setup sends a report immediately.** It prompts for the IP address, UDP port and remote key, in that order. Enter a dotted-decimal IPv4 address or an unbracketed IPv6 address and a port from 1 to 65535. The terminal masks the key. Keep it out of command arguments, shell history and support logs.

## Try an empty report first

Use an ordinary user account and a disposable collector key. From the directory containing the client executable, create a fresh empty directory. Keep the same absolute `--data` path on every command.

**Windows PowerShell**

```powershell
$lab = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
.\wacs.exe --collector setup --data $lab.FullName
.\wacs.exe --collector status --data $lab.FullName
.\wacs.exe --collector once --data $lab.FullName
```

**Linux**

```sh
lab=$(mktemp -d)
./wacs --collector setup --data "$lab"
./wacs --collector status --data "$lab"
./wacs --collector once --data "$lab"
```

This test sends real traffic with zero certificate rows. Check for `OK` and confirm the client appears as paired in the collector's `status` output. The test directory holds private state under `reporter/`. Revoke the test client on the collector and remove the disposable directory when finished.

With `--data`, the client reads renewals recursively from that directory and looks for cached certificates in `Certificates/`. Use only synthetic fixtures. The override bypasses machine settings and works with `setup`, `status`, `once` and `run`. It cannot manage services.

## Pair a machine

Review the [report contents](#what-the-collector-receives) and get a fresh key for this machine. Use the standalone client and its matching settings. Check `Acme.DefaultBaseUri`, `Client.ConfigurationPath` and `Cache.Path` before setup. Use absolute paths so the service reads the same files as your interactive session.

### Windows Server x64

Use an elevated PowerShell window. For automatic reporting, place `wacs.exe` under Program Files. The service installer checks ownership and write permissions on the executable and its directories. It trusts Administrators, SYSTEM and TrustedInstaller. Avoid junctions and symbolic links.

```powershell
Set-Location "$env:ProgramFiles\FastACME"
.\wacs.exe --collector setup
.\wacs.exe --collector status
```

The Windows service is `FastACMEReporter`. It runs as LocalSystem with its own service SID and a reduced privilege list. See [the reporter service with management on](#the-reporter-service-with-management-on).

### Debian or Ubuntu x64

Use a root-owned installation with no group or other write permissions on the executable or parent directories. Use an absolute path containing only ASCII letters, digits, slashes, periods, hyphens and underscores. Avoid symbolic links. Service management requires systemd, `/usr/bin/systemctl` and `/usr/bin/stat`.

```sh
cd /opt/fastacme
sudo ./wacs --collector setup
sudo ./wacs --collector status
```

The systemd unit is `fastacme-reporter.service` and runs as root.

### Confirm pairing and control the service

Setup creates a new signing identity. It saves the pairing and prints `OK` only after an authenticated acknowledgment. Interactive machine setup then offers to install and start the service. Press Enter to skip installation or answer `y` to enable it. A later installation error leaves the pairing intact.

Run these commands from the same installation with administrative privileges. Use `.\wacs.exe` on Windows or `sudo ./wacs` on Linux in place of `wacs`.

| Command | Effect |
| --- | --- |
| `wacs --collector status` | Show the last acknowledgment and next scheduled attempt in UTC, plus machine service status. |
| `wacs --collector once` | Send immediately and update the saved schedule. |
| `wacs --collector run` | Follow the schedule in the foreground until stopped with Ctrl+C. |
| `wacs --collector install` or `enable` | Install if needed, enable automatic startup and start the service. |
| `wacs --collector disable` | Stop the service and turn off automatic startup. |
| `wacs --collector uninstall` | Stop and remove the service. Keep the local pairing. |
| `wacs --collector manage` | Pin the collector's management key and choose what the collector may do on this host. See [remote management](#let-the-collector-renew-certificates). |
| `wacs --collector manage --off` | Turn remote management off and discard the management key. |

Only a running service or foreground process follows the schedule. Successful snapshots schedule the next daily report 24 hours later. Restarting preserves the deadline. Use `status` to record the client ID before re-pairing so you can revoke the old identity on the collector.

| Exchange | Attempts within ten seconds | Next step after no reply |
| --- | --- | --- |
| Reporting only (v1) | Up to four, starting near 0, 2.5, 5 and 7.5 seconds | A paired client retries in one hour. |
| Managed report (v2) | Up to two, starting near 0 and 5 seconds | Retry at the polling interval or after one hour, whichever is sooner. |
| Managed poll (v2) | Up to two, starting near 0 and 5 seconds | Retry on the polling schedule. |

Three silent managed exchanges trigger fallback to v1. The host attempts v2 recovery after 24 hours, independently of successful v1 reports. If a fresh inventory cannot be built after a command, the reporter can still send the result in a poll. A manual report returns a failure while the requested refresh is incomplete.

Uninstall before moving the executable. To retire a client, also use the collector's `status` command to identify it, then `revoke ID` to remove its authorization and snapshot. Protect or securely remove the local reporter state separately.

## Let the collector renew certificates

Remote management is optional and off by default. Without it, FastACME sends reports and accepts nothing in return. With it, the collector can ask this host to renew a certificate that the host already manages. The collector never connects to the host. A command waits on the collector and travels in the reply to the host's next request.

Management needs a collector that supports it. The [collector's management guide](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/management.md) explains how to create the management key and queue commands.

### What you allow

You decide on the host, for each capability separately. This version offers one capability.

| Capability | What the holder of the management key can do | What stays impossible |
| --- | --- | --- |
| `renew` | Run one existing renewal ID, which may include multiple certificate orders, with the plugins, scripts and credentials you configured for it. Each renewal ID runs at most once in 10 minutes and six times in 24 hours. A forced renewal runs even when the certificate is not due, at most once per renewal ID in 24 hours. | Create or change a renewal, choose hosts, change validation or installation, pass a path, a script, an argument or a credential, or read anything from the host. |

The host limits attempts by renewal ID. An attempt that never started, for example one answered `busy`, does not count. One ID may cover multiple certificate orders. A forced attempt can use certificate authority rate limits and repeat installation steps such as a service reload. The collector receives no private key or installation credentials.

A command is a signed message that names one renewal by its ID and nothing else. The host accepts it only if all of these hold:

1. The signature verifies against the management key you pinned. The collector's network service cannot sign commands.
2. The command has the known format and is addressed to this host.
3. Its sequence number is higher than that of every command this host has consumed, so a command runs at most once.
4. Its times are within bounds and it has not expired. It was issued no more than five minutes in the future, it expires after it was issued, and it is valid for at most 30 days. The host allows a clock difference of five minutes.
5. You enabled the capability for its action.

The host discards a command that fails rule 1, 2 or 3 and reports nothing. It reports a command that fails rule 4 or 5 as rejected. The complete wire format is in the [protocol document](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/protocol.md). The protocol has not been independently audited.

### Turn it on

On the collector, create the management key. It prints a key string that starts with `fam1.` and a SHA-256 fingerprint. Transfer the key string to the host. It is a public key, so it needs no secrecy, but compare the fingerprint over a channel you trust.

On the host, run the command from the paired installation with administrative privileges.

```sh
sudo ./wacs --collector manage
```

1. Paste the management key string.
2. Compare the fingerprint that FastACME prints with the fingerprint the collector shows. Answer `y` only if they are identical.
3. Answer `y` to allow renewals. Any other answer pins the key and allows nothing.
4. Enter the number of minutes between polls, from 5 to 1440, or press Enter for 15.

![The manage command asking for the management key, showing its SHA-256 fingerprint for comparison, then asking whether the collector may renew certificates and how often to poll](screenshots/collector-manage.png)

The next report tells the collector what this host allows. A running service picks up the change within five minutes. Run `wacs --collector once` to send that report now. `wacs --collector status` shows the pinned fingerprint, the allowed actions, the poll interval and the sequence number of the last consumed command.

![The status command showing the last acknowledgment, the next scheduled report, the pinned management key fingerprint, the allowed actions, the poll interval and the last command sequence](screenshots/collector-status.png)

Run `manage` again to change the key, the allowed actions or the interval. Pairing again with `setup` turns management off, because the opt-in belongs to one collector.

### Turn it off

```sh
sudo ./wacs --collector manage --off
```

The host discards the management key, ignores every command and sends ordinary reports again. It keeps the last sequence number, so pinning the same key later cannot replay an old command.

### How a command runs

The reporter polls at the configured interval while management has at least one capability enabled. Commands can arrive in the next successful managed exchange. Offline periods, fallback and earlier work can delay delivery.

For a renewal, a separate short-lived FastACME process runs the same code as the scheduled renewal task for that one renewal. On Windows, and on Linux without the reporter service, the reporter starts that process itself. With the Linux reporter service, the reporter places the signed command in its spool folder and the `fastacme-action` service runs it, as described [below](#the-reporter-service-with-management-on). The reporter itself never loads renewal plugins or their credentials. A command and a scheduled or interactive renewal never run at the same time. Each waits for the other through the lock file `renewals.lock` in the configuration folder. A command waits up to 15 minutes for a running renewal and is stopped after 45 minutes.

The collector receives a status and a short fixed text for each command. Details stay in the FastACME log on the host.

| Result | Meaning |
| --- | --- |
| `applied` (`renewed`) | The runnable orders completed successfully. A normal run can reuse cached material. Verify the live binding separately. |
| `applied` (`not-due`) | The renewal is not due. Nothing changed. Use a forced renewal to renew anyway. |
| `failed` (`renewal-failed`) | The renewal ran and failed. Read the FastACME log on the host. |
| `failed` (`persistence-failed`) | Check the installed certificate and reconcile the renewal history before retrying. The host could not save the outcome. |
| `failed` (`busy`) | Another renewal held the lock for more than 15 minutes. Queue the command again. |
| `failed` (`timeout`) | The renewal was stopped after 45 minutes. |
| `failed` (`interrupted`) | The reporter stopped while the renewal ran. Check the certificate on the host. The command is not repeated. |
| `failed` (`unavailable`) | This installation cannot start renewals for the reporter. See below. |
| `rejected` (`capability`) | You have not allowed this action on the host. |
| `rejected` (`expired`) | The command reached the host after its expiry time, or its issue and expiry times are outside the limits. Check the clocks on both machines. |
| `rejected` (`unknown-renewal`) | The host has no renewal with that ID. |
| `rejected` (`renewal-unavailable`) | Back up the configuration and reconcile duplicate or unreadable files for that ID before retrying. |
| `rejected` (`rate-limited`) | This renewal reached the limit for remote attempts. Wait 10 minutes after the last attempt, or 24 hours after a forced renewal or the sixth attempt. |

Commands run only from the standalone `wacs` executable in machine mode. A test directory selected with `--data` receives commands and answers them with `unavailable`.

### The reporter service with management on

The Windows service runs as LocalSystem with an unrestricted service SID. Without renewals it holds only `SeChangeNotifyPrivilege`. While renewals are allowed it also holds `SeImpersonatePrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeSecurityPrivilege` and `SeTakeOwnershipPrivilege`, which certificate store, IIS and file installation steps use. An installation script that needs another privilege fails under the reporter. Run such renewals from the scheduled task instead.

On Linux, the reporter unit always runs in a restricted sandbox that can write only `/var/lib/fastacme-reporter`. A renewal has to write certificates, update stores and run your installation steps, so it runs in a second unit pair instead:

| Unit | Purpose |
| --- | --- |
| `fastacme-action.path` | Watches `/var/lib/fastacme-reporter/spool/command.json` and starts the action service when a command appears. |
| `fastacme-action.service` | Runs `wacs --collector act --spool` once per command, with the access of the scheduled renewal job. It is stopped after 45 minutes. |

The action service checks every command again before it runs anything. It reads the pinned management key, the allowed actions and the client ID from `/etc/fastacme-reporter/management.json`, which `manage` writes and the reporter unit cannot change. It keeps its own last sequence number and attempt history in `/var/lib/fastacme-action` and writes the outcome there for the reporter to read. If the action service does not take a command within two minutes, the reporter removes it from the spool and reports `unavailable`.

The action service drops the file system, device, process and privilege restrictions. It keeps the restrictions that renewals do not depend on:

```ini
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictRealtime=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictNamespaces=true
SystemCallArchitectures=native
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
```

An installation script that changes kernel settings, the clock or the host name, or that starts a container, fails under these restrictions. Run such renewals from the scheduled task instead. The action service logs to the system journal: `journalctl -u fastacme-action`.

`manage`, `manage --off` and successful machine-wide re-pairing refresh the installed service when its permissions change. On Linux they install or remove the action units and the saved opt-in. `install` and `enable` do the same. `disable` stops the action path unit, and `uninstall` removes it. Units and services installed by FastACME 2.6 are updated the same way. A running service restarts and a stopped service stays stopped. Re-pairing clears the previous management consent even if you decline installation. If the unit refresh fails, check its permissions and resolve the service error before relying on the new restrictions.

Cancelling a queued command on the collector stops its delivery only. A command that already left the collector stays valid on the host until it expires or the host consumes a higher sequence number. Disabling management stops delivery to that host. Before enabling it again, review `command list` on the collector and cancel any unexpired requests you no longer want.

### Reporter log

The reporter appends one line per report, poll and command to `reporter.log` beside its state: `%ProgramData%\FastACME-Reporter\reporter.log` on Windows and `/var/lib/fastacme-reporter/reporter.log` on Linux. Lines carry times, sequence numbers, renewal IDs and result codes. They never carry keys or renewal output. The file is limited to 1 MiB and one older copy.

### Older collectors

A collector without management support does not answer the newer request format. After three exchanges without an answer, the reporter sends ordinary reports again, so the dashboard stays current, and tries the newer format once a day. `status` shows that state. No command can arrive during that time.

## What the collector receives

The client reads renewal history for the configured default ACME endpoint and matches successful orders against cached PFX files. It reports DNS names and IP addresses, UTC expiry, public key type and the configured challenge method. A certificate can contribute several rows. Challenge details can be `unknown` and reflect current configuration. The snapshot cannot confirm which certificate a live site serves.

Reports include a client ID, timestamp, nonce and FastACME version. The client signs and encrypts the report. Network observers can still see addresses, timing, packet sizes and the client ID. Certificate private keys, cache passwords, DNS credentials and renewal files stay local.

Each accepted report replaces the previous snapshot for that client, including an empty report. The limits are 4,096 rows and 1 MiB of report JSON. An unreadable renewal or missing current certificate can block the whole report.

With remote management on, each row also carries the ID of its renewal, and each request carries the allowed actions, the sequence number of the last consumed command and the results of recent commands. Requests then also arrive at every poll.

Machine state includes the signing key, derived shared secret, collector endpoint and schedule. The original enrollment token is discarded. With remote management on, it also includes the pinned management key, your choices, the last sequence number and results that the collector has not confirmed yet.

- Windows uses machine-scoped DPAPI and restricts `%ProgramData%\FastACME-Reporter\state.json` to Administrators and SYSTEM.
- Linux stores unencrypted state in `/var/lib/fastacme-reporter/state.json`. The root-owned directory requires mode `0700` and the file requires `0600`.

## If reporting stops

- **No acknowledgment.** Check the active UDP listener, firewall, time synchronization and key lifetime. Plaintext replies are ignored. If the collector paired a client but the reply was lost, revoke that unused identity and obtain a fresh key. Failed setup preserves any previous local pairing.
- **Old timestamp.** Check `status` and run `once` to test an existing pairing. Confirm the service account can read the intended settings, renewal directory and cache. First setup allows a missing endpoint directory. Later attempts require it to exist.
- **A command stays queued.** The host fetches commands when it polls. Check the poll interval and the allowed actions in `status`, confirm that the service runs, and read `reporter.log`. A line with `reply=none` means the collector did not answer. A line with `command discarded` means the command did not verify against the pinned key, was not addressed to this host or was already consumed.
- **Service command failed.** Check elevation, ownership, write permissions and the executable path. Management refuses a conflicting service registration or modified unit. Retry after any active report completes.
