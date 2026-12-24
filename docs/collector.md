# Report certificate status to your collector

[FastACME](../README.md) / [FastACME-Collector](https://github.com/michaelf-coding/FastACME-Collector)

Reporting is off by default. You can pair a machine, send a report on demand or run a separate reporting service. Renewal jobs keep their own schedule.

This guide covers FastACME 2.10.0-rc.1 with [FastACME Collector 1.4.0 or later](https://github.com/michaelf-coding/FastACME-Collector/releases). The two projects release independently. For earlier builds, use the guides for your installed versions. Check `wacs --collector help` before pairing.

The collector's optional [read-only API](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/api.md) uses mutual TLS. Every authorized reader can see all published certificate rows. The API cannot request renewals.

## Get the client

Choose a client ZIP from [published releases](https://github.com/michaelf-coding/FastACME/releases), [verify it](release-checks.md#verify-a-download) and extract it into its own directory. On minimal Linux systems check the [native ICU and OpenSSL dependencies](getting-started.md#linux-prerequisites) and run `chmod +x ./wacs` in that directory. If this host is already paired, follow [the upgrade steps](#upgrade-a-paired-host).

For a source build, [clone with submodules](getting-started.md#build-the-client) and publish from the repository root with the [pinned SDK](../global.json). Choose the command for your platform.

```sh
dotnet publish src/main/wacs.csproj -c Release -r win-x64 --self-contained true
dotnet publish src/main/wacs.csproj -c Release -r linux-x64 --self-contained true
```

Keep the files in `src/main/bin/Release/net10.0/<runtime>/publish/` together. Restrict write access to the executable, adjacent files and parent directories.

## Upgrade a paired host

From FastACME 2.9.0, `wacs --update` [updates the client](updates.md#install-an-update) and its reporter service and keeps the pairing. The steps below apply to earlier versions.

**If you update both products, upgrade Collector first.** Host updates need Collector 1.4.0 or later and permission on the host. Keep the existing pairing. Running `setup` creates a new identity, sends a report and clears management consent. Use the [client upgrade checklist](getting-started.md#upgrade-an-existing-installation) and run the host commands as administrator or root.

1. Use `wacs --collector status` to record the client ID, service state, management fingerprint and allowed actions. Review outstanding requests with `command list` on the collector. Cancel unwanted requests and let active renewals finish.
2. Stop a foreground reporter with Ctrl+C. For an installed service, use the **old executable** to run `wacs --collector disable` before replacing files. If the executable path will change, run `wacs --collector uninstall` from the old location first. Uninstall keeps the pairing.
3. With reporting paused, stop the collector and its optional API. Back up the entire collector data directory and each host's [reporter state](#what-the-collector-receives), preserving permissions. Keep the corresponding binaries and service settings. Include `/etc/fastacme-reporter` and `/var/lib/fastacme-action` on Linux if present.
4. Follow the [collector deployment guide](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/deployment.md) to upgrade and restart the collector. Then install the verified client and matching plugins on each host, preserving machine settings.
5. If the reporter service should run, use the **new executable** to run `wacs --collector enable`. It updates the service registration and starts it. Leave a previously disabled service disabled. For foreground reporting, resume with `wacs --collector run`.
6. Confirm the same client ID and permitted actions in `wacs --collector status`. With Linux service renewals enabled, check for `queue active=True`. Confirm the next report on the collector. A manual `wacs --collector once` can also receive a queued command on a managed host.

### Roll back a paired host

Pause reporting and [check the renewal job separately](renewals.md#switch-over-or-roll-back). Review `command list` and cancel stale requests before resuming, especially after restoring a backup that may contain completed commands.

- **Restoring both sides.** Stop the collector and its API. Keep the newer data separate. Restore the matching pre-upgrade binaries, service settings, collector data and host reporter state together. Collector 1.2.0 can reject client records written by 1.3.0.
- **Keeping Collector 1.3.0 or later.** Once it accepts a timestamped report or poll from a host, returning that host to FastACME 2.7.1 or earlier requires [fresh pairing](#pair-a-machine). Record the old ID, run `setup` with a new pairing key, confirm the new ID and revoke the old ID on the collector. To allow renewals again, [run `manage`](#turn-it-on) on the host, verify the management key fingerprint and explicitly allow `renew`.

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

With `--data`, the client reads renewals recursively from that directory and looks for cached certificates in `Certificates/`. Use only synthetic fixtures. The override bypasses machine settings and works with `setup`, `status`, `once`, `run` and `manage`. It cannot install services or run renewals.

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

The systemd unit `fastacme-reporter.service` runs as root. Installing it does not grant renewal permission. If you also allow [remote actions](#the-reporter-service-with-management-on), FastACME adds two action units.

### Confirm pairing and control the service

Setup creates a new signing identity. It saves the pairing and prints `OK` only after an authenticated acknowledgment. Interactive machine setup then offers to install and start the service. Press Enter to skip installation or answer `y` to enable it. A later installation error leaves the pairing intact.

![Setup asks for the collector's IP address, UDP port and remote key, masks the key and prints OK. It then offers to install and start the reporting service.](screenshots/collector-setup.png)

Run these commands from the same installation with administrative privileges. Use `.\wacs.exe` on Windows or `sudo ./wacs` on Linux in place of `wacs`.

| Command | Effect |
| --- | --- |
| `wacs --collector status` | Show the client ID, last acknowledgment, next full report, next management poll when scheduled, management settings and service status. |
| `wacs --collector once` | Send immediately and update the saved schedule. |
| `wacs --collector run` | Follow the schedule in the foreground until stopped with Ctrl+C. |
| `wacs --collector install` or `enable` | Install or update the service, enable automatic startup and start it. |
| `wacs --collector disable` | Stop the service and turn off automatic startup. |
| `wacs --collector uninstall` | Stop and remove the service. Keep the local pairing. |
| `wacs --collector manage` | Pin the collector's management key and choose what the collector may do on this host. See [remote management](#let-the-collector-renew-certificates-and-update-fastacme). |
| `wacs --collector manage --off` | Turn remote management off and discard the management key. |

Only a running service or foreground process follows the schedule. Successful snapshots schedule the next daily report 24 hours later. Restarting preserves the deadline. Use `status` to record the client ID before re-pairing so you can revoke the old identity on the collector.

| Exchange | Attempts within ten seconds | Next step after no reply |
| --- | --- | --- |
| Reporting only (v1) | Up to four, starting near 0, 2.5, 5 and 7.5 seconds | A paired client retries in one hour. |
| Managed report (v2) | Up to two, starting near 0 and 5 seconds | Retry at the polling interval or after one hour, whichever is sooner. |
| Managed poll (v2) | Up to two, starting near 0 and 5 seconds | Retry on the polling schedule. |

Three silent managed exchanges trigger fallback to v1. The host attempts v2 recovery after 24 hours, independently of successful v1 reports.

The reporter saves an immediate full report deadline with each command result. If the inventory is unavailable or exceeds the report limit, the reporter can still poll and deliver pending results. A successful poll leaves the previous inventory in place and the full report scheduled for retry. A manual report returns a failure while the requested refresh is incomplete.

Uninstall before moving the executable. To retire a client, also use the collector's `status` command to identify it, then `revoke ID` to remove its authorization and snapshot. Protect or securely remove the local reporter state separately.

## Let the collector renew certificates and update FastACME

Remote management is optional and off by default. Reporting alone accepts no renewal commands. With it, the collector can ask this host to renew a certificate that the host already manages or to update FastACME. The collector never connects to the host. A command waits on the collector and travels in the reply to the host's next request.

Management needs a collector that supports it. The [collector's management guide](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/management.md) explains how to create the management key and queue commands.

### What you allow

The host administrator enables each capability separately.

| Capability | What the holder of the management key can do | What stays impossible |
| --- | --- | --- |
| `renew` | Run one existing renewal ID, which may include multiple certificate orders, with the plugins, scripts and credentials you configured for it. A forced request can run before the certificate is due. | Create or change a renewal, choose hosts, change validation or installation, pass a path, a script, an argument or a credential, or read anything from the host. |
| `update` | Install the latest FastACME release on this host, and restore the version that the last update replaced. Available from version 2.9.0. | Choose an address, a file or an older release. The host downloads the release from GitHub itself and accepts only files that match the [signed manifest](updates.md#install-an-update). |
| `update-major` | The same for a release with a higher major version. Has no effect without `update`. | As for `update`. |

FastACME allows one remote attempt per renewal ID every 10 minutes and at most six in 24 hours, including at most one forced attempt. An attempt that never started, such as a `busy` result, does not count. A forced attempt can count toward CA rate limits and repeat installation steps such as a service reload. The collector receives no private key or installation credentials. Updates and rollbacks together have the same limits: one attempt every 10 minutes and at most six in 24 hours.

A signed request identifies one existing renewal or one release version. The host checks the following conditions.

1. The signature verifies against the management key you pinned. The management key is encrypted with a passphrase that the collector does not store.
2. The command has the known format and is addressed to this host.
3. Its sequence number is higher than that of every command this host has consumed, so a command runs at most once.
4. Its times are within bounds and it has not expired. It was issued no more than five minutes in the future, it expires after it was issued, and it is valid for at most 30 days. The host allows a clock difference of five minutes.
5. You enabled the capability for its action.

The host discards a command that fails rule 1, 2 or 3 and reports nothing. It reports a command that fails rule 4 or 5 as rejected. The complete wire format is in the [protocol document](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/protocol.md). The protocol has not been independently audited.

### Turn it on

Run `manage-key` on the collector to create or display the public key and SHA-256 fingerprint. For [offline signing](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/management.md#sign-commands-on-another-machine), use `sign-command --key management.key` on the signing machine. Transfer the `fam1.` public key to the host and compare the fingerprint over a trusted channel.

On the host, run the command from the paired installation with administrative privileges.

```sh
sudo ./wacs --collector manage
```

1. Paste the complete `fam1.` management key. The screenshot shows only the prefix.
2. Compare the displayed fingerprint with the one from the collector or signing machine. Answer `y` only if they are identical.
3. Answer `y` to allow signed requests to run existing renewals, including forced runs before a certificate is due. Press Enter to pin the key without allowing any actions.
4. Answer `y` to allow signed requests to install signed FastACME releases on this host and to restore the previous version. A second question asks whether this includes releases with a new major version.
5. Enter the number of minutes between polls, from 5 to 1440, or press Enter to keep the displayed interval (15 minutes by default).

![The administrator confirms the SHA-256 fingerprint, allows signed requests to run existing renewals and to update FastACME, declines new major versions and accepts the 15-minute poll interval.](screenshots/collector-manage.png)

The next report tells the collector what this host allows. A running service picks up the change within five minutes. Run `wacs --collector once` to send that report now.

Use `wacs --collector status` to check the client ID, pinned fingerprint, allowed actions, poll interval and last consumed sequence. This example uses an isolated `--data` directory. A machine pairing also shows the service status.

![Reporter status shows the client ID, last acknowledgment, next scheduled attempt and pinned fingerprint. The allowed actions are renew and update, the poll interval is 15 minutes and the last consumed sequence is 0.](screenshots/collector-status.png)

Run `manage` again to change the key, the allowed actions or the interval. Pairing again with `setup` turns management off, because the opt-in belongs to one collector.

### Turn it off

```sh
sudo ./wacs --collector manage --off
```

The host discards the management key, stops accepting new commands and sends ordinary reports again. It keeps the last sequence number, so pinning the same key later cannot replay an old command. If an update or rollback has already started, the reporter waits for its outcome. It keeps the result for delivery when you enable management again with the same key.

### How a command runs

The reporter polls at the configured interval while management has at least one capability enabled. Commands can arrive in the next successful managed exchange. Offline periods, fallback and earlier work can delay delivery.

For a renewal, a separate short-lived FastACME process runs the same code as the scheduled renewal task for that one renewal. On Windows and on Linux without the action units, the reporter starts that process. With the Linux action units installed, the reporter passes signed commands to [the action service](#the-reporter-service-with-management-on). The reporter itself never loads renewal plugins or their credentials. Remote, scheduled and interactive runs using the same configuration coordinate through `renewals.lock` in that folder. A command waits up to 15 minutes for a running renewal and is stopped after 45 minutes.

An update or a rollback follows the same steps as [`wacs --update` and `wacs --rollback`](updates.md) and runs outside the reporter, because it stops the reporter to replace its files. On Linux it runs in the action service. On Windows it runs in a separate process. The reporter sends nothing during this time. The result follows with the first report after the restart.

The collector receives a status and a short fixed text for each command. Details stay in the FastACME log on the host.

| Result | Meaning |
| --- | --- |
| `applied` (`renewed`) | The runnable orders completed successfully. A normal run can reuse cached material. Verify the live binding separately. |
| `applied` (`not-due`) | The renewal is not due. Nothing changed. Use a forced renewal to renew anyway. |
| `failed` (`renewal-failed`) | The renewal ran and failed. Read the FastACME log on the host. |
| `failed` (`persistence-failed`) | Check the installed certificate and reconcile the renewal history before retrying. The host could not save the outcome. |
| `failed` (`busy`) | Another renewal or update held the lock for more than 15 minutes. Queue the command again. |
| `failed` (`timeout`) | The action was stopped after 45 minutes. |
| `failed` (`interrupted`) | The reporter stopped while the action ran. Check the certificate or the installed version on the host. The command is not repeated. |
| `failed` (`unavailable`) | This installation cannot start actions for the reporter. See below. |
| `rejected` (`capability`) | You have not allowed this action on the host. |
| `rejected` (`expired`) | The command reached the host after its expiry time, or its issue and expiry times are outside the limits. Check the clocks on both machines. |
| `rejected` (`unknown-renewal`) | The host has no renewal with that ID. |
| `rejected` (`renewal-unavailable`) | Back up the configuration and reconcile duplicate or unreadable files for that ID before retrying. |
| `applied` (`updated`) | The new version is installed and the reporter runs again. |
| `applied` (`restored`) | The previous version is installed and the reporter runs again. |
| `failed` (`download-failed`) | The release could not be downloaded or did not match the signed manifest. Nothing was changed. Check outbound HTTPS access to GitHub. |
| `failed` (`update-failed`) | The new version did not pass its test or the files could not be replaced. The host still runs the version it had before. Read the FastACME log on the host. |
| `failed` (`update-incomplete`) | The installed version could not be restored. [Reinstall FastACME](getting-started.md#upgrade-an-existing-installation) on the host. |
| `rejected` (`not-latest`) | A newer release than the requested one is available. Request the update again after the collector has checked for updates. |
| `rejected` (`not-newer`) | The host already runs the requested version or a newer one. |
| `rejected` (`no-previous`) | The requested version is not the one that the last update replaced. |
| `rejected` (`manual-update`) or (`update-unavailable`) | The release or this installation [needs a manual update](updates.md#when-a-manual-update-is-needed). |
| `rejected` (`rate-limited`) | Check the [limits](#what-you-allow). Wait for the relevant 10-minute or 24-hour window to pass. |

Commands run only from the standalone `wacs` executable in machine mode. A test directory selected with `--data` receives commands and answers them with `unavailable`.

### The reporter service with management on

On Windows the reporter runs as LocalSystem. Allowing an action updates the service privileges used for IIS, certificate store and file installation. Test your [installation scripts](troubleshooting.md#scripts) under the actual service account. Use the scheduled task if a script needs privileges the reporter lacks.

With the FastACME Linux service, reporting and remote actions run in separate processes. The reporter remains restricted to writing its own state. Allowing an action adds two systemd units.

| Unit | Purpose |
| --- | --- |
| `fastacme-action.path` | Watches for a signed request and starts the action service. |
| `fastacme-action.service` | Checks the signed request against local consent and runs one renewal, update or rollback using the installed client. The service stops after the command completes or reaches its 45-minute timeout. |

The running reporter picks up installation or removal of the action units on the next command. During a refresh, FastACME restarts a running Linux reporter only if its reporter unit text changes. A stopped reporter stays stopped.

`wacs --collector status` shows whether the action queue is active. An idle action service is normal. If a request waits two minutes without being picked up, the reporter removes it and returns `unavailable`. Check `systemctl status fastacme-action.path` and `journalctl -u fastacme-action.service` on the host.

Use the scheduled job for installation scripts that need to change kernel settings, the clock or host name, or start containers. Review [script parameters](troubleshooting.md#scripts) before enabling remote renewal.

- `manage` records your choice and refreshes an existing service. It does not install the reporter. FastACME installs the Linux action units only when both a reporter service and at least one allowed action are in place.
- `manage --off` or a successful new pairing clears consent and removes the Linux action units. A new pairing clears consent even if you decline service installation.
- `install` and `enable` start the reporter and apply the saved choices. `uninstall` removes the reporter and action units while keeping the pairing.

**After `disable` on Linux**, the reporter and `fastacme-action.path` are stopped. Foreground `once` and `run` can still send reports. While the action units are installed and the queue is inactive, requests return `unavailable`. Run `sudo ./wacs --collector enable`, check for `queue active=True` in `status`, then resubmit any affected request.

Cancelling a queued command on the collector stops its delivery only. A command that already left the collector stays valid on the host until it expires or the host consumes a higher sequence number. Disabling management stops delivery to that host. Before enabling it again, review `command list` on the collector and cancel any unexpired requests you no longer want.

### Reporter log

The reporter records reports, polls and commands in `%ProgramData%\FastACME-Reporter\reporter.log` on Windows or `/var/lib/fastacme-reporter/reporter.log` on Linux. Lines carry times, sequence numbers, renewal IDs and result codes. They never carry keys or renewal output. The file is limited to 1 MiB and one older copy.

Two local failures can prevent a report from leaving the host. For `reason=snapshot-unavailable`, check the renewal files, certificate cache and service account permissions. For `reason=report-too-large`, the managed report exceeds the [inventory limits](#what-the-collector-receives).

When the collector sends an encrypted refusal, the log shows `result=rejected reason=CODE` for an ordinary report or `reply=rejected reason=CODE` for a managed request. The refusal ends the current exchange. A paired reporter retries on its normal failure schedule. An expired pairing key or a transfer outside the clock window can result in no reply (`no-acknowledgement` or `reply=none`).

| Code | Meaning |
| --- | --- |
| `clock` | The host clock differs from the collector clock by more than five minutes. |
| `stale` | The report is not newer than the last one the collector accepted. The host clock moved backward. |
| `duplicate` | The collector saw the same report before. |
| `signature` | The signing key does not match the one paired with this client ID. Pair the host again. |
| `invalid` | The collector could not read the report. Check that both programs are current. |
| `expired` | The pairing key expired before the first report. Get a fresh key. |
| `no-report` | A poll arrived before the first full report. The next report resolves it. |

### Older collectors

A collector without management support does not answer the newer request format. After three exchanges without an answer, the reporter sends ordinary reports again, so the dashboard stays current, and tries the newer format once a day. `status` shows that state. No command can arrive during that time.

### Collector key changes

Reporting key rotation works with management off. It leaves the management key and local renewal consent unchanged.

1. On the collector, start [rotation](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/deployment.md#rotate-the-reporting-key) with `rotate-reporting-key`. Both reporting keys remain valid.
2. The first accepted exchange can announce the new key. Check `reporter.log` for `reporting key updated` and compare its SHA-256 fingerprint with the collector's `status` output.
3. Wait for a **second accepted report or poll using the new key**. Check that `previous reporting key` disappears from that client's line in the collector's `status`. Older reporters can still receive acknowledgments while using the old key. Upgrade them or pair them again and revoke the old IDs.
4. Run `rotate-reporting-key --retire` only after every paired host has switched and any pending pairings that use the old key have been resolved. A host left on a retired key needs fresh pairing and a new local opt-in for remote renewal.

## What the collector receives

The client reads renewal history for the configured default ACME endpoint and matches successful orders against cached PFX files. It reports DNS names and IP addresses, UTC expiry, public key type and the configured challenge method. A certificate can contribute several rows. Challenge details can be `unknown` and reflect current configuration. The snapshot cannot confirm which certificate a live site serves.

Each row also carries the result of the renewal's latest run: its time, whether it succeeded, and the number of consecutive failed runs. It carries no error text. Collector uses it for alerts about failed scheduled renewals. Collector 1.2.0 and earlier do not accept it; the client then sends the report again without it and leaves it out for 7 days.

Reports include a client ID, timestamp, nonce and FastACME version. The client signs and encrypts the report. From version 2.8.0, it also timestamps the transfer ID of every report and poll. After accepting one such request, Collector 1.3.0 and later require timestamps within five minutes of its clock for that client ID. See [rollback guidance](#roll-back-a-paired-host) before downgrading.

Network observers can still see addresses, timing, packet sizes and the client ID. Certificate private keys, cache passwords, DNS credentials and renewal files stay local.

Each accepted report replaces the previous snapshot for that client, including an empty report. The limits are 4,096 rows and 1 MiB of report JSON. An unreadable renewal or missing current certificate can block the whole report.

With remote management on, each row also carries the ID of its renewal, and each request carries the allowed actions, the sequence number of the last consumed command and the results of recent commands. Requests then also arrive at every poll.

Machine state includes the signing key, derived shared secret, collector endpoint and schedule. The original enrollment token is discarded. With remote management on, it also includes the pinned management key, your choices, the last sequence number and results that the collector has not confirmed yet.

- Windows uses machine-scoped DPAPI and restricts `%ProgramData%\FastACME-Reporter\state.json` to Administrators and SYSTEM.
- Linux stores unencrypted state in `/var/lib/fastacme-reporter/state.json`. The root-owned directory requires mode `0700` and the file requires `0600`. With the action units installed, `/etc/fastacme-reporter/management.json` records the local opt-in. `/var/lib/fastacme-action` holds the action service's sequence, attempt history and outcome.

## If reporting stops

- **No acknowledgment.** Read the last lines of `reporter.log`. A [reason code](#reporter-log) names the cause. Otherwise, check the active UDP listener, firewall, time synchronization and key lifetime. Plaintext replies are ignored. If the collector paired a client but the reply was lost, revoke that unused identity and obtain a fresh key. Failed setup preserves any previous local pairing.
- **Old timestamp.** Check `status` and run `once` to test an existing pairing. Confirm the service account can read the intended settings, renewal directory and cache. First setup allows a missing endpoint directory. Later attempts require it to exist.
- **A command stays queued.** The host fetches commands when it polls. Check the poll interval and the allowed actions in `status`, confirm that the service runs, and read `reporter.log`. A line with `reply=none` means the collector did not answer. A line with `command discarded` means the command did not verify against the pinned key, was not addressed to this host or was already consumed.
- **Service command failed.** Check elevation, ownership, write permissions and the executable path. Management refuses a conflicting service registration or modified unit. Retry after any active report completes.
