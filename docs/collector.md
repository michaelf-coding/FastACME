# Report certificate status to your collector

[FastACME](../README.md) / [FastACME-Collector](https://github.com/michaelf-coding/FastACME-Collector)

Reporting is off by default. You can pair a machine, send a report on demand or run a separate reporting service. Renewal jobs keep their own schedule.

Pair the **FastACME 2.5.0 review build** on `feature/collector-2.5` with [Collector 1.0](https://github.com/michaelf-coding/FastACME-Collector/tree/feature/collector-1.0). They have independent release cycles. The [published v2.5.0 release](https://github.com/michaelf-coding/FastACME/releases/tag/v2.5.0) and the earlier `v2.5.0-rc.1` tag do not include reporting. Check for `wacs --collector help` before pairing.

## Build the review client

Install Git and the .NET 10 SDK. Clone the review branch with its submodules.

```sh
git -c core.longpaths=true clone --branch feature/collector-2.5 --recurse-submodules https://github.com/michaelf-coding/FastACME.git
cd FastACME
```

Choose the publish command for your platform.

```sh
dotnet publish src/main/wacs.csproj -c Release -r win-x64 --self-contained true
dotnet publish src/main/wacs.csproj -c Release -r linux-x64 --self-contained true
```

Keep the contents of the relevant `src/main/bin/Release/net10.0/<runtime>/publish/` directory together. Protect the executable, adjacent files and parent directories against changes by untrusted users. Back up existing settings before replacing files.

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

The Windows service is `FastACMEReporter` and runs as LocalSystem.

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

Only a running service or foreground process follows the schedule. Acknowledgment schedules the next report 24 hours later. Each send allows up to four attempts over ten seconds, starting near 0, 2.5, 5 and 7.5 seconds. An unsuccessful report from a paired client schedules another attempt in one hour. Restarting preserves the deadline.

Uninstall before moving the executable. To retire a client, also use the collector's `status` command to identify it, then `revoke ID` to remove its authorization and snapshot. Protect or securely remove the local reporter state separately.

## What the collector receives

The client reads renewal history for the configured default ACME endpoint and matches successful orders against cached PFX files. It reports DNS names and IP addresses, UTC expiry, public key type and the configured challenge method. A certificate can contribute several rows. Challenge details can be `unknown` and reflect current configuration. The snapshot cannot confirm which certificate a live site serves.

Reports include a client ID, timestamp, nonce and FastACME version. The client signs and encrypts the report. Network observers can still see addresses, timing, packet sizes and the client ID. Certificate private keys, cache passwords, DNS credentials and renewal files stay local.

Each accepted report replaces the previous snapshot for that client, including an empty report. The limits are 4,096 rows and 1 MiB of report JSON. An unreadable renewal or missing current certificate can block the whole report.

Machine state includes the signing key, derived shared secret, collector endpoint and schedule. The original enrollment token is discarded.

- Windows uses machine-scoped DPAPI and restricts `%ProgramData%\FastACME-Reporter\state.json` to Administrators and SYSTEM.
- Linux stores unencrypted state in `/var/lib/fastacme-reporter/state.json`. The root-owned directory requires mode `0700` and the file requires `0600`.

## If reporting stops

- **No acknowledgment.** Check the active UDP listener, firewall, time synchronization and key lifetime. Plaintext replies are ignored. If the collector paired a client but the reply was lost, revoke that unused identity and obtain a fresh key. Failed setup preserves any previous local pairing.
- **Old timestamp.** Check `status` and run `once` to test an existing pairing. Confirm the service account can read the intended settings, renewal directory and cache. First setup allows a missing endpoint directory. Later attempts require it to exist.
- **Service command failed.** Check elevation, ownership, write permissions and the executable path. Management refuses a conflicting service registration or modified unit. Retry after any active report completes.
