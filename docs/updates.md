# Update FastACME

FastACME checks once a day for a newer release and can install it for you. Both features are available from version 2.9.0. To update from an older version, follow the [upgrade checklist](getting-started.md#upgrade-an-existing-installation).

**Updating to 2.10.0.** The normal update command is available from 2.9.0 and 2.9.1. It stops if the Huawei Cloud plugin is installed, so [move those renewals first](getting-started.md#move-away-from-huawei-cloud-dns). `wacs --rollback` is not available afterwards, because 2.9.1 cannot read renewals that use the new plugins. Save the program, plugins and configuration separately. If you manage several clients from Collector, back up each client first. See the [release notes](release-notes/2.10.0.md) for other changes to check before the update.

**Release candidates.** The daily check and `wacs --update` only offer stable releases, so a candidate is [installed by hand](getting-started.md#upgrade-an-existing-installation). An installed candidate is offered the stable release of the same version when it is published. `wacs --rollback` cannot undo an installation by hand. Keep the previous client, its plugins and a backup of the configuration.

## Update notifications

The check is on by default. It runs at the end of the scheduled renewal run, or when you open the main menu if no check ran that day. It downloads the [signed update manifest](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/update-manifest.md) from `github.com` through the configured proxy and sends no information about your certificates or renewals. The check never installs anything.

| Where | What happens |
| --- | --- |
| Main menu | Shows the available release each time you start the program interactively, with a choice to install it. |
| Log and Windows Event Log | The scheduled run logs one warning for each release. |
| Email | The scheduled run sends one message for each release if email notifications are configured. Set `Notification.Email.NotifyOnUpdate` to `false` to stop these messages. |
| Notification script | Set `Notification.Script.NotifyOnUpdate` to `true` to run the script with event type `update`. `{UpdateVersion}` and `{UpdateUrl}` contain the version and the address of the release notes. |
| Webhook | Set `Notification.Webhook.NotifyOnUpdate` to `true` to send a [webhook](notifications.md#webhooks) with the event `update`. |

If a notification cannot be sent, the next scheduled run tries again. A release is marked as a security release if it, or a release you skipped, fixes a security problem.

To turn the check off, add `"UpdateCheck": false` to the `Client` section of `settings.json`. This setting replaces `Client.VersionCheck`, which no longer has any effect. **More options > Check for updates** always checks immediately. A host without internet access keeps working normally, and the failed check appears only in the verbose log.

## Install an update

Start FastACME as administrator or root and choose **Update to FastACME** in the main menu, or run:

```
wacs --update
```

FastACME shows the version, the release notes and the files to download, and asks for confirmation.

| Argument | Effect |
| --- | --- |
| `--check` | Show what would be installed without changing anything. |
| `--yes` | Do not ask for confirmation. Required when there is no console, for example in a script. |
| `--fromfolder <folder>` | Install from a folder instead of the internet. See [hosts without internet access](#hosts-without-internet-access). |

The update runs in this order:

1. The manifest must be signed with a FastACME release key. Every archive must have the size and SHA-256 checksum listed in the manifest.
2. FastACME waits up to 15 minutes for running renewals to finish and prevents new ones from starting.
3. The files to be replaced are copied to `updates/<installation-id>/previous` in the configuration folder. The ID comes from the full program path. Installations that share a configuration folder keep separate downloads and backups.
4. FastACME records the installation folders and [reporter service](collector.md) state before stopping the reporter. The client and the installed plugins are replaced together.
5. The new version loads the settings, plugins and renewals for the same ACME endpoint as the original check, including one selected with `--baseuri`. It must find at least as many plugins and renewals as before. It does not renew certificates or send messages.
6. FastACME restarts previously running services and observes them for 10 seconds. On Linux, the reporter and action queue retain their individual enabled and running states.

If a step fails, FastACME normally restores the previous version. Once a release that forbids rollback reaches reporter startup, the new version stays installed because it may have converted its data. If FastACME cannot restart the intended service even after recovery, it reports an error and leaves the update pending.

Your `settings.json`, renewals, certificates, pairing, and scheduled task or cron job stay as they are. Files that are part of the release, such as `settings_default.json`, `Web_Config.xml` and `Scripts/README.txt` (a link to external examples), are replaced. Keep your own changes in files with other names.

If two installations share a configuration folder, their default `plugins` directory is shared too. An update or rollback can replace plugins used by both programs. Set a separate `Client.PluginPath` for each installation if they need to run different plugin versions.

### Remove unused plugin libraries

An update does not delete libraries that the plugins no longer use. FastACME still opens every library in the plugin folder when it starts, and vulnerability scanners can report them. On Linux, two of the Arsys libraries also log `Error loading assembly`. After updating from 2.9.1 or earlier, delete these files from the plugin folder:

| Plugin | Unused libraries |
| --- | --- |
| Aliyun | `AlibabaCloud.*.dll`, `Aliyun.Credentials.dll`, `Tea.dll` |
| Arsys | `Microsoft.Extensions.ObjectPool.dll`, `System.Security.Cryptography.Xml.dll`, `System.ServiceModel.dll`, `System.ServiceModel.*.dll` |
| Cloudflare | `FluentCloudflare.dll` |
| DigitalOcean | `DigitalOcean.API.dll`, `RestSharp.dll` |
| RFC 2136 | `ARSoft.Tools.Net.dll` |

Wait until the new version has renewed a certificate. [Going back to the previous version](#go-back-to-the-previous-version) does not restore files that you deleted. Keep `Newtonsoft.Json.dll`, which other plugins share, and any library that a custom plugin needs.

### Recover an interrupted update

**If 2.9.0 started the update**, its journal lacks the installation paths that later versions need for automatic recovery. If the new executable is in place and recovery stops, follow the manual repair steps below. Use your separate backup to identify the correct files for this installation.

The next administrator or root run, including a scheduled renewal, checks `update-in-progress.json` in the program folder. FastACME stops the current reporter, restores the previous version when safe or resumes the new version when rollback is unsafe, verifies the executable and restarts the saved services. A busy updater or a failed recovery stops that run before renewals start. Retry after the other process finishes or the service problem has been corrected.

If the program cannot start or automatic recovery keeps failing, pause scheduled jobs and stop the reporter and action queue. Preserve the journal, the configuration and the entire `updates` directory. The journal's `folder` field identifies the directory containing `previous`. Check that `programFolder` and `pluginFolder` match the installation being repaired. Older backups in `updates/previous` without folder bindings remain available for manual recovery.

- If the scheduled executable is missing, restore the matching executable from a verified release archive to its original path and retry recovery. Windows needs a filesystem that supports hard links to replace a running executable.
- If the journal or backup is incomplete, restore a complete, verified copy of the client and matching plugins. Use the new version if rollback is unsafe or uncertain. To downgrade in that case, also restore the corresponding pre-update configuration backup.
- After a manual repair, archive the pending journal outside the program folder so that FastACME no longer attempts automatic recovery. Check the installed version, renewal list and `wacs --collector status`. Restore the previous service settings and resume scheduled jobs only when those checks pass.

### When a manual update is needed

FastACME stops before changing anything and explains why in these cases:

- The release needs manual steps, or your version is too old to update to it directly.
- The program was installed as a .NET tool. Use `dotnet tool update`.
- The executable was renamed.
- The program folder, or a separate plugin folder or one of its subfolders, fails the [ownership and permission check](troubleshooting.md#startup-and-permissions).
- A plugin is not part of the FastACME release, or the same plugin is installed twice.
- The configuration folder is inside the program or plugin folder.

Follow the [upgrade checklist](getting-started.md#upgrade-an-existing-installation) instead.

### Hosts without internet access

On another computer, download these files from the [release](https://github.com/michaelf-coding/FastACME/releases):

- `update-manifest.json` and `update-manifest.json.sig`
- The client archive for this host, with the same platform and type (`pluggable` or `trimmed`)
- The archive of each installed plugin

Copy them to a folder on the host and run `wacs --update --fromfolder <folder>`. The signature and checksums are verified in the same way. Add `--check` to see which files are needed.

### Start the update from the collector

A host that [reports to a collector](collector.md) can also let the collector start its updates. This is off by default. Run `wacs --collector manage` on the host to [allow it](collector.md#what-you-allow). The collector sends a signed request with the version. The host downloads and verifies the release itself.

## Go back to the previous version

```
wacs --rollback
```

This restores the program files that the last update replaced and restarts the reporter service if it was running. FastACME keeps one previous version per installation. Before starting a rollback it checks that the backup belongs to the same program and plugin folders and that every required file exists. A missing file prevents a new rollback and leaves scheduled renewals available. If a rollback was already interrupted, repair the backup before retrying recovery. Settings, renewals and certificates are not changed.

A rollback is refused when the older version cannot read data written by the newer one. FastACME shows this before such an update is installed. Back up the configuration folder before you continue, and follow the [rollback instructions](renewals.md#switch-over-or-roll-back) if you need to return.
