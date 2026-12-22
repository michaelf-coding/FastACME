# Update FastACME

FastACME checks once a day for a newer release and can install it for you. Both features are available from version 2.9.0. To update from an older version, follow the [upgrade checklist](getting-started.md#upgrade-an-existing-installation).

## Update notifications

The check is on by default. It runs at the end of the scheduled renewal run, or when you open the main menu if no check ran that day. It downloads the [signed update manifest](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/update-manifest.md) from `github.com` through the configured proxy and sends no information about your certificates or renewals. The check never installs anything.

| Where | What happens |
| --- | --- |
| Main menu | Shows the available release each time you start the program interactively, with a choice to install it. |
| Log and Windows Event Log | The scheduled run logs one warning for each release. |
| Email | The scheduled run sends one message for each release if email notifications are configured. Set `Notification.Email.NotifyOnUpdate` to `false` to stop these messages. |
| Notification script | Set `Notification.Script.NotifyOnUpdate` to `true` to run the script with event type `update`. `{UpdateVersion}` and `{UpdateUrl}` contain the version and the address of the release notes. |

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
3. The files to be replaced are copied to `updates/previous` in the configuration folder.
4. The [reporter service](collector.md) is stopped if it is running from this folder. The client and the installed plugins are replaced together.
5. The new version is started once to load the settings, plugins and renewals. It must find at least as many plugins and renewals as before. It does not renew certificates or send messages.
6. The reporter service is started again and observed for 10 seconds.

If a step fails, FastACME restores the previous version and starts its service. If the update is interrupted, for example by a power failure, the previous version is restored the next time FastACME starts as administrator or root. This includes the scheduled renewal run.

Your `settings.json`, renewals, certificates, pairing, and scheduled task or cron job stay as they are. Files that are part of the release, such as `settings_default.json`, `Web_Config.xml` and `Scripts/README.txt` (a link to external examples), are replaced. Keep your own changes in files with other names.

### When a manual update is needed

FastACME stops before changing anything and explains why in these cases:

- The release needs manual steps, or your version is too old to update to it directly.
- The program was installed as a .NET tool. Use `dotnet tool update`.
- The executable was renamed, or the program folder fails the [ownership and permission check](troubleshooting.md#startup-and-permissions).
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

This restores the program files that the last update replaced and restarts the reporter service if it was running. One previous version is kept. Settings, renewals and certificates are not changed.

A rollback is refused when the older version cannot read data written by the newer one. FastACME shows this before such an update is installed. Back up the configuration folder before you continue, and follow the [rollback instructions](renewals.md#switch-over-or-roll-back) if you need to return.
