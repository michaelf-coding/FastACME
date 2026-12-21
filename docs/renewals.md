# Renewals and scheduled execution

[FastACME](../README.md) / Renewals

A renewal describes how to obtain and install a replacement certificate. A scheduled job starts the client to check which renewals are due. Changing one does not automatically retire other jobs or clients.

## Inspect a test configuration

Run commands from the build directory under the same identity used for testing. Confirm the [active settings](getting-started.md#inspect-the-menu) first. The working directory alone does not isolate renewals.

```powershell
.\wacs.exe --test --list --closeonfinish
```

The main menu shows the number due next to **R** and the total next to **A**. A new configuration has no renewals. **A** opens management and **R** processes due renewals. Check the CA and configuration directory before selecting **R**.

## Check the renewal identity

Choose **O** at the main menu to inspect additional settings.

![More options menu showing secrets, validation, scheduling, notifications, account settings, configuration protection and updates](screenshots/more-options.png)

- Verify that the scheduled identity can read protected configuration and write to the intended certificate store.
- Check global validation settings before overriding an individual renewal.
- Inspect scheduled jobs for another client processing the same names. Confirm the executable path, flags, user and permissions.
- Verify the notification destination before sending a test. Keep diagnostic logs and account files private.

Windows updates the scheduled task in place and keeps its existing identity unless you choose a different one. If the account needs a password, update the task interactively. On Linux, run explicit cron setup (`--setuptaskscheduler`) as root. After a setup error, check which job is still registered and where it points.

## Exercise the scheduled path in staging

The following command can issue certificates and run installation steps for **due** test renewals. Run it only after checking each entry in the staging list.

```powershell
.\wacs.exe --test --renew --notaskscheduler --closeonfinish
```

A successful exit with nothing due verifies only that the check ran. For a renewal test, compare the certificate serial number and expiry before and after a due run. Verify the served certificate independently, check that temporary TXT values are gone, and confirm the next scheduled run.

A due renewal replaces the previously installed certificate. After a failed installation, a retry can reuse a fresh certificate from the cache. Check all destinations before retrying. A failed [installation script](troubleshooting.md#scripts) can leave some files or bindings updated.

## Update notifications

From 2.9.0, FastACME checks once a day whether a newer release is available. The check is on by default. It runs at the end of the scheduled renewal run, or when you open the main menu if no check ran that day. It downloads the [signed update manifest](https://github.com/michaelf-coding/FastACME-Collector/blob/main/docs/update-manifest.md) from `github.com` through the configured proxy and sends no information about your certificates or renewals. It does not install anything.

| Where | What happens |
| --- | --- |
| Main menu | Shows the available release each time you start the program interactively. |
| Log and Windows Event Log | The scheduled run logs one warning for each release. |
| Email | The scheduled run sends one message for each release if email notifications are configured. Set `Notification.Email.NotifyOnUpdate` to `false` to stop these messages. |
| Notification script | Set `Notification.Script.NotifyOnUpdate` to `true` to run the script with event type `update`. `{UpdateVersion}` and `{UpdateUrl}` contain the version and the address of the release notes. |

If a notification cannot be sent, the next scheduled run tries again. A release is marked as a security release if it, or a release you skipped, fixes a security problem.

To turn the check off, add `"UpdateCheck": false` to the `Client` section of `settings.json`. This setting replaces `Client.VersionCheck`, which no longer has any effect. **More options > Check for updates** always checks immediately. A host without internet access keeps working normally, and the failed check appears only in the verbose log.

## Switch over or roll back

Before production use, follow the [migration checklist](../DNS-01.md#moving-an-existing-renewal). Removing `--test` changes the CA and can select a different configuration. Review production settings independently. Retire the previous job only after confirming the replacement. If a cutover fails, pause the new job, restore the protected configuration and previous binding, verify the certificate being served, then resume the original job. For paired hosts, also follow the [reporter rollback steps](collector.md#roll-back-a-paired-host).
