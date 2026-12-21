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

## Updates

FastACME checks once a day for a newer release and can install it. See [update FastACME](updates.md).

## Switch over or roll back

Before production use, follow the [migration checklist](../DNS-01.md#moving-an-existing-renewal). Removing `--test` changes the CA and can select a different configuration. Review production settings independently. Retire the previous job only after confirming the replacement. If a cutover fails, pause the new job, restore the protected configuration and previous binding, verify the certificate being served, then resume the original job. For paired hosts, also follow the [reporter rollback steps](collector.md#roll-back-a-paired-host).
