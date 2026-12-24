# Unattended use

[FastACME](../README.md) / Unattended use

Every answer in the interactive menu has a command-line option. A command that names a source with `--source` runs without prompts, so that a script, a configuration management tool or an image build can create the same renewal on every machine. Work through [your first certificate](first-certificate.md) once to see the steps that the options stand for.

## Create a certificate

This command creates the certificate from the first certificate page. Run it as root on Linux or as an administrator on Windows.

```sh
./wacs --source manual --host www.example.com,example.com \
  --validation selfhosting \
  --store pemfiles --pemfilespath /etc/ssl/example \
  --installation script --script /usr/local/bin/reload-web.sh \
  --accepttos --emailaddress admin@example.com
```

![Log of an unattended order: both names are authorized with http-01 validation, the certificate is downloaded, the PEM files are exported, the script runs and the renewal is added](screenshots/unattended-order.png)

Each part of the order has one option that selects a plugin, and each plugin adds its own options. `wacs --help` lists all of them.

| Part | Options in the example | When the option is left out |
| --- | --- | --- |
| Source | `--source manual --host` | Required for a new certificate. `--source` starts unattended mode. |
| Validation | `--validation selfhosting` | `selfhosting`, the built-in listener for HTTP validation. |
| Order | not used | `single`, one certificate for all names. |
| Key | not used | `rsa`. Use `--csr ec` for an elliptic curve key. |
| Store | `--store pemfiles --pemfilespath` | The Windows Certificate Store on Windows and `pemfiles` on other systems. |
| Installation | `--installation script --script` | No installation step, except that `--source iis` also installs to IIS. |
| Account | `--accepttos --emailaddress` | See [account and terms of service](#account-and-terms-of-service). |

The defaults can be changed in `settings.json`, for example with `Validation.DefaultValidation`, `Csr.DefaultCsr` and `Store.DefaultStore`.

To test a command, add `--test` for the test CA and `--notaskscheduler` to leave scheduling alone. In test mode the client waits for a key at the end unless you also pass `--closeonfinish`.

The renewal manager can print the command line of an existing renewal: choose **A** at the main menu and then **L**. Review the result before you use it. It masks secrets and names the program `wacs.exe` on every system.

## Account and terms of service

The first order for a CA creates an account. When the CA publishes terms of service, the command has to pass `--accepttos`, which states that you have read and accepted them. Without it the client prints the address of the terms and stops with an error. `--emailaddress` gives the CA a contact address for the account and may be left out where the CA does not require one.

To create the account ahead of the first order, for example while preparing a machine, use `--register`:

```sh
./wacs --register --accepttos --emailaddress admin@example.com
```

## Secrets

Keep API tokens and passwords out of scripts and job definitions. Store each secret once in the vault of the client and pass its key wherever an option expects the secret.

```sh
./wacs --vaultstore --vaultkey vault://json/pem-password --vaultsecret 'the password'
./wacs --source manual --host api.example.com --store pemfiles --pemfilespath /etc/ssl/example --pempassword vault://json/pem-password
```

The value after `--vaultsecret` can end up in the history of the shell. To avoid that, enter the secret under **O**, **Manage secrets** at the main menu. By default the vault is a file in the configuration folder of one CA, so store a secret with the same `--test` or `--baseuri` options as the order that uses it.

## Name and change a renewal

`--friendlyname` sets the name that lists and notifications show. `--id` sets the identifier of the renewal, which is also the name of its file.

```sh
./wacs --source manual --host api.example.com --id api --friendlyname "API" --csr ec --store pemfiles --pemfilespath /etc/ssl/example
```

A command with the `--id` of an existing renewal replaces the settings of that renewal. Without `--id`, a command with the friendly name of an existing renewal replaces that one. The log then shows `Overwriting previously created renewal`. This makes a creation command safe to run again when the settings change.

A certificate that was issued within the last day is taken from the cache when the same order is requested again. Add `--nocache` to request a new one. Each new certificate counts toward the rate limits of the CA.

## Manage renewals

| Task | Command |
| --- | --- |
| List the renewals with their due dates and errors | `wacs --list` |
| Renew every certificate that is due | `wacs --renew` |
| Renew one certificate now | `wacs --renew --id api --force` |
| Stop renewing a certificate | `wacs --cancel --id api` |
| Revoke a certificate | `wacs --revoke --id api` |

`--friendlyname` selects renewals in place of `--id` and accepts patterns with `*` and `?`, for example `--cancel --friendlyname "API*"`.

Canceling removes the renewal and leaves the certificate files and installed certificates in place. Revoke a certificate only when its key may be compromised. A revoked renewal becomes due, so cancel it as well if the certificate is no longer needed.

## Exit codes and logs

The client exits with code `0` when the command succeeded. After an error the exit code is not zero: `255` on Linux and `-1` on Windows. This covers a failed validation, a missing `--accepttos`, a failed installation script and a `--renew` run in which a renewal failed. A `--renew` run with nothing due exits with `0`.

```sh
if ! ./wacs --renew; then
    echo "FastACME reported an error" >&2
fi
```

A failed renewal stays in place and is tried again on the next run. `wacs --list` shows the number of errors for each renewal. The log files are in the `Log` folder of the configuration folder. Add `--verbose` for more detail on the console. Keep logs private, as the [troubleshooting](troubleshooting.md#collect-a-useful-report) page describes.

## Scheduling

After the first successful order the client schedules a daily run of `wacs --renew` when none exists yet. Pass `--notaskscheduler` to prevent that, for example when another scheduler starts the client. `--setuptaskscheduler` creates or updates the job on its own.

On Linux the job is a script in `/etc/cron.daily` with the name `FastACME`, the host of the CA and an identifier. On Windows it is a task in Task Scheduler. Before the job is created, the client checks who can change the [installation folder](troubleshooting.md#startup-and-permissions).

Continue with [renewals and scheduled execution](renewals.md), which covers the identity of the job, a staging test of the scheduled path and rollback.
