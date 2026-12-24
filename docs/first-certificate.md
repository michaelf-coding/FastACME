# Your first certificate

[FastACME](../README.md) / First certificate

This page follows one order in the interactive menu, from the first prompt to the scheduled renewal. The example runs on Linux, validates over HTTP, writes PEM files and reloads a web server with a script. The menus are the same on Windows, where some choices differ. Run the order against the test CA first and repeat it for production once the result is right.

## Before you start

| Requirement | Details |
| --- | --- |
| A working client | Complete the [first run](getting-started.md) so that `wacs` starts and shows the main menu. |
| Names that reach this machine | For HTTP validation, every name on the certificate has to resolve to this machine, and the CA has to reach port 80. Wildcard names and machines that are not reachable from the internet need [DNS validation](../DNS-01.md). |
| Administrative rights | Run the client as root on Linux or as an administrator on Windows. It needs them to listen on port 80, to write the certificate and to schedule renewals. |
| A destination | Decide where the certificate goes. This example writes PEM files to `/etc/ssl/example`. On Windows the usual destination is the Windows Certificate Store. |
| A reload command | A service that reads the certificate at startup needs a reload after each renewal. This example uses a script. |

The script for this example reloads nginx. Save it as `/usr/local/bin/reload-web.sh` and make it executable with `chmod +x`. An installation script has to [exit with code `0`](troubleshooting.md#scripts) on success.

```sh
#!/bin/sh
# Reload the web server so that it serves the new certificate.
systemctl reload nginx
```

## Start an order in test mode

```sh
sudo ./wacs --test --notaskscheduler
```

`--test` selects the test CA from the settings and adds a few confirmation prompts. `--notaskscheduler` keeps the client from scheduling renewals for the test. Check the address after `Connecting to` at startup, then choose **M**, **Create certificate (full options)**. The client asks one question for each part of the order.

| Step | Prompt | Answer in this example |
| --- | --- | --- |
| Source | How shall we determine the domain(s) to include in the certificate? | **1**, Manually enter host names. Then `www.example.com,example.com` at `Host`. The first name becomes the common name. |
| Friendly name | Friendly name. `<Enter>` to accept or type desired name | **Enter** to accept the suggestion `[Manual] www.example.com`. The friendly name identifies the renewal in lists and commands. |
| Order | Would you like to split this source into multiple certificates? | **3**, Single certificate. |
| Validation | How would you like prove ownership for the domain(s)? | **1**, Let FastACME answer HTTP validation request. |
| Key | What kind of private key should be used for the certificate? | **2**, an RSA key pair. Choose **1** for an elliptic curve key. |
| Store | How would you like to store the certificate? | **3**, PEM encoded files. Then the folder `/etc/ssl/example` and **1** for no password on the private key file. |
| Installation | Which installation step should run first? | **1**, Start external script or program. Then the path of the script and its parameters. |
| Profile | Certificate profile to use | **1** to use the default. The prompt appears when the CA offers certificate profiles. |

The [source prompt](getting-started.md#inspect-the-menu) and the [validation list](getting-started.md#add-a-dns-provider-plugin) are shown on the first run page.

### Validation

With the first choice the client answers the request of the CA itself, on port 80. The client tests the listener before it offers the choice. When the choice is unavailable, the menu gives the reason, for example missing rights or another program on the port. If a web server already uses port 80, choose **Save verification files on (network) path** and enter the root folder of the site, or use [DNS validation](../DNS-01.md).

### Store and installation

The store list offers every destination that works on the machine. Unavailable choices are greyed out. A certificate can go to more than one store, so the list returns until you choose **No (additional) store steps**.

![Store prompt with the Windows Certificate Store unavailable on Linux, PEM files chosen, the folder /etc/ssl/example entered and no password set for the private key file](screenshots/certificate-store.png)

The PEM store writes these files, named after the common name of the certificate:

| File | Content |
| --- | --- |
| `www.example.com-crt.pem` | The certificate. |
| `www.example.com-chain.pem` | The certificate followed by the intermediate certificates. Most servers use this file together with the key. |
| `www.example.com-chain-only.pem` | The intermediate certificates. |
| `www.example.com-key.pem` | The private key. On Linux only the account that runs the client can read it. See [key access for services](troubleshooting.md#startup-and-permissions). |
| `www.example.com-chain-full.pem`, `www.example.com-chain-only-full.pem` | The same chains with the root certificate added, when the client can determine it. |

For the script, the client lists the values that it can pass as parameters, such as `{CertThumbprint}`, `{StorePath}` and `{RenewalId}`. The same values are available to the script as environment variables, for example `FASTACME_STOREPATH`. The example script needs no parameters, so the `Arguments` prompt stays empty. [Script parameters](troubleshooting.md#scripts) are described under troubleshooting.

On Windows the store list starts with the Windows Certificate Store, and the installation list also offers IIS when it is installed.

### Account

The first order for a CA creates an account there. The client saves the terms of service of the CA in its configuration folder, shows the path and asks **Do you agree with the terms?**. Read them before you answer. The email address is optional for most CAs. The account is stored in the configuration folder and reused for later orders.

## Follow the order

The client now requests the certificate. It proves control of each name, downloads the certificate, writes it to the store and runs the installation step.

![Log of a complete order in test mode: both names are authorized with http-01 validation, the certificate is downloaded, the PEM files are exported, the script runs and the renewal is added with its next due date](screenshots/certificate-order.png)

In test mode the client pauses twice. **Try in default browser?** opens the validation address in a browser, which only helps on a desktop. **Store and install the certificate for order Main?** lets you stop before anything on the machine changes. Without `--test` the order runs through without these prompts.

The last lines confirm the result. `Adding renewal` means that the client saved everything it needs to repeat the order. `Next renewal due after` shows when the certificate becomes due. By default that is after 70% of its lifetime, or earlier when the CA asks for it.

If validation fails, the log names the host and the reason that the CA gave. See [troubleshooting](troubleshooting.md).

## Check the result

1. List the files in the store folder and inspect the certificate, for example with `openssl x509 -in /etc/ssl/example/www.example.com-crt.pem -noout -subject -issuer -dates`. A certificate from a test CA has a test issuer that browsers do not trust.
2. Confirm that the script ran: the log shows `Script finished`, and the service presents the new certificate.
3. Choose **A** at the main menu to open the renewal manager.

![Renewal manager listing the renewal for www.example.com with its due dates and the actions to edit, show, run, cancel and revoke it](screenshots/renewal-manager.png)

**D** shows the details of the renewal, including its history and the chosen plugins. **L** prints a command line that creates the same renewal, which is a starting point for [unattended use](unattended.md). **S** runs the renewal now, whether or not it is due.

## Go to production

Each CA has its own configuration folder, so a test renewal does not carry over to production. When the test order is right:

1. Start the client without `--test` and `--notaskscheduler` and check that the startup line names the production CA.
2. Create the certificate again with the same answers. Accept the terms of the production CA for its account.
3. After the first successful order the client schedules renewals when no job exists yet. On Linux it writes a script to `/etc/cron.daily`. On Windows it registers a task in Task Scheduler. The job runs `wacs --renew` once a day and renews what is due.
4. Verify the certificate that the service presents, then [test the scheduled job](renewals.md#exercise-the-scheduled-path-in-staging) under the account that runs it.

To set up or repair the job later, choose **O** at the main menu and then **T**, or run the client with `--setuptaskscheduler`. The test renewal stays in the configuration folder of the test CA. Cancel it there with **C** in the renewal manager when you no longer need it. Canceling stops future renewals and leaves the certificate files in place.

Continue with [renewals and scheduled execution](renewals.md) or [unattended use](unattended.md).
