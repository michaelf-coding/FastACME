# Group Policy

[FastACME](../README.md) / Group Policy

In an Active Directory domain, Group Policy can manage the FastACME settings of all Windows machines from one place. Every setting in `settings.json` has a matching policy. The templates for the policy editor are in the `PolicyDefinitions` folder of the release ZIP and of the installed program.

## Set up the templates

1. Copy `FastACME.admx` and the `en-US` folder with `FastACME.adml` to the central store of the domain, `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions`. Without a central store, copy them to `C:\Windows\PolicyDefinitions` on the computer where you edit policies.
2. Open the policy editor and go to **Computer Configuration > Policies > Administrative Templates > FastACME**.
3. Set the policies that you need. The folders have the names of the sections in `settings.json`.
4. Run `gpupdate /force` on a test machine and start `wacs --verbose`. The log lists the names of the settings that are enforced.

Copy the templates again after an update of FastACME to see policies for new settings. Policies that are already configured keep working.

## Which value applies

FastACME uses the first value it finds in this order:

1. Group Policy
2. Settings of an individual renewal
3. `settings.json` in the folder of the ACME server
4. The global `settings.json`

Settings without a policy work as before. **Not Configured** and **Disabled** both leave the choice to `settings.json`, except for settings that are true or false: there, **Enabled** enforces `true` and **Disabled** enforces `false`.

A policy enforces a setting, and many settings are only a default. A command line argument or an option saved in a renewal can still replace such a default. For example, `--baseuri` takes precedence over `Acme.DefaultBaseUri`.

FastACME stops with an error if a policy contains a value it cannot use, for example text where a number is expected. It logs a warning for a name that it does not know.

The scheduled task keeps the start time it was created with. After you change the policy for the start time, the random delay or the time limit, recreate the task with `wacs --setuptaskscheduler`.

## Secrets

All users of a computer can read the policies that apply to it. Do not enter passwords or webhook addresses with a token. Store them in the vault of each machine with **More options > Manage secrets** and enter the reference in the policy, for example `vault://json/smtp`.

## Without the policy editor

The policies are registry values below `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\FastACME`. Each section is a subkey and each setting is a value with the same name. Other management tools can write them directly.

| Setting | Type | Value |
| --- | --- | --- |
| True or false | `REG_DWORD` | `1` or `0` |
| Number | `REG_DWORD` | The number |
| Text, address or time | `REG_SZ` | The text. Times have the format `hh:mm:ss`. |
| List | `REG_MULTI_SZ` | One item per line |

For example, this enforces the receiver of failure notifications:

```powershell
$key = 'HKLM:\SOFTWARE\Policies\FastACME\Notification\Email'
New-Item $key -Force | Out-Null
Set-ItemProperty $key ReceiverAddresses -Type MultiString -Value 'pki@example.com'
```
