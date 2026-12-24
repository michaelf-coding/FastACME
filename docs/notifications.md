# Notifications

[FastACME](../README.md) / Notifications

FastACME can report the result of unattended renewals by email, with a script or to a web address (webhook). Configure them in the `Notification` section of `settings.json`. Every configured method is used.

By default only failures and renewals with errors are reported. Set `NotifyOnSuccess` to `true` for a method to report created and renewed certificates too. Choose **O** in the main menu and then the notification test to send a test message.

## Webhooks

Set `Notification.Webhook.Url` to an `https` address. FastACME sends a `POST` request with a JSON document for each event. Any status from 200 to 299 is a success. Other answers, and no answer within 30 seconds, are logged as an error. The request is not repeated.

```json
"Webhook": {
  "Url": "https://automation.example.com/hooks/certificates",
  "Headers": [ "Authorization: Bearer {vault://json/webhook-token}" ],
  "NotifyOnSuccess": true
}
```

The default document looks like this. New properties can be added in later versions.

```json
{
  "event": "failure",
  "message": "Renewal of certificate www.example.com failed on WEB01\nValidation failed",
  "time": "2026-01-01T09:00:00.0000000Z",
  "computerName": "WEB01",
  "version": "2.10.0",
  "renewal": { "id": "aBcDeFgHiJkLmNoPqRsTuV", "friendlyName": "www.example.com" },
  "errors": [ "Validation failed" ],
  "log": [ { "level": "Error", "message": "Validation failed" } ]
}
```

| Property | Content |
| --- | --- |
| `event` | `created`, `success`, `success-with-errors`, `failure`, `cancel`, `update` or `test` |
| `message` | Description of the event with the errors, at most 1500 characters |
| `renewal` | Only present for events about a certificate |
| `update` | Only present for the `update` event: `version`, `url` and `security` |

### Keep secrets out of settings.json

The address of a chat webhook usually contains a token. Add it to the vault with **Manage secrets** under **O** in the main menu, and set `Url` to the reference, for example `vault://json/webhook`. Use `{vault://json/name}` inside `Headers` and `Body`. The address, headers and response are never written to the log.

### Services with their own format

Set `Body` to the JSON document that the service expects. FastACME replaces these tokens and escapes the values, so a token must be inside a JSON string.

`{Message}`, `{EventType}`, `{RenewalId}`, `{FriendlyName}`, `{ComputerName}`, `{Errors}`, `{Log}`, `{UpdateVersion}`, `{UpdateUrl}`

Only `{Message}` has a limited length. The following values can be copied to `settings.json`.

Slack, incoming webhook:

```json
"Body": "{\"blocks\":[{\"type\":\"section\",\"text\":{\"type\":\"plain_text\",\"text\":\"{Message}\"}}]}"
```

Discord:

```json
"Body": "{\"content\":\"{Message}\",\"allowed_mentions\":{\"parse\":[]}}"
```

Microsoft Teams, Workflows webhook:

```json
"Body": "{\"type\":\"message\",\"attachments\":[{\"contentType\":\"application/vnd.microsoft.card.adaptive\",\"content\":{\"type\":\"AdaptiveCard\",\"version\":\"1.4\",\"body\":[{\"type\":\"TextBlock\",\"text\":\"{Message}\",\"wrap\":true}]}}]}"
```

### Addresses without https

A plain `http` address is only accepted on the local machine. Set `Notification.Webhook.AllowInsecureUrl` to `true` to use one on another machine. The notification and its headers are then sent without encryption, and a warning is logged each time.
