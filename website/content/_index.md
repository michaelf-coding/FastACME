---
title: FastACME documentation
---

## How the two fit together

FastACME runs on each server. It requests certificates from Let's Encrypt or another ACME certificate authority, installs them and renews them on a schedule. Every host works on its own.

FastACME Collector is optional. Paired hosts send it a signed and encrypted list of their certificates, and its dashboard shows which certificates expire next and which hosts have stopped reporting.

<div class="home-figures">
<figure>
{{< shot src="src/fastacme/docs/screenshots/main-menu.png" alt="FastACME main menu in test mode with options for creating a certificate, running and managing renewals, more options and quit" >}}
<figcaption>The menu of the FastACME client</figcaption>
</figure>
<figure>
{{< shot src="src/collector/docs/dashboard.png" dark="src/collector/docs/dashboard-dark.png" alt="The Collector dashboard with eleven certificates in expiry order. One has expired, two expire within a month and one host report is marked as stale." >}}
<figcaption>The dashboard of FastACME Collector</figcaption>
</figure>
</div>

## Where to start

<div class="cards">
<a class="card" href="/fastacme/getting-started/"><strong>Install FastACME</strong><span>Download and verify a release, then explore the menu in test mode.</span></a>
<a class="card" href="/fastacme/first-certificate/"><strong>Issue a first certificate</strong><span>Follow one order from the first prompt to the scheduled renewal.</span></a>
<a class="card" href="/fastacme/dns-01/"><strong>Validate with DNS</strong><span>Prepare a DNS provider for wildcard names and hosts without port 80.</span></a>
<a class="card" href="/fastacme/reference/"><strong>Look up an option</strong><span>Every command line option, plugin and setting of the client.</span></a>
<a class="card" href="/collector/"><strong>Set up a collector</strong><span>Install the dashboard and pair the first host.</span></a>
<a class="card" href="/fastacme/troubleshooting/"><strong>Solve a problem</strong><span>Find the log, read an error and recover from a failed renewal.</span></a>
</div>
