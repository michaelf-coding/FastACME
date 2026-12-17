# FastACME attribution

FastACME started from [simple-acme commit 762a6913](https://github.com/simple-acme/simple-acme/commit/762a69130413c36bc42477e3d85b9979c726b7d8), a project descended from [win-acme](https://github.com/win-acme/win-acme). Credit for that work belongs to Wouter Tinus and the [upstream contributors](https://github.com/simple-acme/simple-acme/graphs/contributors). The original commits and their authors remain in the repository history. [Support the upstream maintainer](https://github.com/sponsors/WouterTinus).

FastACME contributors changed the validation flow, DNS providers, registration protection, diagnostic logging, client identity, release check, build metadata, tests and documentation. The documentation images show FastACME 2.5.0-rc.1 menu output captured from a Linux build with the Route 53, Google Cloud DNS and GoDaddy plugins installed, and rendered in a terminal frame. Menu colors, platform-specific entries and unavailable choices depend on the operating system, terminal, account permissions and saved renewals.

The source is distributed under the [Apache License 2.0](LICENSE). Existing notices remain in effect. Bundled or referenced third-party components retain their own licenses. The [submodule definitions](.gitmodules) identify the upstream parser and ACME libraries. See the individual project files for package references.
