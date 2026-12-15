# Watchroot changelog

[AC Information Security](https://www.acsecurity.eu) · [Watchroot usage guide](USAGE.md)

To update from your Watchroot directory, run `python3 -I -B watchroot.py update`. To check the installed revision and signature, run `python3 -I -B watchroot.py check-signatures`.

## Watchroot 1.1 — 15 December 2026

- Added `check-version` and a GitHub version check during explicit updates. Ordinary scans can show a cached notice for seven days. Scanner upgrades remain manual.
- Added full local file scanning, streaming hashes for large files and interactive progress estimates across scan modes.
- Added independently signed C2 snapshots. Watchroot checks connected peers for exact IP matches and can check domain names in local network history supplied by the user. Existing clients continue using the original core database.
- **C2 r1** includes one IP address and two domains as of 14 December 2026. This snapshot expires at 00:00 UTC on 22 December 2026.
- Expanded process and kernel coverage and made evidence limitations visible. Added three [NVISO ZQAgent sample hashes](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) as scanner rules outside r2 and contextual web script checks. These indicators do not establish ARTEX attribution.
- Refined loopback script alerts, shared home ownership, repeated workers and missing documentation. Preserved detailed JSON evidence.
- The core database, signing key and r2 history remain unchanged.

## r2 — 14 December 2026

**48 new SHA-256 hashes** bring the database from 98 to 146 hashes across 18 detection labels. All 99 path indicators are unchanged. No scanner upgrade is required for Watchroot 1.0.2.

| Detection | New hashes | Source |
|---|---:|---|
| TDGate agents, compressed copies and loaders | 40 | [CYFAR](https://cyfar.ca/engagements/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources) |
| CJDoor | 1 | [JPCERT/CC](https://blogs.jpcert.or.jp/en/2026/12/cjdoor.html) |
| Rekoobe | 1 | [JPCERT/CC](https://blogs.jpcert.or.jp/en/2026/12/cjdoor.html) |
| Edge Metrics webshell and Drupal module archive | 2 | [Huntress](https://www.huntress.com/blog/drupal-webshell-attack) |
| PHP phishing kit | 1 | [Huntress](https://www.huntress.com/blog/drupal-webshell-attack) |
| PHP webshell | 1 | [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) |
| ASPX webshells | 2 | [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) and [Artemis](https://artemissecurity.com/blog/nemesiis-from-iis-execution-to-credential-access) |

### Kernel references

Revision r2 includes [kernel.org](https://www.kernel.org/) releases checked on 14 December. The versions match those bundled with Watchroot 1.0.2.

- Stable 7.3.8
- Longterm 6.18.67, 6.12.121, 6.6.164 and 6.1.194

Check your distribution’s security advisories for fixes backported to older kernels.
