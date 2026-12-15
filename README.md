# Watchroot 1.1

[**AC Information Security**](https://www.acsecurity.eu) · [Usage](USAGE.md) · [Changelog](changelog.md) · [Sample report](examples/sample-report.html)

Watchroot checks Linux systems on demand for known malware, rootkit indicators, suspicious web scripts, persistence and network contacts. Start without a baseline. Add a trusted baseline to detect changes to critical files.

Scans work offline. No daemon, telemetry, listening port or pip packages. Only explicit updates and version checks contact GitHub.

## Disclaimer

Use Watchroot at your own risk. Review evidence before acting. A compromised host can hide activity. A clean result cannot establish system integrity. Keep reports private.

## Quick start

Use a trusted Linux installation with Python 3.9+ and OpenSSL 3+. Run from a protected copy of the scanner.

```sh
python3 -I -B watchroot.py check-signatures
python3 -I -B watchroot.py update
python3 -I -B watchroot.py scan
```

The update command refreshes signed data and checks for a newer scanner. To check the application alone, run `python3 -I -B watchroot.py check-version`. Watchroot links to the [official release](https://github.com/kkacsec/watchroot/releases/latest) and leaves installation to you.

For additional process, kernel and native package checks, run

```sh
python3 -I -B watchroot.py scan --deep --verify-packages --output report.html
```

Use `fullscan` for broader local file coverage. Check exclusions, skipped tests and coverage gaps. Live C2 matching needs a current signed C2 snapshot. [See the guide](USAGE.md) for privileges, limits, progress estimates and offline inspection.
