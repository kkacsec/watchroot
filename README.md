# Watchroot 1.0.2

[**AC Information Security**](https://www.acsecurity.eu)

**On-demand Linux malware and persistence checks, with or without a baseline.**

Watchroot looks for known malware, suspicious startup files, hidden programs and unusual live processes. It connects findings to memory mappings, sockets and privileges. A standard scan runs offline and leaves files in place.

## Disclaimer

**Use Watchroot at your own risk.** The software is provided as is, without warranty. It can miss threats or flag legitimate activity. Scan only systems you have permission to inspect. Verify findings before changing or deleting anything.

## Quick start

Use a trusted copy on a Linux host you administer. Start in the extracted project directory with Python 3.9 or newer.

```sh
python3 -I -B watchroot.py scan
```

For a deeper review, run from a protected installation and save a private report.

```sh
sudo /usr/bin/python3 -I -B watchroot.py scan --deep --verify-packages --output report.html
```

| Option | Adds |
| --- | --- |
| `--deep` | eBPF, tracing, process and TCP cross-checks, loader settings, recent changes |
| `--verify-packages` | Native package integrity and file ownership checks |
| `--update` | Verified indicator updates before scanning, on configured installations |

If an optional tool is missing, Watchroot warns you up front and runs the available checks. A deep scan needs `bpftool` for its five eBPF checks. Review **coverage gaps** before relying on a result. A compromised kernel can conceal activity.

[Usage and updates](USAGE.md) · [Sample report](examples/sample-report.txt) · [Downloadable HTML example](examples/sample-report.html)
