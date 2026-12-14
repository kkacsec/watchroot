# Watchroot 1.0.2

[**AC Information Security**](https://www.acsecurity.eu) · [Usage guide](USAGE.md) · [Signature changelog](changelog.md) · [Sample report](examples/sample-report.txt)

Watchroot scans Linux systems on demand for rootkit indicators, known malware, webshells and suspicious persistence. It works without a baseline. A standard scan runs offline and leaves files in place.

## Quick start

Use a trusted copy on Linux with Python 3.9+ and OpenSSL 3+ for signature verification. No pip packages are required.

```sh
git clone https://github.com/kkacsec/watchroot.git
cd watchroot
python3 -I -B watchroot.py check-signatures
```

Look for `kkacsec/watchroot` and `verified Ed25519`. Compare the public key fingerprint with an independently trusted record. Stop if verification fails.

**Scan with the installed signatures**

```sh
python3 -I -B watchroot.py scan
```

**Update signatures and scan in one command**

```sh
python3 -I -B watchroot.py scan --update
```

## What Watchroot checks

| Area | Checks |
| --- | --- |
| Malware and rootkits | Known SHA-256 hashes, historical rootkit paths and suspicious hidden files |
| Webshells | Suspicious PHP, JSP, ASP/ASPX and Python code patterns |
| Persistence and access | Startup scripts, systemd, cron, PAM, SSH keys, sudo rules and permissions |
| Running processes | Deleted executables, unusual memory mappings, socket ownership and privileges |
| Kernel | Module discrepancies, taint flags, lockdown and signature enforcement |

## Deeper checks

From a trusted, root-owned installation, run a deeper scan with package verification and save a private HTML report.

```sh
sudo /usr/bin/python3 -I -B watchroot.py scan --deep --verify-packages --output /root/watchroot.html
```

Choose a new report filename each time. `--deep` adds recent changes, process and network cross-checks, tracing and eBPF inspection. The eBPF checks require `bpftool`.

Review **Coverage gaps** and **Evidence** before drawing conclusions. Scans cover selected paths. See the [usage guide](USAGE.md) for additional directories, offline images, baselines and exit codes.

## Disclaimer

**Use Watchroot at your own risk.** It is provided as is, without warranty. Scan only systems you are authorized to inspect. Watchroot can miss threats or flag legitimate activity. Verify findings before taking action.

[Report a vulnerability privately](SECURITY.md)
