# Watchroot 1.1 usage

[AC Information Security](https://www.acsecurity.eu) · [Overview](README.md) · [Changes](changelog.md)

Use Watchroot at your own risk. Review findings before acting. Protect the scanner and its parent directories against untrusted writes, especially when using root. Run as an ordinary user for limited visibility or as an authorized administrator for better coverage. Use Linux, Python 3.9+ and OpenSSL 3+. No pip dependencies.

## Choose a scan

```sh
python3 -I -B watchroot.py scan
python3 -I -B watchroot.py scan --extra /srv/app --output report.txt
python3 -I -B watchroot.py scan --deep --verify-packages --output deep.html --output deep.json
python3 -I -B watchroot.py fullscan --deep --output full.html
```

- **Standard** inspects selected command directories, startup, account and authorization files, web roots and temporary areas. Use repeated `--extra` for additional absolute paths. Files above 128 MiB cause a gap. Live checks include processes, executable mappings, sockets, modules and kernel settings.
- **Deep** adds recent changes (default seven days, adjust with `--recent-days 3`). Live checks include loader settings, io_uring descriptors, bounded repeated PID and cgroup samples, TCP socket comparisons in the current network namespace, tracing and eBPF inventory. A short-lived process or connection can be missed. If bpftool is unavailable, supported x86-64 and arm64 hosts may provide limited BPF IDs. Helper and attachment coverage still requires bpftool, kernel support and permissions.
- **Full** (`fullscan` or `scan --full`) streams eligible regular files including large files. It can be I/O intensive. On live systems it includes recognized local mounts. It skips virtual trees, detected bind mounts, remote and unsupported mounts, symlink targets and special files. Under /dev only shared memory is walked. Inspect exclusions and gaps. Directories have a depth limit of 40. Archives are not unpacked. In all modes, text rules see only the first 512 KiB. File hashes cover the bytes of complete readable files.
- **Progress** appears automatically on interactive stderr. Elapsed time, current work and estimated time remaining use stage weights and observed work. Estimates can change substantially during large trees, slow reads and package checks. No extra indexing pass or timing history.

## How to detect changed binaries

A database SHA-256 match identifies specific known file content. A one-byte change produces a different digest. Use `--hashes FILE` for additional known suspect hashes, one per line.

`--verify-packages` invokes the installed dpkg, RPM, pacman or apk checks on the live system. They differ in what they verify. On Debian, dpkg compares available stored MD5 checksums. An unowned program may be a local installation. Missing documentation is grouped. Review local customizations and update history.

For independent comparisons, create a baseline on a known-good installation and keep it outside the suspect system. Use a protected, new filename. Compare against the same installation after deployment.

```sh
python3 -I -B watchroot.py baseline --baseline /mnt/trusted/host.json
python3 -I -B watchroot.py scan --baseline /mnt/trusted/host.json
```

The baseline records SHA-256 and metadata for selected stable paths including /usr/bin, /usr/sbin, local command directories, startup and account files. Check its `files` keys for exact coverage. Full mode keeps this same comparison scope. Changes, additions and missing files warrant review. Legitimate upgrades also change hashes.

**Evidence limits.** A modified runtime, loader, system library, tool, package database or kernel can conceal changes. Reading /proc directly avoids dependence on ps output. Cross-checks still use the same host. Signature verification authenticates data. It cannot attest the scanning environment. If compromise is suspected, preserve volatile evidence and inspect a read-only snapshot from a separate trusted Linux system. Use trusted tools and an external baseline or independently authenticated package copies.

```sh
python3 -I -B watchroot.py fullscan --root /mnt/image --baseline /safe/host.json --output /safe/image.html
```

Omit `--baseline` if unavailable. The path alone provides no isolation. Full image mode excludes nested mounts. Inspect separate partitions individually and account for missing paths when interpreting a baseline. No live process, C2 or native package checks run against the image. Keep reports outside the image.

## Checking for a new scanner

```sh
python3 -I -B watchroot.py check-version
python3 -I -B watchroot.py check-version --json
```

`check-version` only checks the application. `update` and `scan --update` also check the version after processing signed data. The check requests public metadata from GitHub's [latest release endpoint](https://api.github.com/repos/kkacsec/watchroot/releases/latest) for `kkacsec/watchroot`. It accepts published stable tags like `v1.1` and `v1.10.2`, compares the numbers and shows the release page for a newer scanner. GitHub receives the request and its source IP. Watchroot sends no scan findings, file names or credentials.

Ordinary scans use only the last successful local check in `updates/version.json`. A newer version triggers a dated notice for up to seven days. No cache or an expired cache means no notice. Run `check-version` again to refresh it. On a read-only installation you can still see the live result even if the cache cannot be saved.

Version information is advisory. Watchroot never downloads or installs release code. Review [official releases](https://github.com/kkacsec/watchroot/releases) and verify your new copy independently. The data signing key authenticates the databases only.

For automation, `check-version --json` returns the check directly. Update and scan JSON include it under `application`. Inspect `status` for `current`, `update_available`, `ahead`, `unavailable` or `not_checked`. A standalone lookup exits 0 on a successful comparison and 2 when unavailable, including if no public stable release exists. A failed lookup during a signed data update leaves that operation's exit code and scan coverage unchanged.

## Updates and C2 evidence

```sh
python3 -I -B watchroot.py check-signatures
python3 -I -B watchroot.py update
python3 -I -B watchroot.py scan --update --deep
```

Upgrade code separately. Preserve the trusted public configuration, signed data and protected local `updates/` cache. Verify the repository `kkacsec/watchroot` and the public key fingerprint against independent records. The expected fingerprint is `084edaf083775f0c885233fd0691174de1501ab10f03a2daf4ae23f92e5db8f6`.

Explicit updates fetch signed `signatures.json` and independent `c2.json` from main. The first carries file indicators and kernel references. The second has a separate revision, withdrawals and UTC expiry. An invalid core stops the operation. C2 refresh failure leaves the core usable and reports incomplete coverage. Inspect both statuses, even after a successful core check. A missing C2 file, expired feed or no active IPs leaves a live coverage gap. No network lookups occur during matching.

Only an unconfigured copy with no pin, public database or installed core falls back to the unsigned seed. A local `--signatures` override can also be unsigned. Treat either as unverified. Kernel version comparisons are advisory. Distribution patches can be backported.

Live C2 checks compare exact IPs on established TCP or connected UDP sockets. A peer can be shared or reassigned. Direction is unknown. A connection alone cannot prove beaconing or compromise. To check domains use trusted local history on a live deep scan.

```sh
python3 -I -B watchroot.py scan --deep --events /safe/network.jsonl
```

Example inert JSON line

```json
{"time":"2026-12-14T11:00:00Z","event":"dns","host":"example.org"}
```

Provide UTC time, event (dns, connect or proxy), host or public IP (`ip`), optional direction (outbound, inbound or unknown) and optional short process label. DNS requires a host and shows a lookup only. Use exact names, no URLs, credentials or extra fields. Limits are 4 MiB, 10,000 lines, 4,096 bytes per line and 30 days. Matches use active indicators and exclude events before their observation date.

## Reading results

Use new report filenames. TXT, HTML and JSON can contain sensitive system details. `--json` sends JSON to stdout. JSON retains individual worker findings and raw gaps. Terminal and HTML group equivalent worker findings. Exit 0 means no high or medium findings or reported gaps, 1 means findings, 2 means incomplete coverage or error, and 130 means interrupted. SKIP is outside the selected scope. Check unavailable tests and exclusions even with zero gaps. NO MATCH applies only to evidence inspected.

For `--exceptions FILE`, start with [this empty policy](examples/exceptions.json). In `approved`, add objects with exact `rule`, `path` and `sha256` fields from reviewed JSON findings plus a short `reason`. Only selected file rules qualify. High findings stay active. Approved matches remain visible. Optional `expected_modules` and `expected_bpf_tags` arrays define complete local inventories. Omit them until reviewed.

Run `python3 -B -m unittest -q` to test. The seed includes selected historical [rkhunter paths](https://www.bleepingcomputer.com/forums/t/650537/rkhunter/) and hash labels from [MalwareBazaar](https://bazaar.abuse.ch/) and [AhnLab](https://asec.ahnlab.com/en/87863/).
