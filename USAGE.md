# Using Watchroot

[AC Information Security](https://www.acsecurity.eu) · [Disclaimer](README.md#disclaimer)

Run commands from a trusted project directory. Keep `watchroot.py`, `watchroot_lib/` and `seed.json` together. Use a protected copy for elevated scans. No pip dependencies are required.

## Scan and save

```sh
python3 -I -B watchroot.py scan
python3 -I -B watchroot.py scan --extra /srv/app --output report.txt
python3 -I -B watchroot.py scan --deep --recent-days 3 --output scan.html --output scan.json
python3 -I -B watchroot.py scan --root /mnt/image --extra /opt
```

Use a new report filename each time. Reports are owner-only and may contain paths, addresses and account names. `--json` sends JSON to standard output. Use `--hashes FILE` for trusted SHA-256 values, one per line.

| Exit | Meaning |
| --- | --- |
| 0 | No high or medium findings. Check informational notes and unavailable features. |
| 1 | Review high or medium findings. |
| 2 | Coverage gaps or an error. Read any findings and stderr. |

`SKIP` means outside scope. `UNAVAILABLE` and `UNSUPPORTED` identify missing tools, access or features. `PARTIAL` means a check could not finish. An observed setting or upstream kernel comparison is advisory. Verify fixes with your distribution. Never delete files based on a single alert.

## What gets checked

- Standard scans inspect selected command, startup, account, home, web and temporary paths. Add custom site roots with `--extra`. File hashes cover up to 128 MiB per file. Text checks use the first 512 KiB. Most home contents and libraries are outside the default walk.
- Under web roots, recognized `.htaccess` configuration with execute bits is counted separately. Review unexpected handlers, embedded code and unsafe write permissions. Hash and webshell checks still apply.
- Live checks read process, socket and memory-map metadata, kernel controls and namespace hints. No raw memory dumps. A mounted image skips live checks. Use a read-only mount for evidence.
- `--deep` adds recent changes (seven days by default). Live scans also check loader-variable presence, visible io_uring descriptors, tracing, and eBPF metadata via optional `bpftool`. Helper inspection is limited to 128 programs and a time budget. No map contents or environment values are saved.
- Cross-checks repeat visible cgroup v2 and bounded PID samples, plus IPv4/IPv6 TCP listeners and established connections in the current network namespace. A discrepancy needs investigation. Other namespaces and short-lived activity may be invisible.
- `--verify-packages` uses installed dpkg, RPM, pacman or apk records on live hosts. RPM verification scripts are disabled. Package coverage varies. Local records can be incomplete or altered.

## Missing tools

Watchroot checks only the tools needed for the selected scan. A startup warning names missing tools and the checks they affect. Install them through your distribution and rerun. Watchroot never installs software.

- For live `--deep` scans without `bpftool`, five eBPF checks share one coverage gap. On Kali or Debian, use `sudo apt install bpftool`.
- For `--verify-packages`, Watchroot checks the tools for your local package database. Review access and ownership if a tool is present but unavailable.
- Signed databases require OpenSSL 3+. If verification fails, Watchroot stops.

The terminal, text and HTML reports show the warning at the top. JSON scan reports list it under `tool_warnings`. Check the final coverage gaps for errors encountered during the scan.

## Signed updates

For upgrades, extract a fresh copy. Keep the existing public `publisher.json`, signed `signatures.json` and private local `updates/` state. Compare the repository and public key fingerprint with trusted records.

```sh
python3 -I -B watchroot.py check-signatures
python3 -I -B watchroot.py scan --update
```

Updates fetch `signatures.json` from the configured GitHub main branch. Only data changes. An unconfigured copy uses the unsigned bundled seed. Kernel comparisons use [kernel.org](https://www.kernel.org/releases.json) data and mark old references stale after 14 days.

## Optional local policy

Create a baseline only on an independently trusted host. Keep it protected outside scan scope.

```sh
python3 -I -B watchroot.py baseline --baseline /mnt/trusted/host.json
python3 -I -B watchroot.py scan --baseline /mnt/trusted/host.json
```

For `--exceptions FILE`, start with [this empty policy](examples/exceptions.json). In `approved`, add objects with exact `rule`, `path` and `sha256` fields from reviewed JSON findings plus a short `reason`. Only selected file rules qualify. High findings stay active. Approved matches remain visible. Optional `expected_modules` and `expected_bpf_tags` arrays define complete local inventories. Omit them until reviewed.

Run `python3 -B -m unittest -q` to test. The seed includes selected historical [rkhunter paths](https://www.bleepingcomputer.com/forums/t/650537/rkhunter/) and hash labels from [MalwareBazaar](https://bazaar.abuse.ch/) and [AhnLab](https://asec.ahnlab.com/en/87863/).
