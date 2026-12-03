<p align="center">
  <img src="assets/portmapper-logo.png" alt="PortMapper Logo" width="220" />
</p>

# PortMapper 2.0

**PortMapper** is a fast, lightweight, pure-standard-library Python 3 command-line tool built for **Kali Linux** to map open TCP ports across authorized IP addresses, CIDR ranges, IP ranges, and hostnames.

> **Authorization Reminder:** Scan only systems and networks that you own or have explicit written permission to test. Unauthorized port scanning may violate laws and network policies.

---

## What's New in 2.0

- **Async scan engine:** opt into an `asyncio` connect loop with `--engine asyncio` for very large scans.
- **Service and version detection:** `-sV` fingerprints HTTP, SSH, FTP, SMTP, VNC, MySQL/MariaDB, Redis, and Memcached services.
- **TLS certificate inspection:** `--tls-cert` captures certificate subject, issuer, SANs, expiry, and self-signed status.
- **Hostname targets:** scan DNS names such as `example.com` with `-4`/`-6` family filtering.
- **Pacing controls:** global `--rate`, jittered `--delay`, retries for filtered probes, and ready-made speed profiles.
- **Diff mode:** compare a scan against a previous JSON report with `--diff baseline.json`.
- **HTML reports and multi-export:** write `text`, `json`, `csv`, `md`, and `html` reports in a single run.
- **JSON config files:** keep repeatable defaults in a config file and override them from the CLI.
- **CI-friendly exit codes:** `--fail-on-open` exits with code `3` when any port is open.

---

## Features

- **Flexible Target Input:** IPv4/IPv6 addresses, CIDR blocks (`192.168.1.0/24`), IP dash ranges (`192.168.1.10-192.168.1.50` or `192.168.1.10-50`), DNS hostnames, target files (`-iL targets.txt`), and exclusions (`--exclude`).
- **Port Ranges & Presets:** Single ports (`80`), lists (`22,80,443`), ranges (`1-1024`), mixed expressions, exclusions (`--exclude-ports`), and presets: `common` (default), `top100`, `web`, `db`, `admin`, and `all` (`1-65535`).
- **Banner Grabbing & Fingerprinting (`-b`, `-sV`):** Sanitized banners with ANSI/control characters stripped, HTTP status/title/`Server` headers, and active fingerprints for common protocols.
- **TLS Certificate Details (`--tls-cert`):** Subject, issuer, SAN list, validity dates, days until expiry, and self-signed detection on TLS ports.
- **Host Discovery Pre-Sweep (`--discover`):** Fast TCP pre-sweep on common probe ports (`--ping-ports`) to skip offline hosts before large scans.
- **Reverse DNS & Latency (`-R`):** Optional cached PTR hostname lookups for live hosts, plus per-port TCP handshake latency.
- **Bounded Concurrency & Pacing:** Configurable timeout/concurrency with automatic `RLIMIT_NOFILE` protection, `--rate`, `--jitter`, `--delay`, `--retries`, `--shuffle`, and a live TTY progress indicator.
- **Profiles:** Four presets (`stealth`, `balanced`, `aggressive`, `insane`) for common speed/stealth trade-offs. Explicit CLI flags always win.
- **Diffing:** Compare current findings to a previous PortMapper JSON report to highlight new, removed, and changed ports.
- **Multiple Export Formats:** `text`, `json`, `csv`, `md`, and `html`; combine formats in one run with a shared output base name.
- **Self-Contained HTML:** Searchable and sortable report with summary cards, metadata, warnings, diff badges, and no external assets.
- **Graceful Error Handling:** Clean messages for invalid input, unreachable hosts, `Ctrl+C`/`SIGTERM`, and file/socket permission errors.
- **Zero External Dependencies:** Python standard library only; TCP only (UDP scanning is not included).

---

## Requirements

- **OS:** Kali Linux (or any Linux / POSIX system)
- **Python:** Python 3.9 or newer (`python3 --version`)
- **Dependencies:** None (pure Python standard library)

---

## Installation (Kali Linux)

### Option 1: Run Directly (No Installation Required)

```bash
git clone https://github.com/mrdineshpathro/PortMapper.git
cd PortMapper
chmod +x portmapper.py
python3 portmapper.py --help
```

### Option 2: Install System-Wide via Symlink

```bash
git clone https://github.com/mrdineshpathro/PortMapper.git
cd PortMapper
chmod +x portmapper.py
sudo ln -sf "$(pwd)/portmapper.py" /usr/local/bin/portmapper
portmapper --help
```

### Option 3: Install as a CLI Command with `pipx` (Recommended on Kali)

Kali Linux enforces PEP 668 externally managed system Python environments, so `pipx` is the cleanest way to install `portmapper` globally:

```bash
sudo apt update && sudo apt install -y pipx
pipx ensurepath
git clone https://github.com/mrdineshpathro/PortMapper.git
cd PortMapper
pipx install .
portmapper --help
```

### Option 4: Install inside a Virtual Environment

```bash
git clone https://github.com/mrdineshpathro/PortMapper.git
cd PortMapper
python3 -m venv .venv
source .venv/bin/activate
pip install .
portmapper --help
```

---

## Usage

```text
portmapper [targets ...] [options]
```

### CLI Options

| Flag | Description | Default |
| --- | --- | --- |
| `targets` | Positional target IP(s), CIDR(s), IP range(s), or hostnames | — |
| `-t`, `--target TARGET` | Target IP, CIDR, range, or hostname (repeatable or comma-separated) | — |
| `-iL`, `--input-list FILE` | Read targets from a file (`#` comments ignored) | — |
| `--exclude TARGETS` | Exclude IP(s), CIDR(s), ranges, or hostnames | — |
| `-4`, `--ipv4` | Resolve hostnames to IPv4 only and reject IPv6 targets | off |
| `-6`, `--ipv6` | Resolve hostnames to IPv6 only and reject IPv4 targets | off |
| `-p`, `--ports PORTS` | Ports, ranges, or presets (`common`, `top100`, `web`, `db`, `admin`, `all`) | `common` |
| `--exclude-ports PORTS` | Remove ports from the selected set | — |
| `-T`, `--timeout SECONDS` | Socket connection timeout | `1.0` |
| `-c`, `--concurrency WORKERS` | Maximum concurrent workers | `100` |
| `-b`, `--banner` | Grab service banners and TLS protocol/cipher info | off |
| `-sV`, `--service-detect` | Active service/version fingerprinting | off |
| `--tls-cert` | Capture TLS certificate metadata | off |
| `-R`, `--rdns` | Reverse DNS lookup for hosts with open ports | off |
| `--discover` | Pre-sweep targets for responsive hosts before the main scan | off |
| `--ping-ports PORTS` | Discovery probe ports used with `--discover` | `22,80,443,445,3389` |
| `--engine {threads,asyncio}` | Probe engine | `threads` |
| `--rate PROBES/SEC` | Global probe start rate limit (`0` = unlimited) | `0` |
| `--jitter 0-1` | Randomize `--delay`/`--rate` spacing by this fraction | `0` |
| `--retries N` | Retry filtered probes up to `N` times (`0-10`) | `0` |
| `--profile NAME` | Speed profile: `stealth`, `balanced`, `aggressive`, `insane` | — |
| `--shuffle` | Randomize host and port probe order | off |
| `--delay SECONDS` | Per-probe pacing delay | `0` |
| `-o`, `--output FILE` | Output path, or base name when multiple formats are selected | — |
| `--format FORMATS` | `text`, `json`, `csv`, `md`, `html` (comma-separated allowed) | `text` |
| `--diff BASELINE.json` | Compare against a previous PortMapper JSON report | — |
| `--config FILE.json` | Load defaults from a JSON config file | — |
| `--allow-large` | Allow scans larger than 65,536 hosts | off |
| `--fail-on-open` | Exit with code `3` when any open port is found | off |
| `-v`, `--verbose` | Show live discoveries, fingerprints, and unreachable details | off |
| `--no-progress` | Disable the interactive live progress indicator | off |
| `--no-color` | Disable ANSI terminal colors | off |
| `-V`, `--version` | Show PortMapper version | — |
| `-h`, `--help` | Show help menu and example commands | — |

### Speed Profiles

Profiles fill in `timeout`, `concurrency`, `delay`, and `jitter` only when those options were not set explicitly (including in a config file).

| Profile | Timeout | Concurrency | Delay | Jitter |
| --- | --- | --- | --- | --- |
| `stealth` | 2.0s | 25 | 0.2s | 0.3 |
| `balanced` | 1.0s | 100 | 0 | 0 |
| `aggressive` | 0.5s | 500 | 0 | 0 |
| `insane` | 0.25s | 2000 | 0 | 0 |

### JSON Config Files

Config keys mirror long CLI option names with dashes replaced by underscores. CLI arguments are applied after config values, so an explicit flag wins.

```json
{
  "targets": ["192.168.1.0/24"],
  "ports": "top100",
  "timeout": 0.75,
  "concurrency": 300,
  "engine": "asyncio",
  "rate": 400,
  "retries": 1,
  "service_detect": true,
  "tls_cert": true,
  "rdns": true,
  "format": "html,json",
  "output": "reports/scan",
  "no_progress": true
}
```

```bash
# Scan with config defaults, then override the port set and timeout
portmapper --config scan.json -p web,admin -T 0.5
```

Supported keys: `targets`, `input_list`, `exclude`, `diff`, `ports`, `exclude_ports`, `timeout`, `concurrency`, `engine`, `rate`, `jitter`, `retries`, `profile`, `delay`, `ping_ports`, `format`, `output`, `banner`, `rdns`, `discover`, `shuffle`, `service_detect`, `tls_cert`, `verbose`, `no_progress`, `no_color`, `allow_large`, `fail_on_open`, `ipv4`, and `ipv6`.

---

## Example Commands

```bash
# Scan default common TCP ports on a single authorized host
portmapper 192.168.1.10

# Scan a hostname with service/version detection and TLS certificate details
portmapper example.com -p 22,80,443 -sV --tls-cert -b

# Scan specific ports across a CIDR subnet with banner grabbing and reverse DNS
portmapper 192.168.1.0/24 -p 22,80,443,3389 -b -R

# Scan top 100 ports across an IP range while excluding specific hosts
portmapper 192.168.1.1-192.168.1.100 --exclude 192.168.1.1,192.168.1.50 -p top100

# Pre-discover live hosts on a subnet before scanning ports 1-1024
portmapper 192.168.1.0/24 --discover -p 1-1024 -T 0.5 -c 200

# Large async scan with global pacing and one retry for filtered probes
portmapper 10.0.0.0/16 --engine asyncio -p top100 -c 2000 --rate 500 --retries 1

# Load targets from a file and export HTML + JSON + CSV in one run
portmapper -iL targets.txt -p web,admin -b -sV --format html,json,csv -o reports/latest

# Compare against a previous JSON scan
portmapper 192.168.1.0/24 -p common --diff reports/previous.json

# Fail a CI job when anything is open
portmapper 10.0.0.0/24 -p top100 --fail-on-open

# Use a stealth profile with config defaults and IPv4-only hostname resolution
portmapper example.com --profile stealth --config scan.json -4

# Scan all 65,535 TCP ports on an authorized local lab machine
portmapper 127.0.0.1 -p all -T 0.3 -c 300
```

### Multiple Formats and `-o`

With one format, `-o` is used exactly as written:

```bash
portmapper 192.168.1.0/28 -p 22,80 --format json -o scan.json
```

With multiple formats, `-o` is a base name:

```bash
portmapper 192.168.1.0/28 -p 22,80 --format html,json,csv,md,text -o reports/scan
# -> reports/scan.html, reports/scan.json, reports/scan.csv, reports/scan.md, reports/scan.txt
```

The output directory must already exist.

---

## Diff Mode

`--diff` accepts a PortMapper JSON report produced with `--format json`. The text report and every exported format mark:

- **NEW** ports that are open now but were absent from the baseline.
- **REMOVED** ports that were open in the baseline but are absent now.
- **CHANGED** ports whose service, product, version, banner, TLS, HTTP status, or page title changed.

An empty baseline (a valid JSON report with no open ports) is supported, so every current finding appears as **NEW**.

```bash
portmapper 192.168.1.0/24 -p top100 --format json -o baseline.json
# ... later ...
portmapper 192.168.1.0/24 -p top100 --diff baseline.json --format html -o diff.html
```

---

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed successfully |
| `1` | File, output, or permission error |
| `2` | Invalid input or CLI usage |
| `3` | `--fail-on-open` was set and at least one port was open |
| `130` | Scan interrupted with `Ctrl+C` / `SIGTERM` |

---

## Example Output

```text
Open TCP Ports by Host:

Host: 192.168.1.1 (gateway.local) (2 open ports)
  PORT        STATE    SERVICE         PRODUCT/VERSION        LATENCY   DETAILS
  ----        -----    -------         ---------------        -------   -------
  22/tcp      open     ssh             OpenSSH 9.6p1          1.1ms     SSH-2.0-OpenSSH_9.6p1
  443/tcp     open     https           nginx 1.24.0           2.3ms     TLSv1.3 (TLS_AES_256_GCM_SHA384) | HTTP 200 | Gateway

Changes vs Baseline:
  Baseline: reports/previous.json
  [+] NEW      192.168.1.1:8443/tcp
  [~] CHANGED  192.168.1.1:22/tcp

Scan Summary:
  Targets:           192.168.1.0/29
  Started (UTC):     2026-12-03 01:20:00 UTC
  Ports per host:    3
  Timeout:           0.50s
  Concurrency:       100
  Engine:            threads
  Service detect:    on
  TLS cert info:     on
  Hosts scanned:     6
  Hosts with open:   1
  Open ports found:  2
  Elapsed time:      0.52s
```

---

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

The test suite covers parsing, hostname resolution, service fingerprints, TLS certificate decoding, pacing/retries, the async engine, diffing, every export format, config/profile wiring, and end-to-end CLI behavior. GitHub Actions runs the suite on Python 3.9 through 3.14.

---

## Connect & Support

- **GitHub:** https://github.com/mrdineshpathro
- **Instagram:** https://www.instagram.com/mr_dineshpatro
- **Support:** https://buymeacoffee.com/mrdineshpathro

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release notes and version history.

## License

Licensed under the [MIT License](LICENSE).
