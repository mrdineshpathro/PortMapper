<p align="center">
  <img src="assets/portmapper-logo.png" alt="PortMapper Logo" width="220" />
</p>

# PortMapper

**PortMapper** is a fast, lightweight, pure-standard-library Python 3 command-line tool built for **Kali Linux** to map open TCP ports across authorized IP addresses, CIDR ranges, and IP ranges.

> **Authorization Reminder:** Scan only systems and networks that you own or have explicit written permission to test. Unauthorized port scanning may violate laws and network policies.

---

## Features

- **Flexible Target Input:** Accepts single IPv4/IPv6 addresses, CIDR blocks (`192.168.1.0/24`), IP dash ranges (`192.168.1.10-192.168.1.50` or `192.168.1.10-50`), target files (`-iL targets.txt`), and target exclusions (`--exclude`).
- **Port Ranges & Presets:** Supports single ports (`80`), lists (`22,80,443`), ranges (`1-1024`), mixed expressions, and built-in presets: `common` (default), `top100`, `web`, `db`, `admin`, and `all` (`1-65535`).
- **Service Banner Grabbing & TLS Info (`-b`):** Safely captures sanitized service banners (with control/ANSI escape stripping), HTTP `Server` headers, and TLS protocol/cipher details on TLS ports.
- **Host Discovery Pre-Sweep (`--discover`):** Fast TCP pre-sweep on common probe ports (`--ping-ports`) to skip offline hosts before large port scans.
- **Reverse DNS & Latency (`-R`):** Optional cached PTR hostname lookups (`-R`/`--rdns`) for live hosts, plus per-port TCP handshake latency in milliseconds.
- **Bounded Concurrency, Pacing & Shuffling:** Configurable `--timeout`, `--concurrency` with automatic `RLIMIT_NOFILE` budget protection, `--shuffle` probe randomization, `--delay` per-probe pacing, and a clean live TTY progress bar.
- **Multiple Export Formats:** Save results with `-o`/`--output` in `text`, `json`, `csv`, or `md` (Markdown) formats.
- **Graceful Error Handling:** Cleanly handles invalid input, unreachable hosts (`EHOSTUNREACH` / `ENETUNREACH`), `Ctrl+C` (`SIGINT`) / `SIGTERM` interruptions with partial results, and file/socket permission errors without tracebacks.
- **Zero External Dependencies:** Built using Python 3 standard-library modules only.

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
| `targets` | Positional target IP(s), CIDR(s), or IP range(s) | — |
| `-t`, `--target TARGET` | Target IP, CIDR, or IP range (repeatable or comma-separated) | — |
| `-iL`, `--input-list FILE` | Read targets from a file (`#` comments ignored) | — |
| `--exclude TARGETS` | Exclude IP(s), CIDR(s), or IP range(s) | — |
| `-p`, `--ports PORTS` | Ports, ranges, or presets (`common`, `top100`, `web`, `db`, `admin`, `all`) | `common` |
| `-T`, `--timeout SECONDS` | Socket connection timeout in seconds | `1.0` |
| `-c`, `--concurrency WORKERS` | Maximum concurrent socket workers | `100` |
| `-b`, `--banner` | Grab service banners & TLS protocol/cipher info | `false` |
| `-R`, `--rdns` | Perform reverse DNS lookup on live hosts | `false` |
| `--discover` | Pre-sweep targets for responsive hosts before full port scan | `false` |
| `--ping-ports PORTS` | Discovery probe ports used with `--discover` | `22,80,443,445,3389` |
| `--shuffle` | Randomize host and port probe order | `false` |
| `--delay SECONDS` | Optional per-probe pacing delay in seconds | `0` |
| `-o`, `--output FILE` | Optional output file path for saving results | — |
| `--format {text,json,csv,md}` | Output format when `-o` is used | `text` |
| `--allow-large` | Allow scans larger than 65,536 hosts | `false` |
| `-v`, `--verbose` | Print live discoveries and unreachable host details | `false` |
| `--no-progress` | Disable interactive live scan progress indicator | `false` |
| `--no-color` | Disable ANSI terminal colors | `false` |
| `-V`, `--version` | Show PortMapper version | — |
| `-h`, `--help` | Show help menu and example commands | — |

---

## Example Commands

```bash
# Scan default common TCP ports on a single authorized host
portmapper 192.168.1.10

# Scan specific ports across a CIDR subnet with banner grabbing and reverse DNS
portmapper 192.168.1.0/24 -p 22,80,443,3389 -b -R

# Scan top 100 ports across an IP range while excluding specific hosts
portmapper 192.168.1.1-192.168.1.100 --exclude 192.168.1.1,192.168.1.50 -p top100

# Pre-discover live hosts on a subnet before scanning ports 1-1024
portmapper 192.168.1.0/24 --discover -p 1-1024 -T 0.5 -c 200

# Load targets from a file and export CSV or Markdown reports
portmapper -iL targets.txt -p web,admin -b --format csv -o results.csv
portmapper -t 10.0.0.5 -p db --format md -o report.md

# Export structured JSON results
portmapper 192.168.1.0/28 -p 22,80,443 -b --format json -o scan.json

# Scan all 65,535 TCP ports on an authorized lab machine
portmapper 127.0.0.1 -p all -T 0.3 -c 300
```

---

## Example Output

```text
========================================================================
 ____            _   __  __
|  _ \ ___  _ __| |_|  \/  | __ _ _ __  _ __   ___ _ __
| |_) / _ \| '__| __| |\/| |/ _` | '_ \| '_ \ / _ \ '__|
|  __/ (_) | |  | |_| |  | | (_| | |_) | |_) |  __/ |
|_|   \___/|_|   \__|_|  |_|\__,_| .__/| .__/ \___|_|
                                 |_|   |_|
------------------------------------------------------------------------
 Tool: PortMapper
 GitHub: https://github.com/mrdineshpathro
 Instagram: https://www.instagram.com/mr_dineshpatro
 Support: https://buymeacoffee.com/mrdineshpathro
========================================================================
[!] Reminder: Scan only systems you own or have explicit permission to test.

[*] Starting TCP scan across 6 host(s) (3 port(s)/host, timeout=0.50s, concurrency=100, banner=on, rdns=on)...

Open TCP Ports by Host:

Host: 192.168.1.1 (gateway.local) (2 open ports)
  PORT        STATE    SERVICE         LATENCY   BANNER / TLS
  ----        -----    -------         -------   ------------
  22/tcp      open     ssh             1.1ms     SSH-2.0-OpenSSH_9.6p1
  443/tcp     open     https           2.3ms     TLSv1.3 (TLS_AES_256_GCM_SHA384) | HTTP/1.1 200 OK

Scan Summary:
  Targets:           192.168.1.0/29
  Started (UTC):     2026-12-02 16:35:00 UTC
  Ports per host:    3
  Timeout:           0.50s
  Concurrency:       100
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

---

## Connect & Support

- **GitHub:** https://github.com/mrdineshpathro
- **Instagram:** https://www.instagram.com/mr_dineshpatro
- **Support:** https://buymeacoffee.com/mrdineshpathro

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release notes and version history.

## License

Licensed under the [MIT License](LICENSE).
