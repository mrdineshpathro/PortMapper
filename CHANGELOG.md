# Changelog

All notable changes to **PortMapper** are documented in this file.

## [1.1.0] - 2026-12-02

### Added
- **Service Banner Grabbing & TLS Info (`-b` / `--banner`):** Captures passive TCP service banners, sends safe HTTP `HEAD` probes on web ports, collects TLS protocol/cipher metadata on TLS ports via Python stdlib `ssl`, and strips ANSI/control sequences.
- **Target Files (`-iL` / `--input-list`), Exclusions (`--exclude`), & IP Ranges:** Supports reading target lists from files (`#` comments ignored), excluding IPs/CIDRs/ranges, and parsing inclusive IPv4/IPv6 dash ranges (including IPv4 shorthand `192.168.1.10-50`).
- **Port Presets:** Added `top100`, `web`, `db`, and `admin` presets alongside `common` and `all`, usable standalone or combined in `-p`/`--ports`.
- **Host Discovery Pre-Sweep (`--discover` / `--ping-ports`):** Fast pre-sweep to detect responsive hosts and skip offline targets before scanning large port lists.
- **Reverse DNS & Handshake Latency (`-R` / `--rdns`):** Optional cached PTR hostname lookup for live hosts and per-port TCP connect latency (`latency_ms`).
- **Probe Shuffling, Pacing & Live Progress:** Added `--shuffle`, `--delay`, and an interactive TTY progress bar on `stderr` (`--no-progress` to disable).
- **CSV & Markdown Exports:** Expanded `--format` to support `text`, `json`, `csv`, and `md`.

### Fixed
- **Thread-Safe Service Name Lookup:** Added `_SERVICE_LOCK` and `_SERVICE_CACHE` around `socket.getservbyport` to prevent race conditions in multi-threaded scans.

## [1.0.0] - 2026-12-02

### Added
- Initial release of **PortMapper** for Kali Linux using Python 3 standard-library modules.
- Support for IPv4/IPv6 addresses and CIDR ranges, configurable port lists/ranges, configurable timeouts, and bounded socket concurrency with `RLIMIT_NOFILE` protection.
- Results grouped by IP address with service name resolution and optional plain-text / JSON output (`-o`/`--output`).
- Startup ASCII banner, authorization notice, `--help` menu with example commands, and graceful handling of invalid input, unreachable hosts, `SIGINT`/`SIGTERM`, and permission errors.
- Project packaging (`pyproject.toml`), documentation (`README.md`), `unittest` test suite, and GitHub logo (`assets/portmapper-logo.png`).
