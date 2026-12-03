# Changelog

All notable changes to **PortMapper** are documented in this file.

## [2.0.0] - 2026-12-03

### Added
- **Async Scan Engine (`--engine asyncio`):** Optional event-loop connect engine with a bounded work queue for very large scans; the thread engine remains the default for backward compatibility.
- **Service/Version Detection (`-sV` / `--service-detect`):** HTTP status, page title, and `Server` product/version; SSH, FTP, SMTP, VNC, MySQL/MariaDB, Redis, and Memcached fingerprints; generic software banner extraction. Unknown ports also receive a safe HTTP fallback probe when no banner is returned.
- **TLS Certificate Inspection (`--tls-cert`):** Certificate subject, issuer, SANs, validity dates, days until expiry, and self-signed detection using only the Python standard library.
- **Hostname Targets:** DNS names can be used directly as targets, with deterministic de-duplicated resolution and `-4`/`-6` family filters.
- **Pacing and Retry Controls (`--rate`, `--jitter`, `--retries`):** Global probes-per-second limiting, randomized delay/rate spacing, and exponential-backoff retries for filtered probes in both engines.
- **Speed Profiles (`--profile`):** `stealth`, `balanced`, `aggressive`, and `insane` presets. Explicit CLI/config values take precedence.
- **Diff Mode (`--diff`):** Compare a scan to a previous PortMapper JSON report and highlight new, removed, and changed ports. Empty baselines are supported.
- **HTML Reports (`--format html`):** Self-contained, searchable, sortable reports with summary cards, scan metadata, warnings, diff badges, and unreachable/error sections.
- **Multi-Format Export:** Combine `text`, `json`, `csv`, `md`, and `html` in one run; `-o` becomes a shared base name when multiple formats are selected.
- **JSON Config Files (`--config`):** Load repeatable defaults from a config file whose keys mirror long CLI option names; CLI arguments override config values.
- **Port Exclusions (`--exclude-ports`):** Remove ports from any preset, list, or range before scanning.
- **CI Exit Code (`--fail-on-open`):** Exit with code `3` when any open port is found.
- **Expanded Structured Output:** JSON/CSV reports now include product/version, HTTP status/title, TLS certificate fields, diff markers, engine/rate metadata, and excluded ports.
- **New Test Suite and CI:** Added coverage for hostnames, fingerprints, certificate decoding, pacing/retries, async scanning, diffing, reports, config/profile wiring, and multi-format output. GitHub Actions runs tests on Python 3.9 through 3.14 plus Ruff syntax/pyflakes checks.

### Changed
- Bumped the project version to `2.0.0`.
- Text reports add a product/version column when service detection is active and append `[NEW]`, `[REMOVED]`, or `[CHANGED]` markers in diff mode.
- Scan summaries now report the engine, rate limit, service-detection/TLS status, excluded ports, and diff counts.
- Documentation and CLI examples updated for all 2.0 flags, profiles, config files, diffing, and CI use.

### Fixed
- Reverse DNS lookups no longer hold the shared cache lock during the network call.
- Service-name lookup stays lock-protected because `socket.getservbyport` may use shared C-library state, while the cache avoids repeated lookups during scans.
- Unreachable hosts are marked immediately by probe workers so queued probes for the same host are skipped promptly.
- Baseline diffing treats JSON `null` fingerprint fields as empty strings instead of the literal string `"None"`.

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
