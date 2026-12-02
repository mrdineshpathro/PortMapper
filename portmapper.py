#!/usr/bin/env python3
"""
PortMapper - Authorized TCP Port Mapping CLI Tool for Kali Linux.

Maps open TCP ports across authorized IP addresses and CIDR ranges using
Python standard-library sockets, configurable timeouts, and bounded concurrency.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import random
import re
import signal
import socket
import ssl
import sys
import threading
import time
from typing import Iterable, Iterator, TextIO

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX fallback
    resource = None  # type: ignore[assignment]


APP_NAME = "PortMapper"
VERSION = "1.1.0"
GITHUB_URL = "https://github.com/mrdineshpathro"
INSTAGRAM_URL = "https://www.instagram.com/mr_dineshpatro"
SUPPORT_URL = "https://buymeacoffee.com/mrdineshpathro"

DEFAULT_TIMEOUT = 1.0
DEFAULT_CONCURRENCY = 100
DEFAULT_DISCOVER_PORTS = "22,80,443,445,3389"
MAX_CONCURRENCY = 5000
MAX_DEFAULT_HOSTS = 65536
MAX_BANNER_BYTES = 1024
MAX_BANNER_CHARS = 120

COMMON_PORTS: tuple[int, ...] = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    111,
    135,
    139,
    143,
    443,
    445,
    465,
    587,
    993,
    995,
    1433,
    1521,
    1723,
    2049,
    2121,
    3306,
    3389,
    5432,
    5900,
    5985,
    5986,
    6379,
    8000,
    8080,
    8443,
    8888,
    9200,
    27017,
)

TOP_100_PORTS: tuple[int, ...] = (
    20,
    21,
    22,
    23,
    25,
    26,
    37,
    53,
    79,
    80,
    81,
    88,
    106,
    110,
    111,
    113,
    119,
    135,
    139,
    143,
    144,
    179,
    199,
    389,
    427,
    443,
    444,
    445,
    465,
    513,
    514,
    515,
    543,
    544,
    548,
    554,
    587,
    631,
    636,
    646,
    873,
    990,
    993,
    995,
    1025,
    1026,
    1027,
    1028,
    1029,
    1110,
    1433,
    1521,
    1720,
    1723,
    1755,
    1900,
    2000,
    2001,
    2049,
    2121,
    2717,
    3000,
    3128,
    3306,
    3389,
    3986,
    4899,
    5000,
    5009,
    5051,
    5060,
    5101,
    5190,
    5357,
    5432,
    5631,
    5666,
    5800,
    5900,
    6000,
    6001,
    6379,
    6646,
    7070,
    8000,
    8008,
    8009,
    8080,
    8081,
    8443,
    8888,
    9000,
    9090,
    9100,
    9200,
    9999,
    10000,
    11211,
    27017,
    32768,
)

PORT_PRESETS: dict[str, tuple[int, ...]] = {
    "common": COMMON_PORTS,
    "top100": TOP_100_PORTS,
    "web": (80, 81, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090),
    "db": (1433, 1521, 3306, 5432, 6379, 9042, 9200, 11211, 27017),
    "admin": (21, 22, 23, 135, 139, 445, 3389, 5900, 5985, 5986),
}

HTTP_PORTS = {80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090}
HTTPS_PORTS = {443, 8443}
TLS_PORTS = {443, 465, 636, 990, 993, 995, 5986, 8443}

COMMON_SERVICES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    67: "dhcps",
    68: "dhcpc",
    69: "tftp",
    80: "http",
    88: "kerberos",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    162: "snmptrap",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "shell",
    515: "printer",
    587: "submission",
    636: "ldaps",
    873: "rsync",
    990: "ftps",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1194: "openvpn",
    1433: "ms-sql-s",
    1521: "oracle",
    1723: "pptp",
    2049: "nfs",
    2121: "ftp-proxy",
    2375: "docker",
    2376: "docker-s",
    3000: "http-dev",
    3128: "squid-http",
    3306: "mysql",
    3389: "ms-wbt-server",
    5000: "upnp",
    5432: "postgresql",
    5900: "vnc",
    5985: "wsman",
    5986: "wsmans",
    6379: "redis",
    8000: "http-alt",
    8008: "http-alt",
    8080: "http-alt",
    8081: "http-alt",
    8443: "https-alt",
    8888: "http-alt",
    9000: "cslistener",
    9042: "cassandra",
    9090: "zeus-admin",
    9200: "elasticsearch",
    11211: "memcache",
    27017: "mongodb",
}

UNREACHABLE_ERRNOS = {
    errno.EHOSTUNREACH,
    errno.ENETUNREACH,
    errno.EHOSTDOWN,
    errno.ENETDOWN,
}

PERMISSION_ERRNOS = {
    errno.EACCES,
    errno.EPERM,
}

FD_LIMIT_ERRNOS = {
    errno.EMFILE,
    errno.ENFILE,
}

ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[@-Z\\-_]|.)")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class InputError(ValueError):
    """Raised when CLI arguments or target/port specifications are invalid."""


@dataclass(frozen=True)
class IPRange:
    """Inclusive range of IPv4 or IPv6 addresses."""

    start: IPAddress
    end: IPAddress

    @property
    def version(self) -> int:
        return self.start.version

    @property
    def num_addresses(self) -> int:
        return int(self.end) - int(self.start) + 1

    def hosts(self) -> Iterator[IPAddress]:
        for value in range(int(self.start), int(self.end) + 1):
            yield ipaddress.ip_address(value)

    def contains(self, addr: IPAddress) -> bool:
        return addr.version == self.version and int(self.start) <= int(addr) <= int(self.end)

    def __str__(self) -> str:
        return f"{self.start}-{self.end}"


TargetBlock = IPNetwork | IPRange


class Palette:
    """Optional ANSI color formatter that stays clean on non-TTY streams."""

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def blue(self, text: str) -> str:
        return self._wrap("94", text)

    def cyan(self, text: str) -> str:
        return self._wrap("96", text)

    def green(self, text: str) -> str:
        return self._wrap("92", text)

    def yellow(self, text: str) -> str:
        return self._wrap("93", text)

    def red(self, text: str) -> str:
        return self._wrap("91", text)

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)


@dataclass(frozen=True)
class OpenPort:
    """Represents a discovered open TCP port."""

    port: int
    service: str
    protocol: str = "tcp"
    state: str = "open"
    latency_ms: float | None = None
    banner: str = ""
    tls: str = ""


@dataclass
class HostScanResult:
    """Aggregated scan findings for a single IP address."""

    ip: str
    hostname: str | None = None
    open_ports: list[OpenPort] = field(default_factory=list)
    closed_count: int = 0
    filtered_count: int = 0
    unreachable_reason: str | None = None
    permission_error: str | None = None
    other_errors: list[str] = field(default_factory=list)


@dataclass
class ProbeResult:
    """Result from a single TCP connect probe."""

    ip: str
    port: int
    status: str  # open, closed, filtered, unreachable, permission_error, fd_limit, error, aborted
    service: str = ""
    detail: str = ""
    latency_ms: float | None = None
    banner: str = ""
    tls: str = ""


@dataclass
class ScanReport:
    """Complete scan report across all targets."""

    targets: list[str]
    ports: list[int]
    timeout: float
    concurrency: int
    started_at: str
    elapsed_seconds: float
    hosts_scanned: int
    interrupted: bool
    hosts: dict[str, HostScanResult]
    warnings: list[str] = field(default_factory=list)
    banner_grab: bool = False
    rdns: bool = False
    discover_used: bool = False
    discovered_alive_count: int | None = None
    skipped_offline_count: int = 0
    excluded_targets: list[str] = field(default_factory=list)

    @property
    def hosts_with_open_ports(self) -> list[HostScanResult]:
        return [
            self.hosts[ip]
            for ip in sorted_ip_strings(self.hosts.keys())
            if self.hosts[ip].open_ports
        ]

    @property
    def total_open_ports(self) -> int:
        return sum(len(host.open_ports) for host in self.hosts.values())

    @property
    def unreachable_hosts(self) -> list[HostScanResult]:
        return [
            self.hosts[ip]
            for ip in sorted_ip_strings(self.hosts.keys())
            if self.hosts[ip].unreachable_reason is not None
        ]

    @property
    def no_response_hosts(self) -> list[HostScanResult]:
        total_ports = len(self.ports)
        return [
            self.hosts[ip]
            for ip in sorted_ip_strings(self.hosts.keys())
            if (
                not self.hosts[ip].open_ports
                and self.hosts[ip].closed_count == 0
                and self.hosts[ip].unreachable_reason is None
                and self.hosts[ip].permission_error is None
                and total_ports > 0
                and self.hosts[ip].filtered_count >= total_ports
            )
        ]

    @property
    def permission_error_hosts(self) -> list[HostScanResult]:
        return [
            self.hosts[ip]
            for ip in sorted_ip_strings(self.hosts.keys())
            if self.hosts[ip].permission_error is not None
        ]


def should_use_color(no_color: bool, stream: TextIO | None = None) -> bool:
    """Determine whether ANSI color sequences should be emitted."""
    target_stream = stream or sys.stdout
    if no_color:
        return False
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    try:
        return bool(target_stream.isatty())
    except Exception:
        return False


def render_banner(palette: Palette | None = None) -> str:
    """Render the startup ASCII banner and authorization notice."""
    pal = palette or Palette(enabled=False)
    border = "=" * 72
    divider = "-" * 72
    ascii_logo = "\n".join(
        [
            r" ____            _   __  __",
            r"|  _ \ ___  _ __| |_|  \/  | __ _ _ __  _ __   ___ _ __",
            r"| |_) / _ \| '__| __| |\/| |/ _` | '_ \| '_ \ / _ \ '__|",
            r"|  __/ (_) | |  | |_| |  | | (_| | |_) | |_) |  __/ |",
            r"|_|   \___/|_|   \__|_|  |_|\__,_| .__/| .__/ \___|_|",
            r"                                 |_|   |_|",
        ]
    )
    info_lines = "\n".join(
        [
            f" {pal.bold('Tool: PortMapper')}",
            f" {pal.cyan('GitHub: ' + GITHUB_URL)}",
            f" {pal.cyan('Instagram: ' + INSTAGRAM_URL)}",
            f" {pal.green('Support: ' + SUPPORT_URL)}",
        ]
    )
    notice = (
        f"{pal.yellow('[!] Reminder:')} Scan only systems you own or have "
        "explicit permission to test."
    )
    return "\n".join(
        [
            pal.blue(border),
            pal.cyan(ascii_logo),
            pal.blue(divider),
            info_lines,
            pal.blue(border),
            notice,
        ]
    )


def print_banner(palette: Palette, stream: TextIO | None = None) -> None:
    """Write the startup banner and legal notice to the output stream."""
    out = stream or sys.stdout
    out.write(render_banner(palette) + "\n\n")
    out.flush()


def sorted_ip_strings(ip_strings: Iterable[str]) -> list[str]:
    """Sort IPv4 and IPv6 strings in numeric address order."""

    def _key(ip_str: str) -> tuple[int, int]:
        addr = ipaddress.ip_address(ip_str)
        return (addr.version, int(addr))

    return sorted(ip_strings, key=_key)


def count_target_block_hosts(block: TargetBlock) -> int:
    """Return scannable host count for a network or IP range in O(1)."""
    if isinstance(block, IPRange):
        return block.num_addresses
    if block.version == 4:
        if block.prefixlen == 32:
            return 1
        if block.prefixlen == 31:
            return 2
        return max(0, block.num_addresses - 2)
    if block.prefixlen == 128:
        return 1
    if block.prefixlen == 127:
        return 2
    return max(0, block.num_addresses - 1)


def count_network_hosts(network: IPNetwork) -> int:
    """Backward-compatible helper returning usable host count for an IPNetwork."""
    return count_target_block_hosts(network)


def _parse_single_target_token(token: str) -> TargetBlock:
    """Parse one IP address, CIDR range, or inclusive dash IP range."""
    if "%" in token:
        raise InputError(
            f"Invalid target {token!r}: scoped interface suffixes are not supported."
        )

    if "-" in token:
        parts = token.split("-")
        if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
            raise InputError(
                f"Invalid target range {token!r}: expected START-END (e.g., 192.168.1.1-192.168.1.50)."
            )
        start_raw = parts[0].strip()
        end_raw = parts[1].strip()
        try:
            start_ip = ipaddress.ip_address(start_raw)
        except ValueError as exc:
            raise InputError(
                f"Invalid range start IP {start_raw!r} in {token!r}."
            ) from exc

        # Allow IPv4 last-octet shorthand like 192.168.1.10-50
        if start_ip.version == 4 and end_raw.isdigit():
            last_octet = int(end_raw)
            if not (0 <= last_octet <= 255):
                raise InputError(
                    f"Invalid IPv4 shorthand end octet {end_raw!r} in {token!r}."
                )
            prefix = ".".join(str(start_ip).split(".")[:3])
            end_ip = ipaddress.ip_address(f"{prefix}.{last_octet}")
        else:
            try:
                end_ip = ipaddress.ip_address(end_raw)
            except ValueError as exc:
                raise InputError(
                    f"Invalid range end IP {end_raw!r} in {token!r}."
                ) from exc

        if start_ip.version != end_ip.version:
            raise InputError(
                f"Invalid target range {token!r}: start and end must use the same IP version."
            )
        if int(start_ip) > int(end_ip):
            raise InputError(
                f"Invalid target range {token!r}: start IP ({start_ip}) is greater than end IP ({end_ip})."
            )
        return IPRange(start=start_ip, end=end_ip)

    try:
        return ipaddress.ip_network(token, strict=False)
    except ValueError as exc:
        raise InputError(
            f"Invalid target {token!r}: expected an IP address, CIDR range, or IP range "
            f"(e.g., 192.168.1.10, 192.168.1.0/24, or 192.168.1.10-50)."
        ) from exc


def load_targets_from_file(raw_path: str) -> list[str]:
    """Read target entries from a file, skipping blank lines and # comments."""
    stripped = raw_path.strip()
    if not stripped:
        raise InputError("Input target file path cannot be empty.")

    path = Path(stripped)
    if not path.exists():
        raise InputError(f"Target list file does not exist: '{path}'.")
    if path.is_dir():
        raise InputError(f"Target list path '{path}' is a directory, not a file.")

    try:
        content = path.read_text(encoding="utf-8")
    except PermissionError as exc:
        raise PermissionError(
            f"Permission denied: cannot read target file '{path}'."
        ) from exc
    except OSError as exc:
        raise InputError(f"Cannot read target file '{path}': {exc.strerror or exc}") from exc

    tokens: list[str] = []
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        for item in re.split(r"[\s,]+", line):
            if item:
                tokens.append(item)

    if not tokens:
        raise InputError(f"Target list file '{path}' contains no target entries.")
    return tokens


def _block_contains(block: TargetBlock, addr: IPAddress) -> bool:
    if isinstance(block, IPRange):
        return block.contains(addr)
    return addr.version == block.version and addr in block


def parse_exclusions(raw_excludes: list[str]) -> list[TargetBlock]:
    """Parse excluded IP addresses, CIDR blocks, or IP ranges."""
    blocks: list[TargetBlock] = []
    for raw in raw_excludes:
        parts = [part.strip() for part in raw.split(",")]
        if any(part == "" for part in parts):
            raise InputError(
                f"Invalid exclusion specification {raw!r}: empty entry."
            )
        for token in parts:
            blocks.append(_parse_single_target_token(token))
    return blocks


def parse_targets(
    raw_targets: list[str],
    allow_large: bool = False,
    exclusions: list[TargetBlock] | None = None,
) -> tuple[list[TargetBlock], int]:
    """Validate and parse target IP addresses, CIDR ranges, and IP ranges."""
    tokens: list[str] = []
    for raw in raw_targets:
        parts = [part.strip() for part in raw.split(",")]
        if any(part == "" for part in parts):
            raise InputError(
                f"Invalid target specification {raw!r}: empty target entry."
            )
        tokens.extend(parts)

    if not tokens:
        raise InputError(
            "No target specified. Provide an IP address, CIDR range, IP range, "
            "or -iL target file (e.g., 192.168.1.10 or 192.168.1.0/24)."
        )

    blocks: list[TargetBlock] = []
    seen_blocks: set[str] = set()
    raw_host_count = 0

    for token in tokens:
        block = _parse_single_target_token(token)
        norm = str(block)
        if norm in seen_blocks:
            continue
        seen_blocks.add(norm)
        blocks.append(block)
        raw_host_count += count_target_block_hosts(block)

    if raw_host_count == 0:
        raise InputError("Target specification expanded to 0 scannable hosts.")

    if raw_host_count > MAX_DEFAULT_HOSTS and not allow_large:
        raise InputError(
            f"Target range expands to {raw_host_count:,} hosts, exceeding the safety "
            f"limit of {MAX_DEFAULT_HOSTS:,} hosts. Narrow the CIDR range or pass "
            "--allow-large to proceed."
        )

    excluded = exclusions or []
    if (len(blocks) > 1 or excluded) and raw_host_count <= MAX_DEFAULT_HOSTS:
        effective_count = sum(
            1 for _ in iter_target_hosts(blocks, exclusions=excluded)
        )
        if effective_count == 0:
            raise InputError(
                "All target hosts were excluded by --exclude rules (0 hosts remaining)."
            )
        return blocks, effective_count

    return blocks, raw_host_count


def iter_target_hosts(
    blocks: Iterable[TargetBlock],
    exclusions: list[TargetBlock] | None = None,
) -> Iterator[IPAddress]:
    """Yield unique host IP objects lazily across parsed target blocks."""
    block_list = list(blocks)
    excluded = exclusions or []
    seen: set[tuple[int, int]] = set()
    deduplicate_ips = sum(count_target_block_hosts(b) for b in block_list) <= 200_000

    for block in block_list:
        for host in block.hosts():
            if excluded and any(_block_contains(ex, host) for ex in excluded):
                continue
            if deduplicate_ips:
                key = (host.version, int(host))
                if key in seen:
                    continue
                seen.add(key)
            yield host


def parse_ports(port_spec: str | None) -> list[int]:
    """Parse a port list, range, or presets ('common', 'top100', 'web', 'db', 'admin', 'all')."""
    if port_spec is None:
        return sorted(COMMON_PORTS)

    cleaned = port_spec.strip()
    if not cleaned:
        raise InputError("Port specification cannot be empty.")

    lowered = cleaned.lower()
    if lowered == "all":
        return list(range(1, 65536))
    if lowered in PORT_PRESETS:
        return sorted(PORT_PRESETS[lowered])

    ports: set[int] = set()
    tokens = [part.strip() for part in cleaned.split(",")]
    if any(token == "" for token in tokens):
        raise InputError(
            f"Invalid port specification {port_spec!r}: empty port token."
        )

    for token in tokens:
        tok_low = token.lower()
        if tok_low == "all":
            return list(range(1, 65536))
        if tok_low in PORT_PRESETS:
            ports.update(PORT_PRESETS[tok_low])
            continue

        if "-" in token:
            bounds = token.split("-")
            if len(bounds) != 2 or not bounds[0].strip() or not bounds[1].strip():
                raise InputError(
                    f"Invalid port range {token!r}: expected START-END (e.g., 1-1024)."
                )
            try:
                start = int(bounds[0].strip())
                end = int(bounds[1].strip())
            except ValueError as exc:
                raise InputError(
                    f"Invalid port range {token!r}: ports must be integers."
                ) from exc
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise InputError(
                    f"Invalid port range {token!r}: port numbers must be between 1 and 65535."
                )
            if start > end:
                raise InputError(
                    f"Invalid port range {token!r}: start port ({start}) is greater than end port ({end})."
                )
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(token)
            except ValueError as exc:
                preset_names = ", ".join([*PORT_PRESETS.keys(), "all"])
                raise InputError(
                    f"Invalid port {token!r}: expected 1-65535, a range, or preset ({preset_names})."
                ) from exc
            if not (1 <= port <= 65535):
                raise InputError(
                    f"Invalid port {port}: port numbers must be between 1 and 65535."
                )
            ports.add(port)

    return sorted(ports)


def parse_timeout(raw_timeout: str) -> float:
    """Parse and validate socket timeout in seconds."""
    try:
        timeout = float(raw_timeout)
    except ValueError as exc:
        raise InputError(
            f"Invalid timeout {raw_timeout!r}: expected a positive number."
        ) from exc
    if math.isnan(timeout) or math.isinf(timeout) or timeout <= 0:
        raise InputError(
            f"Invalid timeout {raw_timeout!r}: must be a finite number greater than 0."
        )
    return timeout


def parse_delay(raw_delay: str) -> float:
    """Parse and validate optional per-probe delay in seconds."""
    try:
        delay = float(raw_delay)
    except ValueError as exc:
        raise InputError(
            f"Invalid delay {raw_delay!r}: expected a non-negative number."
        ) from exc
    if math.isnan(delay) or math.isinf(delay) or delay < 0:
        raise InputError(
            f"Invalid delay {raw_delay!r}: must be a finite number >= 0."
        )
    return delay


def parse_concurrency(raw_concurrency: str) -> int:
    """Parse and validate concurrency worker count."""
    try:
        concurrency = int(raw_concurrency)
    except ValueError as exc:
        raise InputError(
            f"Invalid concurrency {raw_concurrency!r}: expected a positive integer."
        ) from exc
    if concurrency < 1 or concurrency > MAX_CONCURRENCY:
        raise InputError(
            f"Invalid concurrency {concurrency}: must be between 1 and {MAX_CONCURRENCY}."
        )
    return concurrency


def validate_output_path(raw_path: str) -> Path:
    """Validate that an output file path is writable before scanning begins."""
    stripped = raw_path.strip()
    if not stripped:
        raise InputError("Output file path cannot be empty.")

    path = Path(stripped)
    if path.exists() and path.is_dir():
        raise InputError(f"Output path '{path}' is a directory, not a file.")

    parent = path.parent if str(path.parent) else Path(".")
    if not parent.exists():
        raise InputError(f"Output directory does not exist: '{parent}'.")
    if not parent.is_dir():
        raise InputError(f"Output parent path is not a directory: '{parent}'.")

    if path.exists():
        if not os.access(path, os.W_OK):
            raise PermissionError(f"Permission denied: cannot write to '{path}'.")
    elif not os.access(parent, os.W_OK):
        raise PermissionError(
            f"Permission denied: cannot create file in '{parent}'."
        )

    return path


_SERVICE_LOCK = threading.Lock()
_SERVICE_CACHE: dict[int, str] = {}

_RDNS_LOCK = threading.Lock()
_RDNS_CACHE: dict[str, str | None] = {}


def resolve_service_name(port: int) -> str:
    """Resolve TCP service name thread-safely using OS database with fallback."""
    with _SERVICE_LOCK:
        cached = _SERVICE_CACHE.get(port)
        if cached is not None:
            return cached
        try:
            name = socket.getservbyport(port, "tcp")
        except OSError:
            name = COMMON_SERVICES.get(port, "unknown")
        _SERVICE_CACHE[port] = name
        return name


def resolve_hostname(ip_str: str) -> str | None:
    """Resolve reverse DNS PTR hostname thread-safely with caching."""
    with _RDNS_LOCK:
        if ip_str in _RDNS_CACHE:
            return _RDNS_CACHE[ip_str]
        try:
            hostname, _, _ = socket.gethostbyaddr(ip_str)
            result = hostname if hostname and hostname != ip_str else None
        except (socket.herror, socket.gaierror, OSError):
            result = None
        _RDNS_CACHE[ip_str] = result
        return result


def sanitize_banner(raw_data: bytes, max_chars: int = MAX_BANNER_CHARS) -> str:
    """Decode and strip ANSI escapes and control characters from a service banner."""
    if not raw_data:
        return ""
    text = raw_data.decode("utf-8", errors="replace")
    text = ANSI_ESCAPE_RE.sub("", text)

    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if lines and lines[0].startswith("HTTP/"):
        status_line = lines[0]
        server_header = next(
            (ln for ln in lines[1:] if ln.lower().startswith("server:")),
            "",
        )
        combined = f"{status_line} | {server_header}" if server_header else status_line
    else:
        combined = " ".join(lines) if lines else text

    cleaned = "".join(
        ch if (32 <= ord(ch) <= 126 or ord(ch) >= 160) else " "
        for ch in combined
    )
    collapsed = " ".join(cleaned.split())
    if len(collapsed) > max_chars:
        return collapsed[: max_chars - 3].rstrip() + "..."
    return collapsed


def _grab_open_socket_info(
    sock: socket.socket,
    ip_str: str,
    port: int,
    timeout: float,
) -> tuple[str, str]:
    """Read optional banner and TLS handshake metadata from a connected socket."""
    banner = ""
    tls_info = ""
    read_timeout = min(max(timeout, 0.2), 1.0)
    http_probe = (
        f"HEAD / HTTP/1.0\r\nHost: {ip_str}\r\n"
        f"User-Agent: {APP_NAME}/{VERSION}\r\nConnection: close\r\n\r\n"
    ).encode("ascii")

    if port in TLS_PORTS:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock.settimeout(min(max(timeout, 0.5), 1.5))
            with ctx.wrap_socket(sock, server_hostname=ip_str) as ssock:
                proto = ssock.version() or "TLS"
                cipher = ssock.cipher()
                tls_info = f"{proto} ({cipher[0]})" if cipher else proto
                if port in HTTPS_PORTS:
                    ssock.settimeout(read_timeout)
                    ssock.sendall(http_probe)
                    banner = sanitize_banner(ssock.recv(MAX_BANNER_BYTES))
                else:
                    ssock.settimeout(min(read_timeout, 0.4))
                    try:
                        banner = sanitize_banner(ssock.recv(MAX_BANNER_BYTES))
                    except (TimeoutError, socket.timeout, ssl.SSLWantReadError, OSError):
                        pass
            return banner, tls_info
        except (ssl.SSLError, TimeoutError, socket.timeout, OSError):
            return banner, tls_info

    try:
        if port in HTTP_PORTS:
            sock.settimeout(read_timeout)
            sock.sendall(http_probe)
            banner = sanitize_banner(sock.recv(MAX_BANNER_BYTES))
        else:
            sock.settimeout(min(read_timeout, 0.45))
            banner = sanitize_banner(sock.recv(MAX_BANNER_BYTES))
    except (TimeoutError, socket.timeout, OSError):
        pass

    return banner, tls_info


def adjust_concurrency_for_rlimit(requested: int) -> tuple[int, str | None]:
    """Ensure concurrency fits comfortably below the open file descriptor limit."""
    if resource is None:
        return requested, None
    try:
        soft_limit, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError):
        return requested, None

    if soft_limit == resource.RLIM_INFINITY or soft_limit <= 0:
        return requested, None

    safe_cap = max(1, soft_limit - 64)
    if requested > safe_cap:
        warning = (
            f"Requested concurrency ({requested}) exceeds safe file descriptor "
            f"budget ({safe_cap} from RLIMIT_NOFILE={soft_limit}); capping to {safe_cap}."
        )
        return safe_cap, warning
    return requested, None


def probe_tcp_port(
    ip_str: str,
    port: int,
    family: int,
    timeout: float,
    stop_event: threading.Event,
    grab_banner: bool = False,
) -> ProbeResult:
    """Attempt a single TCP connect probe and classify the result."""
    if stop_event.is_set():
        return ProbeResult(ip=ip_str, port=port, status="aborted")

    t0 = time.monotonic()
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip_str, port))
            latency_ms = round(max(0.0, (time.monotonic() - t0) * 1000.0), 2)
            banner = ""
            tls_info = ""
            if grab_banner:
                banner, tls_info = _grab_open_socket_info(sock, ip_str, port, timeout)
            return ProbeResult(
                ip=ip_str,
                port=port,
                status="open",
                service=resolve_service_name(port),
                latency_ms=latency_ms,
                banner=banner,
                tls=tls_info,
            )
    except (TimeoutError, socket.timeout):
        return ProbeResult(ip=ip_str, port=port, status="filtered")
    except ConnectionRefusedError:
        return ProbeResult(ip=ip_str, port=port, status="closed")
    except PermissionError as exc:
        return ProbeResult(
            ip=ip_str,
            port=port,
            status="permission_error",
            detail=exc.strerror or str(exc) or "Permission denied",
        )
    except OSError as exc:
        err_no = exc.errno
        msg = exc.strerror or str(exc) or "OS error"
        if err_no in PERMISSION_ERRNOS:
            return ProbeResult(
                ip=ip_str,
                port=port,
                status="permission_error",
                detail=msg,
            )
        if err_no in UNREACHABLE_ERRNOS:
            return ProbeResult(
                ip=ip_str,
                port=port,
                status="unreachable",
                detail=msg,
            )
        if err_no in FD_LIMIT_ERRNOS:
            return ProbeResult(
                ip=ip_str,
                port=port,
                status="fd_limit",
                detail=msg,
            )
        if err_no == errno.ETIMEDOUT:
            return ProbeResult(ip=ip_str, port=port, status="filtered")
        if err_no == errno.ECONNREFUSED:
            return ProbeResult(ip=ip_str, port=port, status="closed")
        return ProbeResult(ip=ip_str, port=port, status="error", detail=msg)


def discover_alive_hosts(
    blocks: list[TargetBlock],
    exclusions: list[TargetBlock],
    ping_ports: list[int],
    timeout: float,
    concurrency: int,
    stop_event: threading.Event,
) -> tuple[list[IPAddress], int, bool]:
    """Pre-sweep targets on discovery ports to identify responsive hosts."""
    alive_set: set[str] = set()
    alive_lock = threading.Lock()
    unreachable_ips: set[str] = set()
    unreachable_lock = threading.Lock()
    total_checked = 0
    interrupted = False

    def _is_done_ip(ip_str: str) -> bool:
        with alive_lock:
            if ip_str in alive_set:
                return True
        with unreachable_lock:
            return ip_str in unreachable_ips

    def _task_stream() -> Iterator[tuple[str, int, int]]:
        nonlocal total_checked
        for host_obj in iter_target_hosts(blocks, exclusions=exclusions):
            total_checked += 1
            ip_str = str(host_obj)
            family = socket.AF_INET6 if host_obj.version == 6 else socket.AF_INET
            for port in ping_ports:
                if stop_event.is_set() or _is_done_ip(ip_str):
                    break
                yield (ip_str, port, family)

    def _worker(ip_str: str, port: int, family: int) -> ProbeResult:
        if stop_event.is_set() or _is_done_ip(ip_str):
            return ProbeResult(ip=ip_str, port=port, status="aborted")
        return probe_tcp_port(ip_str, port, family, timeout, stop_event, grab_banner=False)

    max_in_flight = max(concurrency * 4, 64)
    in_flight: set[concurrent.futures.Future[ProbeResult]] = set()
    tasks = _task_stream()
    tasks_exhausted = False

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=concurrency)
    try:
        while not tasks_exhausted or in_flight:
            while not tasks_exhausted and len(in_flight) < max_in_flight:
                if stop_event.is_set():
                    tasks_exhausted = True
                    break
                try:
                    ip_str, port, family = next(tasks)
                except StopIteration:
                    tasks_exhausted = True
                    break
                in_flight.add(executor.submit(_worker, ip_str, port, family))

            if not in_flight:
                break

            done, in_flight = concurrent.futures.wait(
                in_flight, return_when=concurrent.futures.FIRST_COMPLETED
            )
            for fut in done:
                try:
                    res = fut.result()
                except concurrent.futures.CancelledError:
                    continue
                if res.status in ("open", "closed"):
                    with alive_lock:
                        alive_set.add(res.ip)
                elif res.status == "unreachable":
                    with unreachable_lock:
                        unreachable_ips.add(res.ip)
    except KeyboardInterrupt:
        interrupted = True
        stop_event.set()
        for fut in in_flight:
            fut.cancel()
        executor.shutdown(wait=False, cancel_futures=True)
    else:
        executor.shutdown(wait=True)

    alive_ips = [ipaddress.ip_address(ip) for ip in sorted_ip_strings(alive_set)]
    skipped = max(0, total_checked - len(alive_ips))
    return alive_ips, skipped, interrupted


def scan_targets(
    networks: list[TargetBlock],
    target_labels: list[str],
    ports: list[int],
    timeout: float,
    concurrency: int,
    total_hosts: int,
    verbose: bool = False,
    palette: Palette | None = None,
    status_stream: TextIO | None = None,
    exclusions: list[TargetBlock] | None = None,
    grab_banner: bool = False,
    rdns: bool = False,
    shuffle: bool = False,
    delay: float = 0.0,
    discover: bool = False,
    ping_ports: list[int] | None = None,
    show_progress: bool = True,
) -> ScanReport:
    """Scan all target hosts and ports with bounded concurrency."""
    pal = palette or Palette(enabled=False)
    stream = status_stream or sys.stderr
    excluded = exclusions or []

    effective_concurrency, rlimit_warning = adjust_concurrency_for_rlimit(concurrency)
    warnings: list[str] = []
    if rlimit_warning:
        warnings.append(rlimit_warning)
        if verbose:
            stream.write(f"{pal.yellow('[!] Warning:')} {rlimit_warning}\n")
            stream.flush()

    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    start_monotonic = time.monotonic()

    hosts: dict[str, HostScanResult] = {}
    unreachable_ips: set[str] = set()
    unreachable_lock = threading.Lock()
    fd_warning_recorded = False
    interrupted = False
    stop_event = threading.Event()

    discovered_alive_count: int | None = None
    skipped_offline_count = 0
    scan_blocks: list[TargetBlock] = list(networks)

    if discover:
        sweep_ports = ping_ports or parse_ports(DEFAULT_DISCOVER_PORTS)
        alive_ips, skipped_offline_count, sweep_interrupted = discover_alive_hosts(
            blocks=scan_blocks,
            exclusions=excluded,
            ping_ports=sweep_ports,
            timeout=min(timeout, 1.0),
            concurrency=effective_concurrency,
            stop_event=stop_event,
        )
        discovered_alive_count = len(alive_ips)
        if sweep_interrupted:
            elapsed = max(0.0, time.monotonic() - start_monotonic)
            return ScanReport(
                targets=target_labels,
                ports=ports,
                timeout=timeout,
                concurrency=effective_concurrency,
                started_at=started_at,
                elapsed_seconds=elapsed,
                hosts_scanned=0,
                interrupted=True,
                hosts=hosts,
                warnings=warnings,
                banner_grab=grab_banner,
                rdns=rdns,
                discover_used=True,
                discovered_alive_count=discovered_alive_count,
                skipped_offline_count=skipped_offline_count,
            )
        scan_blocks = [IPRange(start=ip, end=ip) for ip in alive_ips]

    def _is_unreachable(ip_str: str) -> bool:
        with unreachable_lock:
            return ip_str in unreachable_ips

    def _mark_unreachable(ip_str: str) -> None:
        with unreachable_lock:
            unreachable_ips.add(ip_str)

    def _task_stream() -> Iterator[tuple[str, int, int]]:
        host_iter = iter_target_hosts(scan_blocks, exclusions=[] if discover else excluded)
        if shuffle:
            port_order = list(ports)
            random.shuffle(port_order)
            target_count = (
                discovered_alive_count
                if discovered_alive_count is not None
                else total_hosts
            )
            if target_count <= 100_000:
                host_list = list(host_iter)
                random.shuffle(host_list)
                for host_obj in host_list:
                    ip_str = str(host_obj)
                    if ip_str not in hosts:
                        hosts[ip_str] = HostScanResult(ip=ip_str)
                    family = socket.AF_INET6 if host_obj.version == 6 else socket.AF_INET
                    for port in port_order:
                        if stop_event.is_set() or _is_unreachable(ip_str):
                            break
                        yield (ip_str, port, family)
                return
            warnings.append(
                "Host order shuffle skipped above 100,000 hosts to keep memory bounded; port order still shuffled."
            )
            for host_obj in host_iter:
                ip_str = str(host_obj)
                if ip_str not in hosts:
                    hosts[ip_str] = HostScanResult(ip=ip_str)
                family = socket.AF_INET6 if host_obj.version == 6 else socket.AF_INET
                for port in port_order:
                    if stop_event.is_set() or _is_unreachable(ip_str):
                        break
                    yield (ip_str, port, family)
            return

        for host_obj in host_iter:
            ip_str = str(host_obj)
            if ip_str not in hosts:
                hosts[ip_str] = HostScanResult(ip=ip_str)
            family = socket.AF_INET6 if host_obj.version == 6 else socket.AF_INET
            for port in ports:
                if stop_event.is_set() or _is_unreachable(ip_str):
                    break
                yield (ip_str, port, family)

    total_expected_probes = (
        (discovered_alive_count if discovered_alive_count is not None else total_hosts)
        * len(ports)
    )
    completed_probes = 0
    open_counter = 0

    try:
        tty_progress = show_progress and not verbose and bool(stream.isatty())
    except Exception:
        tty_progress = False
    last_progress_ts = 0.0

    def _render_progress(force: bool = False) -> None:
        nonlocal last_progress_ts
        if not tty_progress:
            return
        now = time.monotonic()
        if not force and (now - last_progress_ts) < 0.15:
            return
        last_progress_ts = now
        elapsed_now = now - start_monotonic
        pct = (
            min(100.0, (completed_probes / total_expected_probes) * 100.0)
            if total_expected_probes > 0
            else 100.0
        )
        msg = (
            f"\r[*] Scanning: {completed_probes}/{total_expected_probes} "
            f"probes ({pct:.1f}%) | {open_counter} open | {elapsed_now:.1f}s"
        )
        stream.write(msg)
        stream.flush()

    def _clear_progress() -> None:
        if tty_progress:
            stream.write("\r\033[K")
            stream.flush()

    def _handle_result(res: ProbeResult) -> None:
        nonlocal fd_warning_recorded, completed_probes, open_counter
        completed_probes += 1
        host_entry = hosts.setdefault(res.ip, HostScanResult(ip=res.ip))

        if res.status == "open":
            open_counter += 1
            host_entry.open_ports.append(
                OpenPort(
                    port=res.port,
                    service=res.service,
                    latency_ms=res.latency_ms,
                    banner=res.banner,
                    tls=res.tls,
                )
            )
            if verbose:
                extras = []
                if res.latency_ms is not None:
                    extras.append(f"{res.latency_ms:.1f}ms")
                if res.tls:
                    extras.append(res.tls)
                if res.banner:
                    extras.append(res.banner)
                suffix = f" [{' | '.join(extras)}]" if extras else ""
                stream.write(
                    f"  {pal.green('[+]')} {res.ip}:{res.port}/tcp open ({res.service}){suffix}\n"
                )
                stream.flush()
        elif res.status == "closed":
            host_entry.closed_count += 1
        elif res.status == "filtered":
            host_entry.filtered_count += 1
        elif res.status == "unreachable":
            _mark_unreachable(res.ip)
            if host_entry.unreachable_reason is None:
                host_entry.unreachable_reason = res.detail or "Host unreachable"
                if verbose:
                    stream.write(
                        f"  {pal.yellow('[!]')} {res.ip}: unreachable ({host_entry.unreachable_reason})\n"
                    )
                    stream.flush()
        elif res.status == "permission_error":
            if host_entry.permission_error is None:
                host_entry.permission_error = res.detail or "Permission denied"
        elif res.status == "fd_limit":
            if not fd_warning_recorded:
                fd_warning_recorded = True
                warnings.append(
                    "File descriptor limit encountered during scan; consider lowering --concurrency."
                )
        elif res.status == "error":
            if len(host_entry.other_errors) < 5:
                host_entry.other_errors.append(f"port {res.port}: {res.detail}")

    max_in_flight = max(effective_concurrency * 4, 64)
    in_flight: set[concurrent.futures.Future[ProbeResult]] = set()
    tasks = _task_stream()
    tasks_exhausted = False

    def _worker(ip_str: str, port: int, family: int) -> ProbeResult:
        if stop_event.is_set() or _is_unreachable(ip_str):
            return ProbeResult(ip=ip_str, port=port, status="aborted")
        if delay > 0.0 and stop_event.wait(delay):
            return ProbeResult(ip=ip_str, port=port, status="aborted")
        return probe_tcp_port(
            ip_str,
            port,
            family,
            timeout,
            stop_event,
            grab_banner=grab_banner,
        )

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=effective_concurrency)
    try:
        while not tasks_exhausted or in_flight:
            while not tasks_exhausted and len(in_flight) < max_in_flight:
                if stop_event.is_set():
                    tasks_exhausted = True
                    break
                try:
                    ip_str, port, family = next(tasks)
                except StopIteration:
                    tasks_exhausted = True
                    break
                fut = executor.submit(_worker, ip_str, port, family)
                in_flight.add(fut)

            if not in_flight:
                break

            done, in_flight = concurrent.futures.wait(
                in_flight, return_when=concurrent.futures.FIRST_COMPLETED
            )
            for fut in done:
                try:
                    res = fut.result()
                except concurrent.futures.CancelledError:
                    continue
                _handle_result(res)
            _render_progress()
    except KeyboardInterrupt:
        interrupted = True
        stop_event.set()
        for fut in in_flight:
            fut.cancel()
        executor.shutdown(wait=False, cancel_futures=True)
    else:
        executor.shutdown(wait=True)
    finally:
        _clear_progress()

    for host_entry in hosts.values():
        host_entry.open_ports.sort(key=lambda item: item.port)

    if rdns and not interrupted:
        open_hosts = [h for h in hosts.values() if h.open_ports]
        if open_hosts:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(16, len(open_hosts))
            ) as dns_pool:
                future_map = {
                    dns_pool.submit(resolve_hostname, h.ip): h for h in open_hosts
                }
                for fut, host_entry in future_map.items():
                    try:
                        host_entry.hostname = fut.result()
                    except Exception:
                        host_entry.hostname = None

    elapsed = max(0.0, time.monotonic() - start_monotonic)
    return ScanReport(
        targets=target_labels,
        ports=ports,
        timeout=timeout,
        concurrency=effective_concurrency,
        started_at=started_at,
        elapsed_seconds=elapsed,
        hosts_scanned=len(hosts),
        interrupted=interrupted,
        hosts=hosts,
        warnings=warnings,
        banner_grab=grab_banner,
        rdns=rdns,
        discover_used=discover,
        discovered_alive_count=discovered_alive_count,
        skipped_offline_count=skipped_offline_count,
        excluded_targets=[str(ex) for ex in excluded],
    )


def format_text_report(
    report: ScanReport,
    palette: Palette | None = None,
    verbose: bool = False,
) -> str:
    """Format scan findings grouped by IP address into readable text."""
    pal = palette or Palette(enabled=False)
    lines: list[str] = []

    if report.interrupted:
        lines.append(
            pal.yellow("[!] Scan interrupted by user. Showing partial results collected so far.")
        )
        lines.append("")

    for warning in report.warnings:
        lines.append(f"{pal.yellow('[!] Warning:')} {warning}")
    if report.warnings:
        lines.append("")

    hosts_with_open = report.hosts_with_open_ports
    show_banner_col = report.banner_grab or any(
        op.banner or op.tls for host in hosts_with_open for op in host.open_ports
    )

    if hosts_with_open:
        lines.append(pal.bold("Open TCP Ports by Host:"))
        lines.append("")
        for host in hosts_with_open:
            count_label = (
                "1 open port"
                if len(host.open_ports) == 1
                else f"{len(host.open_ports)} open ports"
            )
            host_label = f"{host.ip} ({host.hostname})" if host.hostname else host.ip
            lines.append(f"{pal.cyan('Host:')} {pal.bold(host_label)} ({count_label})")
            if show_banner_col:
                lines.append(
                    f"  {'PORT':<11} {'STATE':<8} {'SERVICE':<15} {'LATENCY':<9} {'BANNER / TLS'}"
                )
                lines.append(
                    f"  {'----':<11} {'-----':<8} {'-------':<15} {'-------':<9} {'------------'}"
                )
            else:
                lines.append(f"  {'PORT':<11} {'STATE':<8} {'SERVICE'}")
                lines.append(f"  {'----':<11} {'-----':<8} {'-------'}")

            for entry in host.open_ports:
                port_proto = f"{entry.port}/{entry.protocol}"
                if show_banner_col:
                    lat = (
                        f"{entry.latency_ms:.1f}ms"
                        if entry.latency_ms is not None
                        else "-"
                    )
                    detail_parts = [p for p in (entry.tls, entry.banner) if p]
                    detail_str = " | ".join(detail_parts)
                    if len(detail_str) > 64:
                        detail_str = detail_str[:61].rstrip() + "..."
                    lines.append(
                        f"  {port_proto:<11} {pal.green(f'{entry.state:<8}')} "
                        f"{entry.service:<15} {lat:<9} {detail_str}"
                    )
                else:
                    lines.append(
                        f"  {port_proto:<11} {pal.green(f'{entry.state:<8}')} {entry.service}"
                    )
            lines.append("")
    else:
        lines.append(pal.yellow("No open TCP ports found."))
        lines.append("")

    unreachable = report.unreachable_hosts
    no_response = report.no_response_hosts
    perm_errors = report.permission_error_hosts

    if unreachable and (verbose or len(unreachable) <= 10):
        lines.append(pal.yellow("Unreachable Hosts:"))
        for host in unreachable:
            lines.append(f"  - {host.ip}: {host.unreachable_reason}")
        lines.append("")

    if no_response and (verbose or len(no_response) <= 5):
        lines.append(pal.dim("No-Response / Filtered Hosts (all probed ports timed out):"))
        for host in no_response:
            lines.append(f"  - {host.ip}")
        lines.append("")

    if perm_errors:
        lines.append(pal.red("Socket Permission Errors:"))
        for host in perm_errors[:10]:
            lines.append(f"  - {host.ip}: {host.permission_error}")
        if len(perm_errors) > 10:
            lines.append(
                f"  ... and {len(perm_errors) - 10} more hosts with permission errors."
            )
        lines.append(
            "  Hint: Check local firewall/AppArmor/SELinux rules or required privileges."
        )
        lines.append("")

    lines.append(pal.bold("Scan Summary:"))
    lines.append(f"  Targets:           {', '.join(report.targets)}")
    if report.excluded_targets:
        lines.append(f"  Excluded:          {', '.join(report.excluded_targets)}")
    lines.append(f"  Started (UTC):     {report.started_at}")
    lines.append(f"  Ports per host:    {len(report.ports)}")
    lines.append(f"  Timeout:           {report.timeout:.2f}s")
    lines.append(f"  Concurrency:       {report.concurrency}")
    if report.discover_used:
        lines.append(
            f"  Discovery alive:   {report.discovered_alive_count} "
            f"(skipped offline: {report.skipped_offline_count})"
        )
    lines.append(f"  Hosts scanned:     {report.hosts_scanned}")
    lines.append(f"  Hosts with open:   {len(hosts_with_open)}")
    lines.append(f"  Open ports found:  {report.total_open_ports}")
    if unreachable:
        lines.append(f"  Unreachable hosts: {len(unreachable)}")
    if no_response:
        lines.append(f"  Timed-out hosts:   {len(no_response)}")
    if perm_errors:
        lines.append(f"  Permission errors: {len(perm_errors)}")
    lines.append(f"  Elapsed time:      {report.elapsed_seconds:.2f}s")

    return "\n".join(lines)


def format_file_text_report(report: ScanReport) -> str:
    """Create a clean plain-text file report including tool attribution."""
    header = "\n".join(
        [
            f"{APP_NAME} v{VERSION} Scan Report",
            f"GitHub: {GITHUB_URL}",
            f"Instagram: {INSTAGRAM_URL}",
            f"Support: {SUPPORT_URL}",
            "Reminder: Scan only systems you own or have explicit permission to test.",
            "=" * 72,
            "",
        ]
    )
    return header + format_text_report(report, palette=Palette(enabled=False), verbose=True) + "\n"


def format_json_report(report: ScanReport) -> str:
    """Serialize scan report into structured JSON."""
    payload = {
        "tool": APP_NAME,
        "version": VERSION,
        "github": GITHUB_URL,
        "instagram": INSTAGRAM_URL,
        "support": SUPPORT_URL,
        "started_at_utc": report.started_at,
        "targets": report.targets,
        "excluded_targets": report.excluded_targets,
        "ports_scanned_count": len(report.ports),
        "timeout_seconds": report.timeout,
        "concurrency": report.concurrency,
        "banner_grab": report.banner_grab,
        "rdns": report.rdns,
        "discover_used": report.discover_used,
        "interrupted": report.interrupted,
        "warnings": report.warnings,
        "hosts": [
            {
                "ip": host.ip,
                "hostname": host.hostname,
                "open_ports": [
                    {
                        "port": op.port,
                        "protocol": op.protocol,
                        "state": op.state,
                        "service": op.service,
                        "latency_ms": op.latency_ms,
                        "tls": op.tls or None,
                        "banner": op.banner or None,
                    }
                    for op in host.open_ports
                ],
            }
            for host in report.hosts_with_open_ports
        ],
        "unreachable_hosts": [
            {"ip": host.ip, "reason": host.unreachable_reason}
            for host in report.unreachable_hosts
        ],
        "no_response_hosts": [host.ip for host in report.no_response_hosts],
        "permission_errors": [
            {"ip": host.ip, "error": host.permission_error}
            for host in report.permission_error_hosts
        ],
        "summary": {
            "hosts_scanned": report.hosts_scanned,
            "hosts_with_open_ports": len(report.hosts_with_open_ports),
            "open_ports_found": report.total_open_ports,
            "unreachable_count": len(report.unreachable_hosts),
            "no_response_count": len(report.no_response_hosts),
            "permission_error_count": len(report.permission_error_hosts),
            "discovered_alive_count": report.discovered_alive_count,
            "skipped_offline_count": report.skipped_offline_count,
            "elapsed_seconds": round(report.elapsed_seconds, 3),
        },
    }
    return json.dumps(payload, indent=2) + "\n"


def format_csv_report(report: ScanReport) -> str:
    """Serialize open port findings to CSV."""
    buf = io.StringIO()
    fieldnames = [
        "ip",
        "hostname",
        "port",
        "protocol",
        "state",
        "service",
        "latency_ms",
        "tls",
        "banner",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for host in report.hosts_with_open_ports:
        for op in host.open_ports:
            writer.writerow(
                {
                    "ip": host.ip,
                    "hostname": host.hostname or "",
                    "port": op.port,
                    "protocol": op.protocol,
                    "state": op.state,
                    "service": op.service,
                    "latency_ms": f"{op.latency_ms:.2f}" if op.latency_ms is not None else "",
                    "tls": op.tls,
                    "banner": op.banner,
                }
            )
    return buf.getvalue()


def _md_escape(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def format_markdown_report(report: ScanReport) -> str:
    """Serialize scan findings into a clean Markdown report."""
    lines: list[str] = [
        f"# {APP_NAME} v{VERSION} Scan Report",
        "",
        f"> **Authorization Notice:** Scan only systems you own or have explicit permission to test.",
        "",
        "## Scan Metadata",
        "",
        f"- **Targets:** `{', '.join(report.targets)}`",
        f"- **Started (UTC):** {report.started_at}",
        f"- **Ports per host:** {len(report.ports)}",
        f"- **Timeout / Concurrency:** {report.timeout:.2f}s / {report.concurrency}",
        f"- **Hosts scanned:** {report.hosts_scanned}",
        f"- **Hosts with open ports:** {len(report.hosts_with_open_ports)}",
        f"- **Open ports found:** {report.total_open_ports}",
        f"- **Elapsed time:** {report.elapsed_seconds:.2f}s",
        "",
        "## Open TCP Ports by Host",
        "",
    ]

    hosts_with_open = report.hosts_with_open_ports
    if not hosts_with_open:
        lines.append("_No open TCP ports found._")
        lines.append("")
        return "\n".join(lines)

    for host in hosts_with_open:
        title = f"{host.ip} ({host.hostname})" if host.hostname else host.ip
        lines.append(f"### `{title}`")
        lines.append("")
        lines.append("| Port | State | Service | Latency | TLS | Banner |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for op in host.open_ports:
            lat = f"{op.latency_ms:.1f}ms" if op.latency_ms is not None else "-"
            lines.append(
                f"| `{op.port}/{op.protocol}` | {op.state} | `{_md_escape(op.service)}` "
                f"| {lat} | {_md_escape(op.tls or '-')} | {_md_escape(op.banner or '-')} |"
            )
        lines.append("")

    return "\n".join(lines)


def write_output_file(path: Path, content: str) -> None:
    """Write scan results to the requested output path safely."""
    with path.open("w", encoding="utf-8") as handle:
        handle.write(content)


class BannerArgumentParser(argparse.ArgumentParser):
    """ArgumentParser displaying clean errors and custom help output."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)

    def print_help(self, file: TextIO | None = None) -> None:
        out = file or sys.stdout
        pal = Palette(enabled=should_use_color("--no-color" in sys.argv, stream=out))
        print_banner(pal, stream=out)
        super().print_help(file=out)

    def error(self, message: str) -> None:
        raise InputError(message)


def build_parser() -> BannerArgumentParser:
    """Configure CLI arguments, defaults, and example commands."""
    examples = """Example Commands:
  # Scan curated common TCP ports on a single authorized host
  %(prog)s 192.168.1.10

  # Scan specific ports across an entire CIDR subnet with banner grabbing & rDNS
  %(prog)s 192.168.1.0/24 -p 22,80,443,3389 -b -R

  # Scan top 100 ports across an IP range while excluding specific hosts
  %(prog)s 192.168.1.1-192.168.1.100 --exclude 192.168.1.1,192.168.1.50 -p top100

  # Fast pre-discovery sweep before scanning 1-1024 on a subnet
  %(prog)s 192.168.1.0/24 --discover -p 1-1024 -T 0.5 -c 200

  # Load targets from a file and export CSV or Markdown reports
  %(prog)s -iL targets.txt -p web,admin -b --format csv -o results.csv
  %(prog)s -t 10.0.0.5 -p db --format md -o report.md

  # Save structured JSON results
  %(prog)s 192.168.1.0/28 -p 22,80,443 -b --format json -o scan.json

  # Scan all 65,535 TCP ports on an authorized local lab machine
  %(prog)s 127.0.0.1 -p all -T 0.3 -c 300
"""

    parser = BannerArgumentParser(
        prog="portmapper",
        description=(
            "PortMapper - Map open TCP ports across authorized IP addresses, "
            "CIDR ranges, and IP ranges."
        ),
        epilog=examples,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help=(
            "Target IP(s), CIDR range(s), or IP range(s) "
            "(e.g., 192.168.1.10 192.168.1.0/24 192.168.1.10-50)"
        ),
    )
    parser.add_argument(
        "-t",
        "--target",
        dest="flag_targets",
        action="append",
        default=[],
        metavar="TARGET",
        help="Target IP, CIDR, or IP range (repeatable or comma-separated)",
    )
    parser.add_argument(
        "-iL",
        "--input-list",
        dest="input_list",
        default=None,
        metavar="FILE",
        help="Read target IPs, CIDRs, or ranges from a file (# comments ignored)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="TARGETS",
        help="Exclude IP(s), CIDR(s), or IP range(s) (repeatable or comma-separated)",
    )
    parser.add_argument(
        "-p",
        "--ports",
        default=None,
        metavar="PORTS",
        help=(
            "Ports: single (80), list (22,80,443), range (1-1024), mixed, or presets "
            "'common' (default), 'top100', 'web', 'db', 'admin', 'all' (1-65535)"
        ),
    )
    parser.add_argument(
        "-T",
        "--timeout",
        default=str(DEFAULT_TIMEOUT),
        metavar="SECONDS",
        help=f"Socket connection timeout in seconds (default: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "-c",
        "--concurrency",
        default=str(DEFAULT_CONCURRENCY),
        metavar="WORKERS",
        help=f"Maximum concurrent socket workers (default: {DEFAULT_CONCURRENCY})",
    )
    parser.add_argument(
        "-b",
        "--banner",
        action="store_true",
        help="Grab service banners and TLS protocol/cipher info on open ports",
    )
    parser.add_argument(
        "-R",
        "--rdns",
        action="store_true",
        help="Perform reverse DNS lookup for hosts with open ports",
    )
    parser.add_argument(
        "--discover",
        action="store_true",
        help="Pre-sweep targets to detect live hosts before scanning requested ports",
    )
    parser.add_argument(
        "--ping-ports",
        default=DEFAULT_DISCOVER_PORTS,
        metavar="PORTS",
        help=f"Discovery probe ports used with --discover (default: {DEFAULT_DISCOVER_PORTS})",
    )
    parser.add_argument(
        "--shuffle",
        action="store_true",
        help="Randomize host and port probe order",
    )
    parser.add_argument(
        "--delay",
        default="0",
        metavar="SECONDS",
        help="Optional per-probe pacing delay in seconds (default: 0)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE",
        help="Optional output file path to save scan results",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "csv", "md"),
        default="text",
        help="Output file format when using -o/--output (default: text)",
    )
    parser.add_argument(
        "--allow-large",
        action="store_true",
        help=f"Allow scans larger than {MAX_DEFAULT_HOSTS:,} hosts",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show live open-port discoveries and unreachable host details",
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="Disable interactive live scan progress indicator",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal colors",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"{APP_NAME} {VERSION}",
    )
    return parser


def _install_sigterm_handler() -> None:
    """Convert SIGTERM into KeyboardInterrupt for graceful shutdown."""

    def _handle_sigterm(signum: int, frame: object) -> None:
        raise KeyboardInterrupt()

    try:
        signal.signal(signal.SIGTERM, _handle_sigterm)
    except (ValueError, OSError):
        pass


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for PortMapper."""
    _install_sigterm_handler()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    no_color_hint = "--no-color" in raw_argv
    pal = Palette(enabled=should_use_color(no_color_hint))

    parser = build_parser()

    try:
        args = parser.parse_args(raw_argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 0
    except InputError as exc:
        print_banner(pal)
        sys.stderr.write(f"{pal.red('[!] Error:')} {exc}\n")
        sys.stderr.write("Run 'portmapper --help' for usage and example commands.\n")
        return 2

    print_banner(pal)

    combined_targets = list(args.targets) + list(args.flag_targets)
    try:
        if args.input_list is not None:
            combined_targets.extend(load_targets_from_file(args.input_list))
        exclusions = parse_exclusions(args.exclude) if args.exclude else []
        networks, total_hosts = parse_targets(
            combined_targets, allow_large=args.allow_large, exclusions=exclusions
        )
        ports = parse_ports(args.ports)
        ping_ports = parse_ports(args.ping_ports) if args.discover else None
        timeout = parse_timeout(args.timeout)
        concurrency = parse_concurrency(args.concurrency)
        delay = parse_delay(args.delay)
        output_path = validate_output_path(args.output) if args.output is not None else None
    except InputError as exc:
        sys.stderr.write(f"{pal.red('[!] Input Error:')} {exc}\n")
        sys.stderr.write("Run 'portmapper --help' for usage and example commands.\n")
        return 2
    except PermissionError as exc:
        sys.stderr.write(f"{pal.red('[!] Permission Error:')} {exc}\n")
        return 1
    except OSError as exc:
        sys.stderr.write(f"{pal.red('[!] File Error:')} {exc}\n")
        return 1

    target_labels = [str(net) for net in networks]
    features_note = []
    if args.discover:
        features_note.append("discover=on")
    if args.banner:
        features_note.append("banner=on")
    if args.rdns:
        features_note.append("rdns=on")
    if args.shuffle:
        features_note.append("shuffle=on")
    if delay > 0:
        features_note.append(f"delay={delay:.2f}s")
    extra_str = f", {', '.join(features_note)}" if features_note else ""

    sys.stdout.write(
        f"{pal.cyan('[*]')} Starting TCP scan across {total_hosts} host(s) "
        f"({len(ports)} port(s)/host, timeout={timeout:.2f}s, "
        f"concurrency={concurrency}{extra_str})...\n\n"
    )
    sys.stdout.flush()

    report = scan_targets(
        networks=networks,
        target_labels=target_labels,
        ports=ports,
        timeout=timeout,
        concurrency=concurrency,
        total_hosts=total_hosts,
        verbose=args.verbose,
        palette=pal,
        status_stream=sys.stderr,
        exclusions=exclusions,
        grab_banner=args.banner,
        rdns=args.rdns,
        shuffle=args.shuffle,
        delay=delay,
        discover=args.discover,
        ping_ports=ping_ports,
        show_progress=not args.no_progress,
    )

    try:
        sys.stdout.write(
            format_text_report(report, palette=pal, verbose=args.verbose) + "\n"
        )
        sys.stdout.flush()
    except BrokenPipeError:
        return 0

    if output_path is not None:
        if args.format == "json":
            content = format_json_report(report)
        elif args.format == "csv":
            content = format_csv_report(report)
        elif args.format == "md":
            content = format_markdown_report(report)
        else:
            content = format_file_text_report(report)

        try:
            write_output_file(output_path, content)
            sys.stdout.write(
                f"{pal.green('[+]')} Results saved to {output_path} ({args.format})\n"
            )
        except PermissionError as exc:
            sys.stderr.write(
                f"{pal.red('[!] Permission Error:')} Cannot write to '{output_path}': "
                f"{exc.strerror or exc}\n"
            )
            return 1
        except OSError as exc:
            sys.stderr.write(
                f"{pal.red('[!] File Error:')} Failed to write '{output_path}': "
                f"{exc.strerror or exc}\n"
            )
            return 1

    if report.interrupted:
        return 130
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.stderr.write("\n[!] Scan interrupted by user.\n")
        sys.exit(130)
