#!/usr/bin/env python3
"""
PortMapper - Authorized TCP Port Mapping CLI Tool for Kali Linux.

Maps open TCP ports across authorized IP addresses and CIDR ranges using
Python standard-library sockets, configurable timeouts, and bounded concurrency.
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import errno
import html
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
import tempfile
import threading
import time
from typing import Any, Iterable, Iterator, TextIO, Union

try:
    import resource
except ImportError:  # pragma: no cover - non-POSIX fallback
    resource = None  # type: ignore[assignment]


APP_NAME = "PortMapper"
VERSION = "2.0.0"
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
MAX_HTTP_BYTES = 8192
MAX_RETRIES = 10

ENGINES = ("threads", "asyncio")
OUTPUT_FORMATS = ("text", "json", "csv", "md", "html")

PROFILES: dict[str, dict[str, float | int]] = {
    "stealth": {"timeout": 2.0, "concurrency": 25, "delay": 0.2, "jitter": 0.3},
    "balanced": {"timeout": 1.0, "concurrency": 100, "delay": 0.0, "jitter": 0.0},
    "aggressive": {"timeout": 0.5, "concurrency": 500, "delay": 0.0, "jitter": 0.0},
    "insane": {"timeout": 0.25, "concurrency": 2000, "delay": 0.0, "jitter": 0.0},
}

CONFIG_FLAGS: dict[str, str] = {
    "targets": "--target",
    "input_list": "--input-list",
    "exclude": "--exclude",
    "diff": "--diff",
    "ports": "--ports",
    "exclude_ports": "--exclude-ports",
    "timeout": "--timeout",
    "concurrency": "--concurrency",
    "engine": "--engine",
    "rate": "--rate",
    "jitter": "--jitter",
    "retries": "--retries",
    "profile": "--profile",
    "delay": "--delay",
    "ping_ports": "--ping-ports",
    "format": "--format",
    "output": "--output",
    "banner": "--banner",
    "rdns": "--rdns",
    "discover": "--discover",
    "shuffle": "--shuffle",
    "service_detect": "--service-detect",
    "tls_cert": "--tls-cert",
    "verbose": "--verbose",
    "no_progress": "--no-progress",
    "no_color": "--no-color",
    "allow_large": "--allow-large",
    "fail_on_open": "--fail-on-open",
    "ipv4": "--ipv4",
    "ipv6": "--ipv6",
}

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
HTTPS_PORTS = {443, 2376, 5986, 8443}
TLS_PORTS = {443, 465, 636, 990, 993, 995, 2376, 5986, 8443}
HTTP_DETECT_PORTS = HTTP_PORTS | HTTPS_PORTS | {2375, 9200}
REDIS_PORT = 6379
MEMCACHED_PORT = 11211
MYSQL_PORT = 3306
VNC_PORT = 5900

HTTP_STATUS_RE = re.compile(r"^HTTP/\d(?:\.\d)?\s+(\d{3})", re.IGNORECASE)
HTTP_SERVER_RE = re.compile(r"^server:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
HTTP_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
SSH_BANNER_RE = re.compile(r"^SSH-[\d.]+-(?P<software>[A-Za-z0-9_.+-]+)")
SERVER_PRODUCT_RE = re.compile(r"^(?P<product>[A-Za-z][A-Za-z0-9._+-]*)(?:/(?P<version>[^\s;]+))?")
REDIS_VERSION_RE = re.compile(r"^redis_version:(?P<version>\S+)", re.MULTILINE)
MEMCACHED_VERSION_RE = re.compile(r"^VERSION\s+(?P<version>\S+)", re.IGNORECASE)
VNC_VERSION_RE = re.compile(r"^RFB\s+(?P<version>\S+)", re.IGNORECASE)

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

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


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


@dataclass(frozen=True)
class DomainTarget:
    """A hostname resolved to one or more concrete IP addresses."""

    name: str
    addresses: tuple[IPAddress, ...]

    @property
    def num_addresses(self) -> int:
        return len(self.addresses)

    def hosts(self) -> Iterator[IPAddress]:
        yield from self.addresses

    def contains(self, addr: IPAddress) -> bool:
        return addr in self.addresses

    def __str__(self) -> str:
        return self.name


TargetBlock = Union[IPNetwork, IPRange, DomainTarget]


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
class TLSCertInfo:
    """Certificate metadata captured during a best-effort TLS handshake."""

    subject: str = ""
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    days_left: int | None = None
    sans: tuple[str, ...] = ()
    self_signed: bool = False


@dataclass
class ServiceDetails:
    """Banner, TLS, and active service-detection metadata for one open port."""

    banner: str = ""
    tls: str = ""
    product: str = ""
    version: str = ""
    http_status: int | None = None
    http_title: str = ""
    cert: TLSCertInfo | None = None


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
    product: str = ""
    version: str = ""
    http_status: int | None = None
    http_title: str = ""
    cert: TLSCertInfo | None = None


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
    product: str = ""
    version: str = ""
    http_status: int | None = None
    http_title: str = ""
    cert: TLSCertInfo | None = None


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
    excluded_ports: list[int] = field(default_factory=list)
    engine: str = "threads"
    rate: float = 0.0
    service_detect: bool = False
    tls_cert: bool = False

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
    """Return scannable host count for a network, IP range, or domain in O(1)."""
    if isinstance(block, IPRange):
        return block.num_addresses
    if isinstance(block, DomainTarget):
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


_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _is_valid_hostname(token: str) -> bool:
    """Return True for a resolvable-looking DNS name (localhost is special-cased)."""
    name = token.rstrip(".")
    if name.lower() == "localhost":
        return True
    if not name or len(name) > 253 or "." not in name:
        return False
    labels = name.split(".")
    if any(not label for label in labels):
        return False
    return all(_HOSTNAME_LABEL_RE.match(label) for label in labels)


def _resolve_domain_target(token: str, family: int = socket.AF_UNSPEC) -> DomainTarget:
    """Resolve a hostname to a stable, de-duplicated list of IP addresses."""
    try:
        infos = socket.getaddrinfo(token, None, family, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise InputError(
            f"Could not resolve target hostname {token!r}: {exc.strerror or exc}"
        ) from exc
    except OSError as exc:
        raise InputError(f"Could not resolve target hostname {token!r}: {exc}") from exc

    addresses: list[IPAddress] = []
    seen: set[tuple[int, int]] = set()
    for _family, _type, _proto, _canon, sockaddr in infos:
        addr = ipaddress.ip_address(sockaddr[0])
        key = (addr.version, int(addr))
        if key in seen:
            continue
        seen.add(key)
        addresses.append(addr)

    if not addresses:
        raise InputError(
            f"Target hostname {token!r} did not resolve to any usable IP addresses."
        )
    addresses.sort(key=lambda item: (item.version, int(item)))
    return DomainTarget(name=token, addresses=tuple(addresses))


def _parse_ip_range(parts: list[str], token: str) -> IPRange:
    """Parse a validated START-END IPv4/IPv6 range, including IPv4 shorthand."""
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


def _parse_single_target_token(token: str, family: int = socket.AF_UNSPEC) -> TargetBlock:
    """Parse an IP, CIDR range, inclusive dash range, or DNS hostname."""
    if "%" in token:
        raise InputError(
            f"Invalid target {token!r}: scoped interface suffixes are not supported."
        )

    if "-" in token:
        # A dash may belong to either an IP range or a hostname. Only treat it
        # as a range when the left side parses as an IP address.
        parts = token.split("-")
        try:
            ipaddress.ip_address(parts[0].strip())
        except ValueError:
            pass
        else:
            block = _parse_ip_range(parts, token)
            if family != socket.AF_UNSPEC and block.version != (
                4 if family == socket.AF_INET else 6
            ):
                raise InputError(
                    f"Target {token!r} does not match the requested IP family."
                )
            return block

    try:
        network = ipaddress.ip_network(token, strict=False)
    except ValueError:
        network = None
    if network is not None:
        if family != socket.AF_UNSPEC and network.version != (
            4 if family == socket.AF_INET else 6
        ):
            raise InputError(
                f"Target {token!r} does not match the requested IP family."
            )
        return network

    if _is_valid_hostname(token):
        return _resolve_domain_target(token, family=family)

    raise InputError(
        f"Invalid target {token!r}: expected an IP address, CIDR range, IP range, "
        f"or hostname (e.g., 192.168.1.10, 192.168.1.0/24, "
        f"192.168.1.10-50, or example.com)."
    )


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
    if isinstance(block, (IPRange, DomainTarget)):
        return block.contains(addr)
    return addr.version == block.version and addr in block


def parse_exclusions(
    raw_excludes: list[str], family: int = socket.AF_UNSPEC
) -> list[TargetBlock]:
    """Parse excluded IP addresses, CIDR blocks, IP ranges, or hostnames."""
    blocks: list[TargetBlock] = []
    for raw in raw_excludes:
        parts = [part.strip() for part in raw.split(",")]
        if any(part == "" for part in parts):
            raise InputError(
                f"Invalid exclusion specification {raw!r}: empty entry."
            )
        for token in parts:
            blocks.append(_parse_single_target_token(token, family=family))
    return blocks


def parse_targets(
    raw_targets: list[str],
    allow_large: bool = False,
    exclusions: list[TargetBlock] | None = None,
    family: int = socket.AF_UNSPEC,
) -> tuple[list[TargetBlock], int]:
    """Validate and parse targets: IPs, CIDR ranges, IP ranges, or hostnames."""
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
            "hostname, or -iL target file (e.g., 192.168.1.10, example.com, "
            "or 192.168.1.0/24)."
        )

    blocks: list[TargetBlock] = []
    seen_blocks: set[str] = set()
    raw_host_count = 0

    for token in tokens:
        block = _parse_single_target_token(token, family=family)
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


def parse_rate(raw_rate: str) -> float:
    """Parse an optional global probes-per-second limit (0 disables limiting)."""
    try:
        rate = float(raw_rate)
    except ValueError as exc:
        raise InputError(
            f"Invalid rate {raw_rate!r}: expected a non-negative number."
        ) from exc
    if math.isnan(rate) or math.isinf(rate) or rate < 0:
        raise InputError(
            f"Invalid rate {raw_rate!r}: must be a finite number >= 0."
        )
    return rate


def parse_jitter(raw_jitter: str) -> float:
    """Parse a pacing jitter fraction between 0.0 and 1.0."""
    try:
        jitter = float(raw_jitter)
    except ValueError as exc:
        raise InputError(
            f"Invalid jitter {raw_jitter!r}: expected a number between 0 and 1."
        ) from exc
    if math.isnan(jitter) or math.isinf(jitter) or not (0.0 <= jitter <= 1.0):
        raise InputError(
            f"Invalid jitter {raw_jitter!r}: must be between 0.0 and 1.0."
        )
    return jitter


def parse_retries(raw_retries: str) -> int:
    """Parse the number of retries for filtered probes."""
    try:
        retries = int(raw_retries)
    except ValueError as exc:
        raise InputError(
            f"Invalid retries {raw_retries!r}: expected an integer between 0 and {MAX_RETRIES}."
        ) from exc
    if retries < 0 or retries > MAX_RETRIES:
        raise InputError(
            f"Invalid retries {retries}: must be between 0 and {MAX_RETRIES}."
        )
    return retries


def parse_exclude_ports(raw_ports: str | None) -> list[int]:
    """Parse an optional comma-separated port exclusion list."""
    if raw_ports is None:
        return []
    cleaned = raw_ports.strip()
    if not cleaned:
        return []
    return parse_ports(cleaned)


def apply_port_exclusions(ports: list[int], excluded: Iterable[int]) -> list[int]:
    """Remove excluded ports and reject a selection that becomes empty."""
    excluded_set = set(excluded)
    filtered = [port for port in ports if port not in excluded_set]
    if not filtered:
        raise InputError("All requested ports were excluded by --exclude-ports.")
    return filtered


def parse_formats(raw_format: str | None) -> list[str]:
    """Parse one or more comma-separated output formats."""
    if raw_format is None:
        return ["text"]
    parts = [part.strip().lower() for part in raw_format.split(",")]
    if any(part == "" for part in parts):
        raise InputError(
            f"Invalid format specification {raw_format!r}: empty format entry."
        )
    formats: list[str] = []
    for part in parts:
        if part not in OUTPUT_FORMATS:
            valid = ", ".join(OUTPUT_FORMATS)
            raise InputError(
                f"Invalid format {part!r}: choose from {valid} (comma-separated combinations allowed)."
            )
        if part not in formats:
            formats.append(part)
    return formats


def resolve_output_paths(output_base: str, formats: list[str]) -> dict[str, Path]:
    """Resolve output filenames for one or more formats."""
    stripped = output_base.strip()
    if not stripped:
        raise InputError("Output file path cannot be empty.")
    base = Path(stripped)
    if len(formats) == 1:
        return {formats[0]: base}
    known_suffixes = {".txt", ".json", ".csv", ".md", ".html"}
    stem = base.with_suffix("") if base.suffix.lower() in known_suffixes else base
    resolved: dict[str, Path] = {}
    for fmt in formats:
        extension = ".txt" if fmt == "text" else f".{fmt}"
        resolved[fmt] = Path(str(stem) + extension)
    return resolved


def load_config_file(raw_path: str) -> dict[str, Any]:
    """Load a JSON config file whose keys mirror long CLI option names."""
    stripped = raw_path.strip()
    if not stripped:
        raise InputError("Config file path cannot be empty.")
    path = Path(stripped)
    if not path.exists():
        raise InputError(f"Config file does not exist: '{path}'.")
    if path.is_dir():
        raise InputError(f"Config path '{path}' is a directory, not a file.")
    try:
        content = path.read_text(encoding="utf-8")
    except PermissionError as exc:
        raise PermissionError(
            f"Permission denied: cannot read config file '{path}'."
        ) from exc
    except OSError as exc:
        raise InputError(f"Cannot read config file '{path}': {exc.strerror or exc}") from exc

    try:
        payload = json.loads(content)
    except json.JSONDecodeError as exc:
        raise InputError(
            f"Invalid JSON in config file '{path}': line {exc.lineno}, column {exc.colno}."
        ) from exc
    if not isinstance(payload, dict):
        raise InputError(f"Config file '{path}' must contain a JSON object.")

    unknown = sorted(str(key) for key in payload.keys() if key not in CONFIG_FLAGS)
    if unknown:
        raise InputError(
            f"Unknown config key(s): {', '.join(unknown)}. "
            f"Supported keys: {', '.join(sorted(CONFIG_FLAGS))}."
        )
    return payload


def config_to_argv(config: dict[str, Any]) -> list[str]:
    """Convert config values into CLI arguments placed before user arguments."""
    argv: list[str] = []
    for key, value in config.items():
        flag = CONFIG_FLAGS[key]
        if isinstance(value, bool):
            if value:
                argv.append(flag)
            continue
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            value = ",".join(str(item) for item in value)
        if isinstance(value, (dict, list, tuple)) or not isinstance(
            value, (str, int, float)
        ):
            raise InputError(f"Invalid config value for {key!r}: expected a scalar.")
        argv.extend([flag, str(value)])
    return argv


def cli_option_present(argv: list[str], *flags: str) -> bool:
    """Check whether any of the given option spellings appears in argv."""
    for token in argv:
        for flag in flags:
            if token == flag or token.startswith(flag + "="):
                return True
    return False


def apply_profile(args: argparse.Namespace, effective_argv: list[str]) -> None:
    """Apply a speed profile to values the user did not set explicitly."""
    if not args.profile:
        return
    profile = PROFILES[args.profile]
    if not cli_option_present(effective_argv, "-T", "--timeout"):
        args.timeout = str(profile["timeout"])
    if not cli_option_present(effective_argv, "-c", "--concurrency"):
        args.concurrency = str(profile["concurrency"])
    if not cli_option_present(effective_argv, "--delay"):
        args.delay = str(profile["delay"])
    if not cli_option_present(effective_argv, "--jitter"):
        args.jitter = str(profile["jitter"])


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
    # getservbyport uses shared C-library state on some platforms, so the
    # lookup itself must stay inside the lock. It reads a local database and
    # is fast; the cache prevents repeated lookups.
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
    """Resolve reverse DNS PTR hostname with cache locking around the cache only."""
    with _RDNS_LOCK:
        if ip_str in _RDNS_CACHE:
            return _RDNS_CACHE[ip_str]
    try:
        hostname, _, _ = socket.gethostbyaddr(ip_str)
        result = hostname if hostname and hostname != ip_str else None
    except (socket.herror, socket.gaierror, OSError):
        result = None
    with _RDNS_LOCK:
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


def _safe_recv(sock: socket.socket, limit: int, timeout: float) -> bytes:
    """Receive up to limit bytes, treating timeouts and TLS short reads as empty."""
    try:
        sock.settimeout(timeout)
        return sock.recv(limit)
    except (TimeoutError, socket.timeout, ssl.SSLWantReadError, OSError):
        return b""


def _http_probe(sock: socket.socket, ip_str: str, method: str, timeout: float, limit: int) -> bytes:
    """Send a minimal HTTP request and read a bounded response body."""
    request = (
        f"{method} / HTTP/1.0\r\nHost: {ip_str}\r\n"
        f"User-Agent: {APP_NAME}/{VERSION}\r\nConnection: close\r\n\r\n"
    ).encode("ascii")
    try:
        sock.settimeout(timeout)
        sock.sendall(request)
    except (TimeoutError, socket.timeout, ssl.SSLWantReadError, OSError):
        return b""

    chunks: list[bytes] = []
    received = 0
    while received < limit:
        chunk = _safe_recv(sock, min(4096, limit - received), timeout)
        if not chunk:
            break
        chunks.append(chunk)
        received += len(chunk)
        if method == "HEAD":
            break
    return b"".join(chunks)


def _server_product(server_header: str) -> tuple[str, str]:
    """Split a Server header into a product and version."""
    match = SERVER_PRODUCT_RE.match(server_header.strip())
    if not match:
        return "", ""
    return match.group("product") or "", match.group("version") or ""


def _http_summary(raw: bytes, details: ServiceDetails) -> None:
    """Populate HTTP status, server product/version, and page title."""
    text = raw.decode("latin-1", errors="replace")
    status_match = HTTP_STATUS_RE.match(text.lstrip())
    if status_match:
        details.http_status = int(status_match.group(1))
    server_match = HTTP_SERVER_RE.search(text)
    if server_match:
        details.product, details.version = _server_product(server_match.group(1))
    title_match = HTTP_TITLE_RE.search(text)
    if title_match:
        title = ANSI_ESCAPE_RE.sub("", title_match.group(1))
        title = re.sub(r"<[^>]+>", " ", title)
        title = " ".join(html.unescape(title).split())
        if len(title) > 120:
            title = title[:117].rstrip() + "..."
        details.http_title = title


def _split_software_banner(text: str) -> tuple[str, str]:
    """Extract a product/version pair from common service banners."""
    ssh_match = SSH_BANNER_RE.match(text.strip())
    if ssh_match:
        software = ssh_match.group("software")
        product, _, version = software.partition("_")
        return product, version
    known = (
        ("vsftpd", "vsFTPd"),
        ("proftpd", "ProFTPD"),
        ("pure-ftpd", "Pure-FTPd"),
        ("filezilla", "FileZilla"),
        ("serv-u", "Serv-U"),
        ("postfix", "Postfix"),
        ("exim", "Exim"),
        ("sendmail", "Sendmail"),
    )
    lowered = text.lower()
    for needle, product in known:
        index = lowered.find(needle)
        if index < 0:
            continue
        tail = re.search(r"(\d+(?:\.\d+)+[A-Za-z0-9._-]*)", text[index:])
        return product, tail.group(1) if tail else ""
    return "", ""


def _cert_name(name_tuple: object) -> str:
    """Flatten an ssl certificate subject/issuer tuple into a readable string."""
    if not isinstance(name_tuple, (tuple, list)):
        return ""
    parts: list[str] = []
    for rdn in name_tuple:
        if not isinstance(rdn, (tuple, list)):
            continue
        for item in rdn:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                continue
            key, value = item
            if key in ("commonName", "organizationName") and value not in parts:
                parts.append(str(value))
    return ", ".join(parts)


def decode_peer_certificate(der: bytes) -> TLSCertInfo | None:
    """Best-effort certificate decoding using CPython's stdlib helper."""
    if not der:
        return None
    temp_path = ""
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile(
            "w", suffix=".pem", delete=False, encoding="ascii"
        ) as handle:
            handle.write(pem)
            temp_path = handle.name
        decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
        if decoder is None:
            return None
        data = decoder(temp_path)
    except Exception:
        return None
    finally:
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                pass

    if not isinstance(data, dict):
        return None
    subject = _cert_name(data.get("subject"))
    issuer = _cert_name(data.get("issuer"))
    not_before = str(data.get("notBefore", ""))
    not_after = str(data.get("notAfter", ""))
    days_left: int | None = None
    try:
        expiry = datetime.fromtimestamp(
            ssl.cert_time_to_seconds(not_after), timezone.utc
        )
        days_left = (expiry - datetime.now(timezone.utc)).days
    except (ValueError, TypeError, OSError):
        days_left = None
    sans: list[str] = []
    alt_names = data.get("subjectAltName", ())
    if isinstance(alt_names, (tuple, list)):
        for entry in alt_names:
            if isinstance(entry, (tuple, list)) and len(entry) == 2:
                sans.append(str(entry[1]))
    return TLSCertInfo(
        subject=subject,
        issuer=issuer,
        not_before=not_before,
        not_after=not_after,
        days_left=days_left,
        sans=tuple(sans),
        self_signed=bool(subject) and subject == issuer,
    )


def _grab_open_socket_info(
    sock: socket.socket,
    ip_str: str,
    port: int,
    timeout: float,
) -> tuple[str, str]:
    """Read optional banner and TLS handshake metadata from a connected socket."""
    details = _inspect_open_socket(sock, ip_str, port, timeout)
    return details.banner, details.tls


def _inspect_open_socket(
    sock: socket.socket,
    ip_str: str,
    port: int,
    timeout: float,
    service_detect: bool = False,
    tls_cert: bool = False,
) -> ServiceDetails:
    """Collect banner, TLS, and optional service/version fingerprint data."""
    details = ServiceDetails()
    read_timeout = min(max(timeout, 0.2), 1.0)
    http_method = "GET" if service_detect else "HEAD"

    if port in TLS_PORTS:
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock.settimeout(min(max(timeout, 0.5), 1.5))
            with ctx.wrap_socket(sock, server_hostname=ip_str) as ssock:
                proto = ssock.version() or "TLS"
                cipher = ssock.cipher()
                details.tls = f"{proto} ({cipher[0]})" if cipher else proto
                if tls_cert:
                    try:
                        details.cert = decode_peer_certificate(
                            ssock.getpeercert(binary_form=True)
                        )
                    except (ssl.SSLError, ValueError, OSError):
                        details.cert = None
                if port in HTTPS_PORTS:
                    raw = _http_probe(
                        ssock, ip_str, http_method, read_timeout, MAX_HTTP_BYTES
                    )
                    details.banner = sanitize_banner(raw[:MAX_BANNER_BYTES])
                    if service_detect:
                        _http_summary(raw, details)
                elif service_detect:
                    raw = _safe_recv(ssock, MAX_BANNER_BYTES, min(read_timeout, 0.4))
                    details.banner = sanitize_banner(raw)
                    details.product, details.version = _split_software_banner(
                        details.banner
                    )
            return details
        except (ssl.SSLError, TimeoutError, socket.timeout, OSError):
            return details

    if service_detect and port == REDIS_PORT:
        try:
            sock.settimeout(read_timeout)
            sock.sendall(b"PING\r\n")
            raw = _safe_recv(sock, MAX_BANNER_BYTES, read_timeout)
            details.banner = sanitize_banner(raw)
            if b"PONG" in raw.upper():
                details.product = "Redis"
                sock.sendall(b"INFO server\r\n")
                info = _safe_recv(sock, MAX_HTTP_BYTES, read_timeout)
                match = REDIS_VERSION_RE.search(
                    info.decode("utf-8", errors="replace")
                )
                if match:
                    details.version = match.group("version")
        except (TimeoutError, socket.timeout, OSError):
            pass
        return details

    if service_detect and port == MEMCACHED_PORT:
        try:
            sock.settimeout(read_timeout)
            sock.sendall(b"version\r\n")
            raw = _safe_recv(sock, MAX_BANNER_BYTES, read_timeout)
            details.banner = sanitize_banner(raw)
            match = MEMCACHED_VERSION_RE.search(
                raw.decode("utf-8", errors="replace")
            )
            if match:
                details.product = "Memcached"
                details.version = match.group("version")
        except (TimeoutError, socket.timeout, OSError):
            pass
        return details

    if service_detect and port == MYSQL_PORT:
        raw = _safe_recv(sock, MAX_BANNER_BYTES, min(read_timeout, 0.6))
        details.banner = sanitize_banner(raw)
        if len(raw) >= 6:
            end = raw.find(b"\x00", 5)
            if end > 5:
                server_version = raw[5:end].decode("latin-1", errors="replace")
                details.version = server_version
                details.product = (
                    "MariaDB" if "mariadb" in server_version.lower() else "MySQL"
                )
                details.banner = sanitize_banner(
                    f"{details.product} {server_version}".encode("utf-8")
                )
        return details

    if port in HTTP_DETECT_PORTS:
        raw = _http_probe(sock, ip_str, http_method, read_timeout, MAX_HTTP_BYTES)
        details.banner = sanitize_banner(raw[:MAX_BANNER_BYTES])
        if service_detect:
            _http_summary(raw, details)
        return details

    raw = _safe_recv(sock, MAX_BANNER_BYTES, min(read_timeout, 0.45))
    details.banner = sanitize_banner(raw)
    if service_detect:
        if port == VNC_PORT:
            match = VNC_VERSION_RE.search(details.banner)
            if match:
                details.product = "VNC"
                details.version = match.group("version")
        elif raw.lstrip().upper().startswith(b"HTTP/"):
            _http_summary(raw, details)
        else:
            details.product, details.version = _split_software_banner(details.banner)
            if not details.product and not details.banner:
                # Unknown ports may still speak HTTP; send one safe GET probe
                # and only trust the response when it looks like HTTP.
                fallback = _http_probe(
                    sock, ip_str, "GET", read_timeout, MAX_HTTP_BYTES
                )
                if fallback.lstrip().upper().startswith(b"HTTP/"):
                    details.banner = sanitize_banner(fallback[:MAX_BANNER_BYTES])
                    _http_summary(fallback, details)
    return details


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
    *,
    service_detect: bool = False,
    tls_cert: bool = False,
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
            details = ServiceDetails()
            if grab_banner or service_detect or tls_cert:
                details = _inspect_open_socket(
                    sock,
                    ip_str,
                    port,
                    timeout,
                    service_detect=service_detect,
                    tls_cert=tls_cert,
                )
            return ProbeResult(
                ip=ip_str,
                port=port,
                status="open",
                service=resolve_service_name(port),
                latency_ms=latency_ms,
                banner=details.banner,
                tls=details.tls,
                product=details.product,
                version=details.version,
                http_status=details.http_status,
                http_title=details.http_title,
                cert=details.cert,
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


class RateLimiter:
    """Thread-safe global pacing limiter for probe starts."""

    def __init__(self, rate: float, jitter: float = 0.0) -> None:
        self.rate = rate
        self.jitter = jitter
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self._next_slot = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, stop_event: threading.Event) -> bool:
        if self.interval <= 0:
            return True
        with self._lock:
            now = time.monotonic()
            scheduled = max(now, self._next_slot)
            self._next_slot = scheduled + self.interval
        wait = scheduled - now
        if wait > 0:
            if self.jitter > 0:
                wait *= random.uniform(1.0 - self.jitter, 1.0 + self.jitter)
            if stop_event.wait(max(0.0, wait)):
                return False
        return True


class AsyncRateLimiter:
    """Event-loop pacing limiter mirroring RateLimiter."""

    def __init__(self, rate: float, jitter: float = 0.0) -> None:
        self.rate = rate
        self.jitter = jitter
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self._next_slot = time.monotonic()

    async def acquire(self) -> None:
        if self.interval <= 0:
            return
        now = time.monotonic()
        scheduled = max(now, self._next_slot)
        self._next_slot = scheduled + self.interval
        wait = scheduled - now
        if wait > 0:
            if self.jitter > 0:
                wait *= random.uniform(1.0 - self.jitter, 1.0 + self.jitter)
            await asyncio.sleep(max(0.0, wait))


def jittered_delay(delay: float, jitter: float) -> float:
    """Return a randomized per-probe delay within the requested jitter band."""
    if delay <= 0:
        return 0.0
    if jitter <= 0:
        return delay
    return max(0.0, delay * random.uniform(1.0 - jitter, 1.0 + jitter))


def _probe_with_retries(
    ip_str: str,
    port: int,
    family: int,
    timeout: float,
    stop_event: threading.Event,
    grab_banner: bool,
    retries: int,
    service_detect: bool,
    tls_cert: bool,
) -> ProbeResult:
    """Probe once, then retry filtered results with exponential backoff."""
    attempt = 0
    while True:
        kwargs: dict[str, Any] = {"grab_banner": grab_banner}
        if service_detect:
            kwargs["service_detect"] = True
        if tls_cert:
            kwargs["tls_cert"] = True
        result = probe_tcp_port(ip_str, port, family, timeout, stop_event, **kwargs)
        if result.status != "filtered" or attempt >= retries:
            return result
        if stop_event.wait(min(0.1 * (2**attempt), 1.0)):
            return ProbeResult(ip=ip_str, port=port, status="aborted")
        attempt += 1


async def probe_tcp_port_async(
    ip_str: str,
    port: int,
    family: int,
    timeout: float,
    stop_event: threading.Event,
    grab_banner: bool = False,
    *,
    service_detect: bool = False,
    tls_cert: bool = False,
) -> ProbeResult:
    """Asynchronously connect to one TCP port, using sync inspection for details."""
    if stop_event.is_set():
        return ProbeResult(ip=ip_str, port=port, status="aborted")

    t0 = time.monotonic()
    writer: asyncio.StreamWriter | None = None
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip_str, port, family=family),
            timeout=timeout,
        )
        latency_ms = round(max(0.0, (time.monotonic() - t0) * 1000.0), 2)
    except (TimeoutError, asyncio.TimeoutError):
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
                ip=ip_str, port=port, status="permission_error", detail=msg
            )
        if err_no in UNREACHABLE_ERRNOS:
            return ProbeResult(
                ip=ip_str, port=port, status="unreachable", detail=msg
            )
        if err_no in FD_LIMIT_ERRNOS:
            return ProbeResult(ip=ip_str, port=port, status="fd_limit", detail=msg)
        if err_no == errno.ETIMEDOUT:
            return ProbeResult(ip=ip_str, port=port, status="filtered")
        if err_no == errno.ECONNREFUSED:
            return ProbeResult(ip=ip_str, port=port, status="closed")
        return ProbeResult(ip=ip_str, port=port, status="error", detail=msg)
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ssl.SSLError):
                pass

    if not (grab_banner or service_detect or tls_cert):
        return ProbeResult(
            ip=ip_str,
            port=port,
            status="open",
            service=resolve_service_name(port),
            latency_ms=latency_ms,
        )

    def _inspect_sync() -> ProbeResult:
        return _probe_with_retries(
            ip_str,
            port,
            family,
            timeout,
            stop_event,
            grab_banner,
            0,
            service_detect,
            tls_cert,
        )

    try:
        detailed = await asyncio.to_thread(_inspect_sync)
    except Exception as exc:  # pragma: no cover - defensive isolation
        return ProbeResult(
            ip=ip_str,
            port=port,
            status="error",
            detail=f"Service inspection failed: {exc}",
        )
    if detailed.status == "open":
        detailed.latency_ms = latency_ms
    return detailed


class ScanProgress:
    """Collect probe results, counters, warnings, and live progress output."""

    def __init__(
        self,
        total_expected_probes: int,
        palette: Palette,
        stream: TextIO,
        show_progress: bool,
        verbose: bool,
        start_monotonic: float,
    ) -> None:
        self.hosts: dict[str, HostScanResult] = {}
        self.closed_count = 0
        self.filtered_count = 0
        self.total_expected_probes = total_expected_probes
        self.completed_probes = 0
        self.open_counter = 0
        self.warnings: list[str] = []
        self.unreachable_ips: set[str] = set()
        self._unreachable_lock = threading.Lock()
        self._fd_warning_recorded = False
        self.palette = palette
        self.stream = stream
        self.verbose = verbose
        self.start_monotonic = start_monotonic
        self.last_progress_ts = 0.0
        try:
            self.tty_progress = show_progress and not verbose and bool(stream.isatty())
        except Exception:
            self.tty_progress = False

    def ensure_host(self, ip_str: str) -> HostScanResult:
        entry = self.hosts.get(ip_str)
        if entry is None:
            entry = HostScanResult(ip=ip_str)
            self.hosts[ip_str] = entry
        return entry

    def is_unreachable(self, ip_str: str) -> bool:
        with self._unreachable_lock:
            return ip_str in self.unreachable_ips

    def mark_unreachable(self, ip_str: str) -> None:
        with self._unreachable_lock:
            self.unreachable_ips.add(ip_str)

    def _verbose_open(self, res: ProbeResult) -> None:
        extras: list[str] = []
        if res.latency_ms is not None:
            extras.append(f"{res.latency_ms:.1f}ms")
        if res.product:
            extras.append(f"{res.product} {res.version}".strip())
        if res.http_status is not None:
            extras.append(f"HTTP {res.http_status}")
        if res.http_title:
            extras.append(res.http_title)
        if res.tls:
            extras.append(res.tls)
        if res.cert is not None and res.cert.days_left is not None:
            extras.append(f"cert expires in {res.cert.days_left}d")
        if res.banner:
            extras.append(res.banner)
        suffix = f" [{' | '.join(extras)}]" if extras else ""
        self.stream.write(
            f"  {self.palette.green('[+]')} {res.ip}:{res.port}/tcp open "
            f"({res.service}){suffix}\n"
        )
        self.stream.flush()

    def handle(self, res: ProbeResult) -> None:
        self.completed_probes += 1
        host_entry = self.ensure_host(res.ip)

        if res.status == "open":
            self.open_counter += 1
            host_entry.open_ports.append(
                OpenPort(
                    port=res.port,
                    service=res.service,
                    latency_ms=res.latency_ms,
                    banner=res.banner,
                    tls=res.tls,
                    product=res.product,
                    version=res.version,
                    http_status=res.http_status,
                    http_title=res.http_title,
                    cert=res.cert,
                )
            )
            if self.verbose:
                self._verbose_open(res)
        elif res.status == "closed":
            host_entry.closed_count += 1
            self.closed_count += 1
        elif res.status == "filtered":
            host_entry.filtered_count += 1
            self.filtered_count += 1
        elif res.status == "unreachable":
            self.mark_unreachable(res.ip)
            if host_entry.unreachable_reason is None:
                host_entry.unreachable_reason = res.detail or "Host unreachable"
                if self.verbose:
                    self.stream.write(
                        f"  {self.palette.yellow('[!]')} {res.ip}: unreachable "
                        f"({host_entry.unreachable_reason})\n"
                    )
                    self.stream.flush()
        elif res.status == "permission_error":
            if host_entry.permission_error is None:
                host_entry.permission_error = res.detail or "Permission denied"
        elif res.status == "fd_limit":
            if not self._fd_warning_recorded:
                self._fd_warning_recorded = True
                self.warnings.append(
                    "File descriptor limit encountered during scan; consider lowering --concurrency."
                )
        elif res.status == "error":
            if len(host_entry.other_errors) < 5:
                host_entry.other_errors.append(f"port {res.port}: {res.detail}")

    def render_progress(self, force: bool = False) -> None:
        if not self.tty_progress:
            return
        now = time.monotonic()
        if not force and (now - self.last_progress_ts) < 0.15:
            return
        self.last_progress_ts = now
        elapsed_now = max(0.0, now - self.start_monotonic)
        pct = (
            min(100.0, (self.completed_probes / self.total_expected_probes) * 100.0)
            if self.total_expected_probes > 0
            else 100.0
        )
        rate = self.completed_probes / elapsed_now if elapsed_now > 0 else 0.0
        remaining = max(0, self.total_expected_probes - self.completed_probes)
        eta = remaining / rate if rate > 0 else 0.0
        msg = (
            f"\r[*] Scanning: {self.completed_probes}/{self.total_expected_probes} "
            f"probes ({pct:.1f}%) | {self.open_counter} open | "
            f"{rate:.0f} probes/s | ETA {eta:.0f}s"
        )
        self.stream.write(msg)
        self.stream.flush()

    def clear_progress(self) -> None:
        if self.tty_progress:
            self.stream.write("\r\033[K")
            self.stream.flush()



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


async def _run_async_engine(
    scan_blocks: list[TargetBlock],
    target_count: int,
    ports: list[int],
    timeout: float,
    concurrency: int,
    state: ScanProgress,
    stop_event: threading.Event,
    exclusions: list[TargetBlock],
    discover: bool,
    shuffle: bool,
    grab_banner: bool,
    service_detect: bool,
    tls_cert: bool,
    rate: float,
    jitter: float,
    delay: float,
    retries: int,
) -> None:
    """Run the scan with an asyncio connect loop and a bounded work queue."""
    queue: asyncio.Queue[tuple[str, int, int] | None] = asyncio.Queue(
        maxsize=max(concurrency * 4, 64)
    )
    limiter = AsyncRateLimiter(rate, jitter)
    port_order = list(ports)
    if shuffle:
        random.shuffle(port_order)

    async def producer() -> None:
        host_iter = iter_target_hosts(
            scan_blocks, exclusions=[] if discover else exclusions
        )
        iterable: Iterable[IPAddress]
        if shuffle and target_count <= 100_000:
            host_list = list(host_iter)
            random.shuffle(host_list)
            iterable = host_list
        else:
            if shuffle:
                state.warnings.append(
                    "Host order shuffle skipped above 100,000 hosts to keep memory bounded; port order still shuffled."
                )
            iterable = host_iter
        for host_obj in iterable:
            if stop_event.is_set():
                break
            ip_str = str(host_obj)
            state.ensure_host(ip_str)
            family = socket.AF_INET6 if host_obj.version == 6 else socket.AF_INET
            for port in port_order:
                if stop_event.is_set() or state.is_unreachable(ip_str):
                    break
                await queue.put((ip_str, port, family))
        for _ in range(concurrency):
            await queue.put(None)

    async def worker() -> None:
        while True:
            item = await queue.get()
            if item is None:
                return
            ip_str, port, family = item
            if stop_event.is_set() or state.is_unreachable(ip_str):
                continue
            wait = jittered_delay(delay, jitter)
            if wait > 0:
                await asyncio.sleep(wait)
            await limiter.acquire()
            if stop_event.is_set():
                continue
            result = await probe_tcp_port_async(
                ip_str,
                port,
                family,
                timeout,
                stop_event,
                grab_banner,
                service_detect=service_detect,
                tls_cert=tls_cert,
            )
            if result.status == "unreachable":
                state.mark_unreachable(ip_str)
            attempt = 0
            while (
                result.status == "filtered"
                and attempt < retries
                and not stop_event.is_set()
            ):
                await asyncio.sleep(min(0.1 * (2**attempt), 1.0))
                result = await probe_tcp_port_async(
                    ip_str,
                    port,
                    family,
                    timeout,
                    stop_event,
                    grab_banner,
                    service_detect=service_detect,
                    tls_cert=tls_cert,
                )
                attempt += 1
            state.handle(result)
            state.render_progress()

    producer_task = asyncio.create_task(producer())
    workers = [asyncio.create_task(worker()) for _ in range(concurrency)]
    try:
        await producer_task
        await asyncio.gather(*workers)
    except asyncio.CancelledError:
        producer_task.cancel()
        for task in workers:
            task.cancel()
        raise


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
    engine: str = "threads",
    rate: float = 0.0,
    jitter: float = 0.0,
    retries: int = 0,
    service_detect: bool = False,
    tls_cert: bool = False,
    excluded_ports: list[int] | None = None,
) -> ScanReport:
    """Scan all target hosts and ports with bounded concurrency."""
    if engine not in ENGINES:
        raise InputError(f"Invalid engine {engine!r}: choose from {', '.join(ENGINES)}.")
    pal = palette or Palette(enabled=False)
    stream = status_stream or sys.stderr
    excluded = exclusions or []
    excluded_port_list = list(excluded_ports or [])

    effective_concurrency, rlimit_warning = adjust_concurrency_for_rlimit(concurrency)
    warnings: list[str] = []
    if rlimit_warning:
        warnings.append(rlimit_warning)
        if verbose:
            stream.write(f"{pal.yellow('[!] Warning:')} {rlimit_warning}\n")
            stream.flush()

    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    start_monotonic = time.monotonic()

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
                hosts={},
                warnings=warnings,
                banner_grab=grab_banner,
                rdns=rdns,
                discover_used=True,
                discovered_alive_count=discovered_alive_count,
                skipped_offline_count=skipped_offline_count,
                excluded_targets=[str(ex) for ex in excluded],
                excluded_ports=excluded_port_list,
                engine=engine,
                rate=rate,
                service_detect=service_detect,
                tls_cert=tls_cert,
            )
        scan_blocks = [IPRange(start=ip, end=ip) for ip in alive_ips]

    target_count = (
        discovered_alive_count if discovered_alive_count is not None else total_hosts
    )
    total_expected_probes = target_count * len(ports)
    state = ScanProgress(
        total_expected_probes=total_expected_probes,
        palette=pal,
        stream=stream,
        show_progress=show_progress,
        verbose=verbose,
        start_monotonic=start_monotonic,
    )

    if engine == "asyncio":
        try:
            asyncio.run(
                _run_async_engine(
                    scan_blocks=scan_blocks,
                    target_count=target_count,
                    ports=ports,
                    timeout=timeout,
                    concurrency=effective_concurrency,
                    state=state,
                    stop_event=stop_event,
                    exclusions=excluded,
                    discover=discover,
                    shuffle=shuffle,
                    grab_banner=grab_banner,
                    service_detect=service_detect,
                    tls_cert=tls_cert,
                    rate=rate,
                    jitter=jitter,
                    delay=delay,
                    retries=retries,
                )
            )
        except KeyboardInterrupt:
            interrupted = True
            stop_event.set()
        finally:
            state.clear_progress()
    else:
        limiter = RateLimiter(rate, jitter)

        def _task_stream() -> Iterator[tuple[str, int, int]]:
            host_iter = iter_target_hosts(
                scan_blocks, exclusions=[] if discover else excluded
            )
            port_order = list(ports)
            if shuffle:
                random.shuffle(port_order)
            if shuffle and target_count <= 100_000:
                host_list = list(host_iter)
                random.shuffle(host_list)
                host_iter = iter(host_list)
            elif shuffle:
                state.warnings.append(
                    "Host order shuffle skipped above 100,000 hosts to keep memory bounded; port order still shuffled."
                )

            for host_obj in host_iter:
                ip_str = str(host_obj)
                state.ensure_host(ip_str)
                family = socket.AF_INET6 if host_obj.version == 6 else socket.AF_INET
                for port in port_order:
                    if stop_event.is_set() or state.is_unreachable(ip_str):
                        break
                    yield (ip_str, port, family)

        max_in_flight = max(effective_concurrency * 4, 64)
        in_flight: set[concurrent.futures.Future[ProbeResult]] = set()
        tasks = _task_stream()
        tasks_exhausted = False

        def _worker(ip_str: str, port: int, family: int) -> ProbeResult:
            if stop_event.is_set() or state.is_unreachable(ip_str):
                return ProbeResult(ip=ip_str, port=port, status="aborted")
            wait = jittered_delay(delay, jitter)
            if wait > 0.0 and stop_event.wait(wait):
                return ProbeResult(ip=ip_str, port=port, status="aborted")
            if not limiter.acquire(stop_event):
                return ProbeResult(ip=ip_str, port=port, status="aborted")
            result = _probe_with_retries(
                ip_str,
                port,
                family,
                timeout,
                stop_event,
                grab_banner,
                retries,
                service_detect,
                tls_cert,
            )
            if result.status == "unreachable":
                # Publish the host state immediately so queued probes for the
                # same host are skipped even before the main loop processes
                # this result.
                state.mark_unreachable(ip_str)
            return result

        executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=effective_concurrency
        )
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
                    state.handle(res)
                state.render_progress()
        except KeyboardInterrupt:
            interrupted = True
            stop_event.set()
            for fut in in_flight:
                fut.cancel()
            executor.shutdown(wait=False, cancel_futures=True)
        else:
            executor.shutdown(wait=True)
        finally:
            state.clear_progress()

    hosts = state.hosts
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
        warnings=warnings + state.warnings,
        banner_grab=grab_banner,
        rdns=rdns,
        discover_used=discover,
        discovered_alive_count=discovered_alive_count,
        skipped_offline_count=skipped_offline_count,
        excluded_targets=[str(ex) for ex in excluded],
        excluded_ports=excluded_port_list,
        engine=engine,
        rate=rate,
        service_detect=service_detect,
        tls_cert=tls_cert,
    )

@dataclass
class DiffResult:
    """Changes between the current scan and a previous JSON report."""

    baseline_path: str
    new_ports: list[tuple[str, int]] = field(default_factory=list)
    removed_ports: list[tuple[str, int]] = field(default_factory=list)
    changed_ports: list[tuple[str, int]] = field(default_factory=list)

    @property
    def total_changes(self) -> int:
        return len(self.new_ports) + len(self.removed_ports) + len(self.changed_ports)


def _port_signature(port_entry: OpenPort) -> tuple[str, str, str, str, str, str, str]:
    """Return the fields compared when deciding if a port changed."""
    return (
        port_entry.service,
        port_entry.product,
        port_entry.version,
        port_entry.banner,
        port_entry.tls,
        port_entry.http_title,
        str(port_entry.http_status or ""),
    )


def load_diff_baseline(raw_path: str) -> dict[tuple[str, int], tuple[str, ...]]:
    """Read a JSON report and return a fingerprint map used for diffing."""
    stripped = raw_path.strip()
    if not stripped:
        raise InputError("Diff baseline path cannot be empty.")
    path = Path(stripped)
    if not path.exists():
        raise InputError(f"Diff baseline file does not exist: '{path}'.")
    if path.is_dir():
        raise InputError(f"Diff baseline path '{path}' is a directory, not a file.")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise InputError(
            f"Invalid JSON in diff baseline '{path}': line {exc.lineno}, column {exc.colno}."
        ) from exc
    except PermissionError as exc:
        raise PermissionError(
            f"Permission denied: cannot read diff baseline '{path}'."
        ) from exc
    except OSError as exc:
        raise InputError(
            f"Cannot read diff baseline '{path}': {exc.strerror or exc}"
        ) from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("hosts"), list):
        raise InputError(
            f"Diff baseline '{path}' is not a PortMapper JSON report "
            f"(expected a 'hosts' list)."
        )

    baseline: dict[tuple[str, int], tuple[str, ...]] = {}
    for host in payload["hosts"]:
        if not isinstance(host, dict):
            continue
        ip = str(host.get("ip", ""))
        ports = host.get("open_ports", [])
        if not ip or not isinstance(ports, list):
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        for entry in ports:
            if not isinstance(entry, dict):
                continue
            try:
                port = int(entry.get("port"))
            except (TypeError, ValueError):
                continue
            def _as_text(value: object) -> str:
                return "" if value is None else str(value)

            baseline[(ip, port)] = (
                _as_text(entry.get("service")),
                _as_text(entry.get("product")),
                _as_text(entry.get("version")),
                _as_text(entry.get("banner")),
                _as_text(entry.get("tls")),
                _as_text(entry.get("http_title")),
                _as_text(entry.get("http_status")),
            )
    return baseline


def compute_diff(
    report: ScanReport,
    baseline: dict[tuple[str, int], tuple[str, ...]],
    baseline_path: str,
) -> DiffResult:
    """Compare current findings to a baseline fingerprint map."""
    current: dict[tuple[str, int], tuple[str, ...]] = {}
    for host in report.hosts_with_open_ports:
        for entry in host.open_ports:
            current[(host.ip, entry.port)] = _port_signature(entry)

    def _sort_key(item: tuple[str, int]) -> tuple[int, int, int]:
        ip_str, port = item
        addr = ipaddress.ip_address(ip_str)
        return (addr.version, int(addr), port)

    diff = DiffResult(baseline_path=baseline_path)
    diff.new_ports = sorted(set(current) - set(baseline), key=_sort_key)
    diff.removed_ports = sorted(set(baseline) - set(current), key=_sort_key)
    diff.changed_ports = sorted(
        (
            key
            for key in set(current) & set(baseline)
            if current[key] != baseline[key]
        ),
        key=_sort_key,
    )
    return diff


def _diff_label(diff: DiffResult | None, ip: str, port: int) -> str:
    if diff is None:
        return ""
    key = (ip, port)
    if key in diff.new_ports:
        return "new"
    if key in diff.changed_ports:
        return "changed"
    return ""


def format_text_report(
    report: ScanReport,
    palette: Palette | None = None,
    verbose: bool = False,
    diff: DiffResult | None = None,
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
    show_product_col = report.service_detect or any(
        op.product or op.http_title or op.cert is not None
        for host in hosts_with_open
        for op in host.open_ports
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
            if show_product_col:
                lines.append(
                    f"  {'PORT':<11} {'STATE':<8} {'SERVICE':<15} "
                    f"{'PRODUCT/VERSION':<22} {'LATENCY':<9} {'DETAILS'}"
                )
                lines.append(
                    f"  {'----':<11} {'-----':<8} {'-------':<15} "
                    f"{'---------------':<22} {'-------':<9} {'-------'}"
                )
            elif show_banner_col:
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
                lat = (
                    f"{entry.latency_ms:.1f}ms"
                    if entry.latency_ms is not None
                    else "-"
                )
                details: list[str] = []
                if entry.tls:
                    details.append(entry.tls)
                if entry.http_status is not None:
                    details.append(f"HTTP {entry.http_status}")
                if entry.http_title:
                    details.append(entry.http_title)
                if entry.cert is not None:
                    cert_bits = []
                    if entry.cert.subject:
                        cert_bits.append(entry.cert.subject)
                    if entry.cert.days_left is not None:
                        cert_bits.append(f"expires {entry.cert.days_left}d")
                    if entry.cert.self_signed:
                        cert_bits.append("self-signed")
                    if cert_bits:
                        details.append("cert: " + ", ".join(cert_bits))
                if entry.banner:
                    details.append(entry.banner)
                detail_str = " | ".join(details)
                if len(detail_str) > 64:
                    detail_str = detail_str[:61].rstrip() + "..."
                change = _diff_label(diff, host.ip, entry.port)
                change_marker = f" [{change.upper()}]" if change else ""

                if show_product_col:
                    product = " ".join(
                        part for part in (entry.product, entry.version) if part
                    ) or "-"
                    if len(product) > 22:
                        product = product[:21].rstrip() + "…"
                    lines.append(
                        f"  {port_proto:<11} {pal.green(f'{entry.state:<8}')} "
                        f"{entry.service:<15} {product:<22} {lat:<9} {detail_str}"
                        f"{change_marker}"
                    )
                elif show_banner_col:
                    lines.append(
                        f"  {port_proto:<11} {pal.green(f'{entry.state:<8}')} "
                        f"{entry.service:<15} {lat:<9} {detail_str}{change_marker}"
                    )
                else:
                    lines.append(
                        f"  {port_proto:<11} {pal.green(f'{entry.state:<8}')} "
                        f"{entry.service}{change_marker}"
                    )
            lines.append("")
    else:
        lines.append(pal.yellow("No open TCP ports found."))
        lines.append("")

    if diff is not None:
        lines.append(pal.bold("Changes vs Baseline:"))
        lines.append(f"  Baseline: {diff.baseline_path}")
        if diff.total_changes == 0:
            lines.append("  No changes detected.")
        for ip_str, port in diff.new_ports:
            lines.append(f"  {pal.green('[+]')} NEW      {ip_str}:{port}/tcp")
        for ip_str, port in diff.removed_ports:
            lines.append(f"  {pal.red('[-]')} REMOVED  {ip_str}:{port}/tcp")
        for ip_str, port in diff.changed_ports:
            lines.append(f"  {pal.yellow('[~]')} CHANGED  {ip_str}:{port}/tcp")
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
    lines.append(f"  Engine:            {report.engine}")
    if report.rate > 0:
        lines.append(f"  Rate limit:        {report.rate:.0f} probes/s")
    if report.service_detect:
        lines.append("  Service detect:    on")
    if report.tls_cert:
        lines.append("  TLS cert info:     on")
    if report.excluded_ports:
        lines.append(
            f"  Excluded ports:    {len(report.excluded_ports)} "
            f"({', '.join(str(p) for p in report.excluded_ports[:12])}"
            f"{'...' if len(report.excluded_ports) > 12 else ''})"
        )
    if report.discover_used:
        lines.append(
            f"  Discovery alive:   {report.discovered_alive_count} "
            f"(skipped offline: {report.skipped_offline_count})"
        )
    lines.append(f"  Hosts scanned:     {report.hosts_scanned}")
    lines.append(f"  Hosts with open:   {len(hosts_with_open)}")
    lines.append(f"  Open ports found:  {report.total_open_ports}")
    if diff is not None:
        lines.append(f"  New ports:         {len(diff.new_ports)}")
        lines.append(f"  Removed ports:     {len(diff.removed_ports)}")
        lines.append(f"  Changed ports:     {len(diff.changed_ports)}")
    if unreachable:
        lines.append(f"  Unreachable hosts: {len(unreachable)}")
    if no_response:
        lines.append(f"  Timed-out hosts:   {len(no_response)}")
    if perm_errors:
        lines.append(f"  Permission errors: {len(perm_errors)}")
    lines.append(f"  Elapsed time:      {report.elapsed_seconds:.2f}s")

    return "\n".join(lines)


def format_file_text_report(report: ScanReport, diff: DiffResult | None = None) -> str:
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
    body = format_text_report(
        report, palette=Palette(enabled=False), verbose=True, diff=diff
    )
    return header + body + "\n"


def _cert_payload(cert: TLSCertInfo | None) -> dict[str, Any] | None:
    if cert is None:
        return None
    return {
        "subject": cert.subject,
        "issuer": cert.issuer,
        "not_before": cert.not_before,
        "not_after": cert.not_after,
        "days_left": cert.days_left,
        "sans": list(cert.sans),
        "self_signed": cert.self_signed,
    }


def _diff_payload(diff: DiffResult | None) -> dict[str, Any] | None:
    if diff is None:
        return None
    return {
        "baseline": diff.baseline_path,
        "new_ports": [{"ip": ip, "port": port} for ip, port in diff.new_ports],
        "removed_ports": [
            {"ip": ip, "port": port} for ip, port in diff.removed_ports
        ],
        "changed_ports": [
            {"ip": ip, "port": port} for ip, port in diff.changed_ports
        ],
        "total_changes": diff.total_changes,
    }


def format_json_report(report: ScanReport, diff: DiffResult | None = None) -> str:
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
        "excluded_ports": report.excluded_ports,
        "ports_scanned_count": len(report.ports),
        "timeout_seconds": report.timeout,
        "concurrency": report.concurrency,
        "engine": report.engine,
        "rate_limit": report.rate,
        "banner_grab": report.banner_grab,
        "service_detect": report.service_detect,
        "tls_cert": report.tls_cert,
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
                        "product": op.product or None,
                        "version": op.version or None,
                        "http_status": op.http_status,
                        "http_title": op.http_title or None,
                        "latency_ms": op.latency_ms,
                        "tls": op.tls or None,
                        "certificate": _cert_payload(op.cert),
                        "banner": op.banner or None,
                        "change": _diff_label(diff, host.ip, op.port) or None,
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
        "diff": _diff_payload(diff),
        "summary": {
            "hosts_scanned": report.hosts_scanned,
            "hosts_with_open_ports": len(report.hosts_with_open_ports),
            "open_ports_found": report.total_open_ports,
            "unreachable_count": len(report.unreachable_hosts),
            "no_response_count": len(report.no_response_hosts),
            "permission_error_count": len(report.permission_error_hosts),
            "discovered_alive_count": report.discovered_alive_count,
            "skipped_offline_count": report.skipped_offline_count,
            "new_ports": len(diff.new_ports) if diff is not None else None,
            "removed_ports": len(diff.removed_ports) if diff is not None else None,
            "changed_ports": len(diff.changed_ports) if diff is not None else None,
            "elapsed_seconds": round(report.elapsed_seconds, 3),
        },
    }
    return json.dumps(payload, indent=2) + "\n"


def format_csv_report(report: ScanReport, diff: DiffResult | None = None) -> str:
    """Serialize open port findings to CSV."""
    buf = io.StringIO()
    fieldnames = [
        "ip",
        "hostname",
        "port",
        "protocol",
        "state",
        "service",
        "product",
        "version",
        "http_status",
        "http_title",
        "latency_ms",
        "tls",
        "cert_subject",
        "cert_days_left",
        "banner",
        "change",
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
                    "product": op.product,
                    "version": op.version,
                    "http_status": (
                        op.http_status if op.http_status is not None else ""
                    ),
                    "http_title": op.http_title,
                    "latency_ms": (
                        f"{op.latency_ms:.2f}" if op.latency_ms is not None else ""
                    ),
                    "tls": op.tls,
                    "cert_subject": op.cert.subject if op.cert is not None else "",
                    "cert_days_left": (
                        op.cert.days_left
                        if op.cert is not None and op.cert.days_left is not None
                        else ""
                    ),
                    "banner": op.banner,
                    "change": _diff_label(diff, host.ip, op.port),
                }
            )
    return buf.getvalue()


def _md_escape(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def format_markdown_report(
    report: ScanReport, diff: DiffResult | None = None
) -> str:
    """Serialize scan findings into a clean Markdown report."""
    lines: list[str] = [
        f"# {APP_NAME} v{VERSION} Scan Report",
        "",
        "> **Authorization Notice:** Scan only systems you own or have explicit permission to test.",
        "",
        "## Scan Metadata",
        "",
        f"- **Targets:** `{', '.join(report.targets)}`",
        f"- **Started (UTC):** {report.started_at}",
        f"- **Ports per host:** {len(report.ports)}",
        f"- **Timeout / Concurrency:** {report.timeout:.2f}s / {report.concurrency}",
        f"- **Engine:** {report.engine}",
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
    else:
        for host in hosts_with_open:
            title = f"{host.ip} ({host.hostname})" if host.hostname else host.ip
            lines.append(f"### `{title}`")
            lines.append("")
            lines.append(
                "| Port | State | Service | Product | Latency | TLS | Details | Change |"
            )
            lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
            for op in host.open_ports:
                lat = (
                    f"{op.latency_ms:.1f}ms" if op.latency_ms is not None else "-"
                )
                product = " ".join(
                    part for part in (op.product, op.version) if part
                ) or "-"
                details = " | ".join(
                    part
                    for part in (
                        f"HTTP {op.http_status}" if op.http_status else "",
                        op.http_title,
                        (
                            f"cert: {op.cert.subject}"
                            if op.cert is not None and op.cert.subject
                            else ""
                        ),
                        op.banner,
                    )
                    if part
                )
                change = _diff_label(diff, host.ip, op.port)
                lines.append(
                    f"| `{op.port}/{op.protocol}` | {op.state} "
                    f"| `{_md_escape(op.service)}` | {_md_escape(product)} "
                    f"| {lat} | {_md_escape(op.tls or '-')} "
                    f"| {_md_escape(details or '-')} | {change or '-'} |"
                )
            lines.append("")

    if diff is not None:
        lines.append("## Changes vs Baseline")
        lines.append("")
        lines.append(f"Baseline: `{diff.baseline_path}`")
        lines.append("")
        if diff.total_changes == 0:
            lines.append("_No changes detected._")
        for ip_str, port in diff.new_ports:
            lines.append(f"- **NEW** `{ip_str}:{port}/tcp`")
        for ip_str, port in diff.removed_ports:
            lines.append(f"- **REMOVED** `{ip_str}:{port}/tcp`")
        for ip_str, port in diff.changed_ports:
            lines.append(f"- **CHANGED** `{ip_str}:{port}/tcp`")
        lines.append("")

    return "\n".join(lines)


def _html(value: object) -> str:
    return html.escape(str(value), quote=True)


def format_html_report(report: ScanReport, diff: DiffResult | None = None) -> str:
    """Render a self-contained, searchable HTML report."""
    hosts_with_open = report.hosts_with_open_ports
    new_count = len(diff.new_ports) if diff is not None else 0
    removed_count = len(diff.removed_ports) if diff is not None else 0
    changed_count = len(diff.changed_ports) if diff is not None else 0

    cards = [
        ("Hosts scanned", str(report.hosts_scanned)),
        ("Open ports", str(report.total_open_ports)),
        ("Hosts with open", str(len(hosts_with_open))),
        ("Elapsed", f"{report.elapsed_seconds:.2f}s"),
    ]
    if diff is not None:
        cards.append(
            (
                "New / removed / changed",
                f"+{new_count} / -{removed_count} / ~{changed_count}",
            )
        )

    card_html = "".join(
        f'<div class="card"><span class="card-value">{_html(value)}</span>'
        f'<span class="card-label">{_html(label)}</span></div>'
        for label, value in cards
    )

    def _detail_text(op: OpenPort) -> str:
        parts: list[str] = []
        if op.http_status is not None:
            parts.append(f"HTTP {op.http_status}")
        if op.http_title:
            parts.append(op.http_title)
        if op.cert is not None:
            cert_parts = []
            if op.cert.subject:
                cert_parts.append(op.cert.subject)
            if op.cert.days_left is not None:
                cert_parts.append(f"expires in {op.cert.days_left}d")
            if op.cert.self_signed:
                cert_parts.append("self-signed")
            if cert_parts:
                parts.append("cert: " + ", ".join(cert_parts))
        if op.banner:
            parts.append(op.banner)
        return " | ".join(parts)

    host_sections: list[str] = []
    for host in hosts_with_open:
        title = f"{host.ip} ({host.hostname})" if host.hostname else host.ip
        rows: list[str] = []
        for op in host.open_ports:
            change = _diff_label(diff, host.ip, op.port)
            row_class = f' class="row-{change}"' if change else ""
            badge = (
                f'<span class="badge badge-{change}">{change.upper()}</span>'
                if change
                else ""
            )
            product = " ".join(
                part for part in (op.product, op.version) if part
            ) or "-"
            search = " ".join(
                [
                    host.ip,
                    str(op.port),
                    op.service,
                    product,
                    op.tls,
                    op.http_title,
                    op.banner,
                    change,
                ]
            ).lower()
            rows.append(
                f'<tr{row_class} data-search="{_html(search)}">'
                f'<td data-value="{op.port}">{op.port}/{_html(op.protocol)}</td>'
                f'<td><span class="state">{_html(op.state)}</span></td>'
                f'<td>{_html(op.service)}</td>'
                f'<td>{_html(product)}</td>'
                f'<td data-value="{op.latency_ms or 0}">'
                f'{_html(f"{op.latency_ms:.1f}ms" if op.latency_ms is not None else "-")}</td>'
                f'<td>{_html(op.tls or "-")}</td>'
                f'<td class="details">{_html(_detail_text(op) or "-")}</td>'
                f"<td>{badge}</td>"
                f"</tr>"
            )
        host_sections.append(
            f'<section class="host"><h2>{_html(title)} '
            f'<span class="count">{len(host.open_ports)} open</span></h2>'
            f'<div class="table-wrap"><table class="findings">'
            f"<thead><tr>"
            f'<th data-sort="num">Port</th><th data-sort="text">State</th>'
            f'<th data-sort="text">Service</th><th data-sort="text">Product / version</th>'
            f'<th data-sort="num">Latency</th><th data-sort="text">TLS</th>'
            f'<th>Details</th><th data-sort="text">Change</th>'
            f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div></section>"
        )

    diff_section = ""
    if diff is not None:
        change_items: list[str] = []
        for ip_str, port in diff.new_ports:
            change_items.append(
                f'<li class="new"><span class="badge badge-new">NEW</span> '
                f"<code>{_html(ip_str)}:{port}/tcp</code></li>"
            )
        for ip_str, port in diff.removed_ports:
            change_items.append(
                f'<li class="removed"><span class="badge badge-removed">REMOVED</span> '
                f"<code>{_html(ip_str)}:{port}/tcp</code></li>"
            )
        for ip_str, port in diff.changed_ports:
            change_items.append(
                f'<li class="changed"><span class="badge badge-changed">CHANGED</span> '
                f"<code>{_html(ip_str)}:{port}/tcp</code></li>"
            )
        if not change_items:
            change_items.append("<li>No changes detected.</li>")
        diff_section = (
            "<section class=\"panel\"><h2>Changes vs baseline</h2>"
            f'<p class="muted">Baseline: <code>{_html(diff.baseline_path)}</code></p>'
            f'<ul class="changes">{"".join(change_items)}</ul></section>'
        )

    issue_section = ""
    issue_items: list[str] = []
    for host in report.unreachable_hosts:
        issue_items.append(
            f"<li><code>{_html(host.ip)}</code> unreachable: "
            f"{_html(host.unreachable_reason)}</li>"
        )
    if report.no_response_hosts:
        names = ", ".join(_html(host.ip) for host in report.no_response_hosts)
        issue_items.append(f"<li>No response / filtered: {names}</li>")
    for host in report.permission_error_hosts:
        issue_items.append(
            f"<li><code>{_html(host.ip)}</code> permission error: "
            f"{_html(host.permission_error)}</li>"
        )
    if issue_items:
        issue_section = (
            '<section class="panel"><h2>Unreachable, filtered, and errors</h2>'
            f'<ul>{"".join(issue_items)}</ul></section>'
        )

    metadata = [
        ("Targets", ", ".join(report.targets)),
        ("Started (UTC)", report.started_at),
        ("Ports per host", str(len(report.ports))),
        ("Timeout", f"{report.timeout:.2f}s"),
        ("Concurrency", str(report.concurrency)),
        ("Engine", report.engine),
        ("Rate limit", f"{report.rate:.0f} probes/s" if report.rate > 0 else "disabled"),
        ("Service detection", "on" if report.service_detect else "off"),
        ("TLS certificate info", "on" if report.tls_cert else "off"),
        ("Reverse DNS", "on" if report.rdns else "off"),
    ]
    if report.excluded_targets:
        metadata.append(("Excluded targets", ", ".join(report.excluded_targets)))
    if report.excluded_ports:
        metadata.append(
            ("Excluded ports", ", ".join(str(port) for port in report.excluded_ports))
        )
    meta_html = "".join(
        f"<div><dt>{_html(label)}</dt><dd>{_html(value)}</dd></div>"
        for label, value in metadata
    )

    warnings_html = ""
    if report.warnings:
        warnings_html = (
            '<section class="panel warn"><h2>Warnings</h2><ul>'
            + "".join(f"<li>{_html(warning)}</li>" for warning in report.warnings)
            + "</ul></section>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_html(APP_NAME)} v{_html(VERSION)} scan report</title>
<style>
:root {{
  color-scheme: dark;
  --bg: #0b1020;
  --panel: #131a2e;
  --panel-2: #18213a;
  --text: #e6ecff;
  --muted: #8ea0c9;
  --accent: #59c2ff;
  --green: #4ade80;
  --red: #fb7185;
  --yellow: #fbbf24;
  --border: #253252;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  padding: 32px 20px 64px;
  background: radial-gradient(circle at 10% -10%, #1b2a4d 0, var(--bg) 52%);
  color: var(--text);
  font: 15px/1.55 ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
}}
.wrap {{ max-width: 1240px; margin: 0 auto; }}
header {{ margin-bottom: 28px; }}
h1 {{ margin: 0 0 4px; font-size: clamp(26px, 4vw, 38px); letter-spacing: -0.02em; }}
h2 {{ margin: 0 0 14px; font-size: 18px; }}
.sub {{ color: var(--muted); }}
.notice {{
  margin: 18px 0 0; padding: 12px 16px; border-radius: 12px;
  border: 1px solid #5b4720; background: #2a210f; color: #fcd88a;
}}
.cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 24px 0; }}
.card {{
  padding: 16px; border-radius: 14px; border: 1px solid var(--border);
  background: linear-gradient(145deg, var(--panel-2), var(--panel));
}}
.card-value {{ display: block; font-size: 26px; font-weight: 700; color: var(--accent); }}
.card-label {{ color: var(--muted); font-size: 13px; }}
.panel, .host {{
  margin: 18px 0; padding: 20px; border-radius: 16px;
  border: 1px solid var(--border); background: var(--panel);
}}
.panel.warn {{ border-color: #5b4720; background: #211b0d; }}
.host h2 {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
.count {{ color: var(--muted); font-size: 13px; font-weight: 500; }}
.table-wrap {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
th, td {{ padding: 9px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }}
th {{ color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; }}
th[data-sort] {{ cursor: pointer; user-select: none; }}
th[data-sort]:hover {{ color: var(--accent); }}
tbody tr:hover {{ background: #1a2440; }}
td.details {{ max-width: 380px; color: #c7d3f2; }}
.state {{ color: var(--green); font-weight: 600; }}
.badge {{
  display: inline-block; padding: 2px 7px; border-radius: 999px;
  font-size: 11px; font-weight: 700; letter-spacing: 0.04em;
}}
.badge-new {{ background: #123d2a; color: var(--green); }}
.badge-removed {{ background: #431722; color: var(--red); }}
.badge-changed {{ background: #42330d; color: var(--yellow); }}
.row-new {{ background: #10251c; }}
.row-removed {{ background: #2a141b; }}
.row-changed {{ background: #2a230f; }}
.changes {{ margin: 0; padding-left: 0; list-style: none; }}
.changes li {{ margin: 7px 0; }}
.search {{
  width: 100%; margin: 20px 0 6px; padding: 12px 14px; border-radius: 12px;
  border: 1px solid var(--border); background: var(--panel-2); color: var(--text);
  font: inherit;
}}
.search:focus {{ outline: 2px solid var(--accent); outline-offset: 1px; }}
.meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 10px 22px; margin: 0; }}
.meta dt {{ color: var(--muted); font-size: 12px; }}
.meta dd {{ margin: 0 0 8px; }}
.muted {{ color: var(--muted); }}
code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }}
footer {{ margin-top: 32px; color: var(--muted); font-size: 13px; }}
footer a {{ color: var(--accent); text-decoration: none; }}
.empty {{ color: var(--yellow); }}
</style>
</head>
<body>
<div class="wrap">
<header>
  <h1>{_html(APP_NAME)} scan report</h1>
  <div class="sub">v{_html(VERSION)} &middot; {_html(report.started_at)} &middot; {_html(", ".join(report.targets))}</div>
  <div class="notice">Scan only systems you own or have explicit permission to test.</div>
</header>
<div class="cards">{card_html}</div>
<section class="panel"><h2>Scan metadata</h2><dl class="meta">{meta_html}</dl></section>
<input class="search" id="search" type="search" placeholder="Filter by IP, port, service, product, banner, or change...">
{warnings_html}
{diff_section}
<section class="findings-wrap">
{''.join(host_sections) if host_sections else '<p class="empty">No open TCP ports found.</p>'}
</section>
{issue_section}
<footer>
  Generated by {_html(APP_NAME)} v{_html(VERSION)} &middot;
  <a href="{_html(GITHUB_URL)}">GitHub</a> &middot;
  <a href="{_html(INSTAGRAM_URL)}">Instagram</a> &middot;
  <a href="{_html(SUPPORT_URL)}">Support</a>
</footer>
</div>
<script>
(function () {{
  var input = document.getElementById('search');
  if (input) {{
    input.addEventListener('input', function () {{
      var query = input.value.trim().toLowerCase();
      document.querySelectorAll('table.findings tbody tr').forEach(function (row) {{
        var haystack = (row.getAttribute('data-search') || '').toLowerCase();
        row.style.display = !query || haystack.indexOf(query) !== -1 ? '' : 'none';
      }});
    }});
  }}
  document.querySelectorAll('table.findings').forEach(function (table) {{
    var headers = table.querySelectorAll('th[data-sort]');
    headers.forEach(function (th) {{
      th.addEventListener('click', function () {{
        var index = Array.prototype.indexOf.call(th.parentNode.children, th);
        var rows = Array.prototype.slice.call(table.querySelectorAll('tbody tr'));
        var numeric = th.getAttribute('data-sort') === 'num';
        var ascending = th.getAttribute('data-order') !== 'asc';
        th.setAttribute('data-order', ascending ? 'asc' : 'desc');
        rows.sort(function (a, b) {{
          var av = a.children[index].getAttribute('data-value') || a.children[index].textContent;
          var bv = b.children[index].getAttribute('data-value') || b.children[index].textContent;
          if (numeric) {{
            av = parseFloat(av) || 0;
            bv = parseFloat(bv) || 0;
            return ascending ? av - bv : bv - av;
          }}
          return ascending ? String(av).localeCompare(String(bv)) : String(bv).localeCompare(String(av));
        }});
        rows.forEach(function (row) {{ table.querySelector('tbody').appendChild(row); }});
      }});
    }});
  }});
}})();
</script>
</body>
</html>
"""


def render_report_format(
    fmt: str, report: ScanReport, diff: DiffResult | None = None
) -> str:
    """Render one requested output format."""
    if fmt == "json":
        return format_json_report(report, diff=diff)
    if fmt == "csv":
        return format_csv_report(report, diff=diff)
    if fmt == "md":
        return format_markdown_report(report, diff=diff)
    if fmt == "html":
        return format_html_report(report, diff=diff)
    return format_file_text_report(report, diff=diff)


def write_output_reports(
    paths: dict[str, Path],
    report: ScanReport,
    diff: DiffResult | None = None,
) -> list[Path]:
    """Write every requested output format and return the written paths."""
    written: list[Path] = []
    for fmt, path in paths.items():
        write_output_file(path, render_report_format(fmt, report, diff=diff))
        written.append(path)
    return written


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

  # Scan a hostname with service/version detection and TLS certificate details
  %(prog)s example.com -p 22,80,443 -sV --tls-cert -b

  # Scan specific ports across an entire CIDR subnet with banner grabbing & rDNS
  %(prog)s 192.168.1.0/24 -p 22,80,443,3389 -b -R

  # Scan top 100 ports across an IP range while excluding specific hosts
  %(prog)s 192.168.1.1-192.168.1.100 --exclude 192.168.1.1,192.168.1.50 -p top100

  # Fast pre-discovery sweep before scanning 1-1024 on a subnet
  %(prog)s 192.168.1.0/24 --discover -p 1-1024 -T 0.5 -c 200

  # Large async scan with global pacing
  %(prog)s 10.0.0.0/16 --engine asyncio -p top100 -c 2000 --rate 500

  # Load targets from a file and export HTML + JSON + CSV in one run
  %(prog)s -iL targets.txt -p web,admin -b -sV --format html,json,csv -o results

  # Compare against a previous JSON scan and fail CI when anything is open
  %(prog)s 192.168.1.0/24 -p common --diff previous.json --fail-on-open

  # Use a stealth profile and JSON config defaults
  %(prog)s 10.0.0.0/24 --profile stealth --config scan-config.json

  # Scan all 65,535 TCP ports on an authorized local lab machine
  %(prog)s 127.0.0.1 -p all -T 0.3 -c 300
"""

    parser = BannerArgumentParser(
        prog="portmapper",
        description=(
            "PortMapper - Map open TCP ports across authorized IPs, CIDR ranges, "
            "IP ranges, and hostnames, with optional service and TLS fingerprinting."
        ),
        epilog=examples,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help=(
            "Target IP(s), CIDR range(s), IP range(s), or hostnames "
            "(e.g., 192.168.1.10 192.168.1.0/24 192.168.1.10-50 example.com)"
        ),
    )
    parser.add_argument(
        "-t",
        "--target",
        dest="flag_targets",
        action="append",
        default=[],
        metavar="TARGET",
        help="Target IP, CIDR, range, or hostname (repeatable or comma-separated)",
    )
    parser.add_argument(
        "-iL",
        "--input-list",
        dest="input_list",
        default=None,
        metavar="FILE",
        help="Read targets from a file (# comments ignored)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="TARGETS",
        help="Exclude IP(s), CIDR(s), ranges, or hostnames (repeatable or comma-separated)",
    )
    family_group = parser.add_mutually_exclusive_group()
    family_group.add_argument(
        "-4",
        "--ipv4",
        action="store_true",
        help="Resolve hostnames to IPv4 only and reject IPv6 targets",
    )
    family_group.add_argument(
        "-6",
        "--ipv6",
        action="store_true",
        help="Resolve hostnames to IPv6 only and reject IPv4 targets",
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
        "--exclude-ports",
        default=None,
        metavar="PORTS",
        help="Remove ports from the selected set (e.g., --exclude-ports 445,3389)",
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
        help=f"Maximum concurrent workers (default: {DEFAULT_CONCURRENCY})",
    )
    parser.add_argument(
        "-b",
        "--banner",
        action="store_true",
        help="Grab service banners and TLS protocol/cipher info on open ports",
    )
    parser.add_argument(
        "-sV",
        "--service-detect",
        action="store_true",
        help="Active service/version fingerprinting (HTTP titles, SSH, MySQL, Redis, ...)",
    )
    parser.add_argument(
        "--tls-cert",
        action="store_true",
        help="Capture TLS certificate subject, issuer, SANs, and expiry",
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
        "--engine",
        choices=ENGINES,
        default="threads",
        help="Probe engine: threads (default) or asyncio for large/async scans",
    )
    parser.add_argument(
        "--rate",
        default="0",
        metavar="PROBES/SEC",
        help="Global probe rate limit in probes per second (0 = unlimited)",
    )
    parser.add_argument(
        "--jitter",
        default="0",
        metavar="0-1",
        help="Randomize --delay and --rate spacing by this fraction (default: 0)",
    )
    parser.add_argument(
        "--retries",
        default="0",
        metavar="N",
        help=f"Retry filtered probes up to N times (0-{MAX_RETRIES}, default: 0)",
    )
    parser.add_argument(
        "--profile",
        choices=tuple(PROFILES),
        default=None,
        help="Speed profile for timeout/concurrency/delay/jitter (explicit flags win)",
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
        help="Output file path; with multiple formats this is the base name",
    )
    parser.add_argument(
        "--format",
        default="text",
        metavar="FORMATS",
        help="Output format(s): text, json, csv, md, html (comma-separated allowed)",
    )
    parser.add_argument(
        "--diff",
        default=None,
        metavar="BASELINE.json",
        help="Compare results against a previous PortMapper JSON report",
    )
    parser.add_argument(
        "--config",
        default=None,
        metavar="FILE.json",
        help="Load defaults from a JSON config file (CLI flags override)",
    )
    parser.add_argument(
        "--allow-large",
        action="store_true",
        help=f"Allow scans larger than {MAX_DEFAULT_HOSTS:,} hosts",
    )
    parser.add_argument(
        "--fail-on-open",
        action="store_true",
        help="Exit with code 3 when any open port is found (useful for CI)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Show live discoveries, fingerprints, and unreachable host details",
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


def _extract_config_path(argv: list[str]) -> str | None:
    """Find --config/--config=... in the raw argument list."""
    for index, token in enumerate(argv):
        if token == "--config":
            if index + 1 < len(argv):
                return argv[index + 1]
            return ""
        if token.startswith("--config="):
            return token.split("=", 1)[1]
    return None


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for PortMapper."""
    _install_sigterm_handler()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    no_color_hint = "--no-color" in raw_argv
    pal = Palette(enabled=should_use_color(no_color_hint))
    parser = build_parser()

    try:
        config_path = _extract_config_path(raw_argv)
        config_argv = (
            config_to_argv(load_config_file(config_path)) if config_path else []
        )
        effective_argv = config_argv + raw_argv
        args = parser.parse_args(effective_argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 0
    except InputError as exc:
        print_banner(pal)
        sys.stderr.write(f"{pal.red('[!] Error:')} {exc}\n")
        sys.stderr.write("Run 'portmapper --help' for usage and example commands.\n")
        return 2

    pal = Palette(enabled=should_use_color(args.no_color))
    print_banner(pal)
    apply_profile(args, effective_argv)

    family = (
        socket.AF_INET
        if args.ipv4
        else socket.AF_INET6
        if args.ipv6
        else socket.AF_UNSPEC
    )
    combined_targets = list(args.targets) + list(args.flag_targets)

    try:
        if args.input_list is not None:
            combined_targets.extend(load_targets_from_file(args.input_list))
        exclusions = (
            parse_exclusions(args.exclude, family=family) if args.exclude else []
        )
        networks, total_hosts = parse_targets(
            combined_targets,
            allow_large=args.allow_large,
            exclusions=exclusions,
            family=family,
        )
        excluded_ports = parse_exclude_ports(args.exclude_ports)
        ports = apply_port_exclusions(parse_ports(args.ports), excluded_ports)
        ping_ports = parse_ports(args.ping_ports) if args.discover else None
        timeout = parse_timeout(args.timeout)
        concurrency = parse_concurrency(args.concurrency)
        delay = parse_delay(args.delay)
        rate = parse_rate(args.rate)
        jitter = parse_jitter(args.jitter)
        retries = parse_retries(args.retries)
        formats = parse_formats(args.format)
        output_paths = (
            resolve_output_paths(args.output, formats) if args.output is not None else {}
        )
        for output_path in output_paths.values():
            validate_output_path(str(output_path))
        baseline = load_diff_baseline(args.diff) if args.diff is not None else None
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
    features_note = [f"engine={args.engine}"]
    if args.discover:
        features_note.append("discover=on")
    if args.banner:
        features_note.append("banner=on")
    if args.service_detect:
        features_note.append("service-detect=on")
    if args.tls_cert:
        features_note.append("tls-cert=on")
    if args.rdns:
        features_note.append("rdns=on")
    if args.shuffle:
        features_note.append("shuffle=on")
    if delay > 0:
        features_note.append(f"delay={delay:.2f}s")
    if rate > 0:
        features_note.append(f"rate={rate:.0f}/s")
    if retries > 0:
        features_note.append(f"retries={retries}")
    if args.profile:
        features_note.append(f"profile={args.profile}")
    if baseline is not None:
        features_note.append("diff=on")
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
        engine=args.engine,
        rate=rate,
        jitter=jitter,
        retries=retries,
        service_detect=args.service_detect,
        tls_cert=args.tls_cert,
        excluded_ports=excluded_ports,
    )

    diff = (
        compute_diff(report, baseline, args.diff)
        if baseline is not None and args.diff is not None
        else None
    )

    try:
        sys.stdout.write(
            format_text_report(
                report, palette=pal, verbose=args.verbose, diff=diff
            )
            + "\n"
        )
        sys.stdout.flush()
    except BrokenPipeError:
        return 0

    for fmt, output_path in output_paths.items():
        try:
            write_output_reports({fmt: output_path}, report, diff=diff)
            sys.stdout.write(
                f"{pal.green('[+]')} Results saved to {output_path} ({fmt})\n"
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
    if output_paths:
        sys.stdout.flush()

    if report.interrupted:
        return 130
    if args.fail_on_open and report.total_open_ports > 0:
        return 3
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.stderr.write("\n[!] Scan interrupted by user.\n")
        sys.exit(130)
