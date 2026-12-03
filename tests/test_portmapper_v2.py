from __future__ import annotations

import argparse
import asyncio
import contextlib
import csv
import io
import ipaddress
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import portmapper


def _closed_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]
    finally:
        sock.close()


def _empty_report(ports: list[int] | None = None) -> portmapper.ScanReport:
    return portmapper.ScanReport(
        targets=["127.0.0.1"],
        ports=list(ports or [22]),
        timeout=0.5,
        concurrency=10,
        started_at="2026-12-03 00:00:00 UTC",
        elapsed_seconds=0.01,
        hosts_scanned=1,
        interrupted=False,
        hosts={},
    )


def _open_report(
    host: str = "10.0.0.1",
    port: int = 22,
    *,
    service: str = "ssh",
    product: str = "",
    version: str = "",
) -> portmapper.ScanReport:
    return portmapper.ScanReport(
        targets=[host],
        ports=[port],
        timeout=0.5,
        concurrency=10,
        started_at="2026-12-03 00:00:00 UTC",
        elapsed_seconds=0.12,
        hosts_scanned=1,
        interrupted=False,
        hosts={
            host: portmapper.HostScanResult(
                ip=host,
                open_ports=[
                    portmapper.OpenPort(
                        port=port,
                        service=service,
                        product=product,
                        version=version,
                    )
                ],
            )
        },
    )


class _FakeSocket:
    """Small socket double for the banner and fingerprinting helpers."""

    def __init__(self, responses: list[bytes]) -> None:
        self.responses = list(responses)
        self.sent: list[bytes] = []
        self.timeout: float | None = None

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, _limit: int) -> bytes:
        if self.responses:
            return self.responses.pop(0)
        return b""


class TestV2Parsers(unittest.TestCase):
    def test_parse_rate_jitter_and_retries(self) -> None:
        self.assertEqual(portmapper.parse_rate("0"), 0.0)
        self.assertEqual(portmapper.parse_rate("125.5"), 125.5)
        for bad in ["-1", "nan", "inf", "fast"]:
            with self.subTest(bad=bad), self.assertRaises(portmapper.InputError):
                portmapper.parse_rate(bad)

        self.assertEqual(portmapper.parse_jitter("0.25"), 0.25)
        self.assertEqual(portmapper.parse_jitter("1"), 1.0)
        for bad in ["-0.1", "1.1", "nan", "sometimes"]:
            with self.subTest(bad=bad), self.assertRaises(portmapper.InputError):
                portmapper.parse_jitter(bad)

        self.assertEqual(portmapper.parse_retries("0"), 0)
        self.assertEqual(portmapper.parse_retries("3"), 3)
        for bad in ["-1", "11", "soon"]:
            with self.subTest(bad=bad), self.assertRaises(portmapper.InputError):
                portmapper.parse_retries(bad)

    def test_excluded_ports(self) -> None:
        self.assertEqual(portmapper.parse_exclude_ports(None), [])
        self.assertEqual(portmapper.parse_exclude_ports("22, 80,443"), [22, 80, 443])
        self.assertEqual(
            portmapper.apply_port_exclusions([22, 80, 443], {22, 443}),
            [80],
        )
        with self.assertRaises(portmapper.InputError):
            portmapper.apply_port_exclusions([80], {80})

    def test_parse_formats_and_output_paths(self) -> None:
        self.assertEqual(portmapper.parse_formats(None), ["text"])
        self.assertEqual(portmapper.parse_formats("HTML"), ["html"])
        self.assertEqual(
            portmapper.parse_formats("json, text,JSON"), ["json", "text"]
        )
        for bad in ["", "pdf", "json,", "json,,csv", " text , pdf "]:
            with self.subTest(bad=bad), self.assertRaises(portmapper.InputError):
                portmapper.parse_formats(bad)

        self.assertEqual(
            portmapper.resolve_output_paths("results.json", ["json"]),
            {"json": Path("results.json")},
        )
        multiple = portmapper.resolve_output_paths(
            "results", ["text", "json", "csv", "md", "html"]
        )
        self.assertEqual(multiple["text"], Path("results.txt"))
        self.assertEqual(multiple["json"], Path("results.json"))
        self.assertEqual(multiple["csv"], Path("results.csv"))
        self.assertEqual(multiple["md"], Path("results.md"))
        self.assertEqual(multiple["html"], Path("results.html"))
        stripped = portmapper.resolve_output_paths("results.json", ["json", "csv"])
        self.assertEqual(stripped, {"json": Path("results.json"), "csv": Path("results.csv")})
        with self.assertRaises(portmapper.InputError):
            portmapper.resolve_output_paths("   ", ["json", "csv"])

    def test_config_loading_and_argv_conversion(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "config.json"
            path.write_text(
                json.dumps(
                    {
                        "targets": ["127.0.0.1"],
                        "ports": "22,80",
                        "timeout": 0.5,
                        "banner": True,
                        "verbose": False,
                        "no_progress": True,
                    }
                ),
                encoding="utf-8",
            )
            loaded = portmapper.load_config_file(str(path))
            self.assertEqual(loaded["ports"], "22,80")
            argv = portmapper.config_to_argv(loaded)
            self.assertEqual(
                argv,
                [
                    "--target",
                    "127.0.0.1",
                    "--ports",
                    "22,80",
                    "--timeout",
                    "0.5",
                    "--banner",
                    "--no-progress",
                ],
            )

            bad_json = Path(tmpdir) / "bad.json"
            bad_json.write_text("{not valid", encoding="utf-8")
            with self.assertRaises(portmapper.InputError):
                portmapper.load_config_file(str(bad_json))

            unknown = Path(tmpdir) / "unknown.json"
            unknown.write_text('{"portz": [80]}', encoding="utf-8")
            with self.assertRaises(portmapper.InputError):
                portmapper.load_config_file(str(unknown))

            not_object = Path(tmpdir) / "array.json"
            not_object.write_text("[1, 2]", encoding="utf-8")
            with self.assertRaises(portmapper.InputError):
                portmapper.load_config_file(str(not_object))

            with self.assertRaises(portmapper.InputError):
                portmapper.load_config_file(str(Path(tmpdir) / "missing.json"))
            with self.assertRaises(portmapper.InputError):
                portmapper.load_config_file(tmpdir)

            with self.assertRaises(portmapper.InputError):
                portmapper.config_to_argv({"targets": {"bad": "value"}})

    def test_cli_option_presence_and_profiles(self) -> None:
        self.assertTrue(portmapper.cli_option_present(["-T", "0.4"], "-T", "--timeout"))
        self.assertTrue(
            portmapper.cli_option_present(["--timeout=0.4"], "-T", "--timeout")
        )
        self.assertFalse(
            portmapper.cli_option_present(["--timeoutx", "0.4"], "-T", "--timeout")
        )

        args = argparse.Namespace(
            profile="stealth", timeout="1.0", concurrency="100", delay="0", jitter="0"
        )
        portmapper.apply_profile(args, ["--profile", "stealth"])
        self.assertEqual(args.timeout, "2.0")
        self.assertEqual(args.concurrency, "25")
        self.assertEqual(args.delay, "0.2")
        self.assertEqual(args.jitter, "0.3")

        explicit = argparse.Namespace(
            profile="stealth", timeout="1.0", concurrency="100", delay="0", jitter="0"
        )
        portmapper.apply_profile(
            explicit,
            ["--profile", "stealth", "-T", "9", "-c", "7", "--delay", "0.05", "--jitter", "0.1"],
        )
        self.assertEqual(explicit.timeout, "1.0")
        self.assertEqual(explicit.concurrency, "100")
        self.assertEqual(explicit.delay, "0")
        self.assertEqual(explicit.jitter, "0")


class TestHostnameTargets(unittest.TestCase):
    def test_hostname_validation(self) -> None:
        for valid in ["example.com", "sub.example.co.uk", "localhost", "a-b.example.com"]:
            with self.subTest(valid=valid):
                self.assertTrue(portmapper._is_valid_hostname(valid))
        for invalid in [
            "invalid-target",
            "-bad.example.com",
            "bad-.example.com",
            "bad..example.com",
            "bad_host.example.com",
            "a" * 64 + ".example.com",
            "",
        ]:
            with self.subTest(invalid=invalid):
                self.assertFalse(portmapper._is_valid_hostname(invalid))

    def test_domain_resolution_dedup_and_family(self) -> None:
        answers = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.5", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.5", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::5", 0, 0, 0)),
        ]
        with mock.patch("portmapper.socket.getaddrinfo", return_value=answers) as lookup:
            domain = portmapper._resolve_domain_target("example.com")
            self.assertEqual(
                [str(address) for address in domain.hosts()],
                ["192.0.2.5", "2001:db8::5"],
            )
            self.assertTrue(domain.contains(ipaddress.ip_address("192.0.2.5")))
            self.assertFalse(domain.contains(ipaddress.ip_address("192.0.2.6")))
            lookup.assert_called_once_with(
                "example.com", None, socket.AF_UNSPEC, socket.SOCK_STREAM
            )

        with mock.patch(
            "portmapper.socket.getaddrinfo",
            return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.5", 0))],
        ) as lookup:
            nets, total = portmapper.parse_targets(
                ["example.com"], family=socket.AF_INET
            )
            self.assertEqual(total, 1)
            self.assertEqual([str(host) for host in portmapper.iter_target_hosts(nets)], ["192.0.2.5"])
            lookup.assert_called_once_with(
                "example.com", None, socket.AF_INET, socket.SOCK_STREAM
            )

    def test_family_filters_ip_literals(self) -> None:
        with self.assertRaises(portmapper.InputError):
            portmapper.parse_targets(["127.0.0.1"], family=socket.AF_INET6)
        with self.assertRaises(portmapper.InputError):
            portmapper.parse_targets(["::1"], family=socket.AF_INET)
        nets, total = portmapper.parse_targets(["127.0.0.1"], family=socket.AF_INET)
        self.assertEqual(total, 1)
        self.assertEqual([str(host) for host in portmapper.iter_target_hosts(nets)], ["127.0.0.1"])


class TestServiceDetection(unittest.TestCase):
    def test_http_summary_extracts_status_server_and_title(self) -> None:
        details = portmapper.ServiceDetails()
        raw = (
            b"HTTP/1.1 404 Not Found\r\n"
            b"Server: nginx/1.24.0\r\n\r\n"
            b"<html><title>Hello &amp; welcome</title></html>"
        )
        portmapper._http_summary(raw, details)
        self.assertEqual(details.http_status, 404)
        self.assertEqual(details.product, "nginx")
        self.assertEqual(details.version, "1.24.0")
        self.assertEqual(details.http_title, "Hello & welcome")

        long_details = portmapper.ServiceDetails()
        portmapper._http_summary(
            b"HTTP/1.0 200 OK\r\n\r\n<title>" + b"x" * 200 + b"</title>",
            long_details,
        )
        self.assertEqual(len(long_details.http_title), 120)
        self.assertTrue(long_details.http_title.endswith("..."))

    def test_software_banner_extraction(self) -> None:
        self.assertEqual(
            portmapper._split_software_banner("SSH-2.0-OpenSSH_9.6p1"),
            ("OpenSSH", "9.6p1"),
        )
        self.assertEqual(
            portmapper._split_software_banner("220 ProFTPD 1.3.8 Server ready"),
            ("ProFTPD", "1.3.8"),
        )
        self.assertEqual(
            portmapper._split_software_banner("vsFTPd 3.0.5"),
            ("vsFTPd", "3.0.5"),
        )
        self.assertEqual(
            portmapper._split_software_banner("220 mail.example.com ESMTP Postfix"),
            ("Postfix", ""),
        )
        self.assertEqual(portmapper._split_software_banner("hello"), ("", ""))

    def test_certificate_name_and_decode(self) -> None:
        subject = ((("commonName", "example.com"),), (("organizationName", "Acme"),))
        self.assertEqual(portmapper._cert_name(subject), "example.com, Acme")
        self.assertEqual(portmapper._cert_name(None), "")
        self.assertIsNone(portmapper.decode_peer_certificate(b""))

        decoded = {
            "subject": subject,
            "issuer": subject,
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Jan  1 00:00:00 2027 GMT",
            "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
        }
        with mock.patch.object(
            portmapper.ssl._ssl, "_test_decode_cert", return_value=decoded
        ):
            cert = portmapper.decode_peer_certificate(b"dummy-der")
        self.assertIsNotNone(cert)
        assert cert is not None
        self.assertEqual(cert.subject, "example.com, Acme")
        self.assertEqual(cert.issuer, "example.com, Acme")
        self.assertEqual(cert.sans, ("example.com", "www.example.com"))
        self.assertTrue(cert.self_signed)
        self.assertIsNotNone(cert.days_left)

    def test_inspect_open_socket_http_known_port(self) -> None:
        response = (
            b"HTTP/1.1 200 OK\r\n"
            b"Server: Apache/2.4.58\r\n\r\n"
            b"<title>Lab status</title>"
        )
        sock = _FakeSocket([response, b""])
        details = portmapper._inspect_open_socket(
            sock, "127.0.0.1", 8080, 0.5, service_detect=True
        )
        self.assertEqual(details.http_status, 200)
        self.assertEqual((details.product, details.version), ("Apache", "2.4.58"))
        self.assertEqual(details.http_title, "Lab status")
        self.assertIn(b"GET / HTTP/1.0", sock.sent[0])

    def test_inspect_open_socket_http_fallback_on_unknown_port(self) -> None:
        response = b"HTTP/1.0 200 OK\r\nServer: SimpleHTTP/0.6\r\n\r\n<title>Files</title>"
        sock = _FakeSocket([b"", response, b""])
        details = portmapper._inspect_open_socket(
            sock, "127.0.0.1", 8765, 0.5, service_detect=True
        )
        self.assertEqual(details.http_status, 200)
        self.assertEqual((details.product, details.version), ("SimpleHTTP", "0.6"))
        self.assertEqual(details.http_title, "Files")
        self.assertTrue(any(b"GET / HTTP" in item for item in sock.sent))

    def test_inspect_open_socket_protocol_fingerprints(self) -> None:
        redis = portmapper._inspect_open_socket(
            _FakeSocket([b"+PONG\r\n", b"$24\r\nredis_version:7.2.4\r\n"]),
            "127.0.0.1",
            6379,
            0.5,
            service_detect=True,
        )
        self.assertEqual((redis.product, redis.version), ("Redis", "7.2.4"))

        memcached = portmapper._inspect_open_socket(
            _FakeSocket([b"VERSION 1.6.21\r\n"]),
            "127.0.0.1",
            11211,
            0.5,
            service_detect=True,
        )
        self.assertEqual((memcached.product, memcached.version), ("Memcached", "1.6.21"))

        mysql = portmapper._inspect_open_socket(
            _FakeSocket([b"\x4a\x00\x00\x00\x0a8.0.36\x00rest"]),
            "127.0.0.1",
            3306,
            0.5,
            service_detect=True,
        )
        self.assertEqual((mysql.product, mysql.version), ("MySQL", "8.0.36"))

        vnc = portmapper._inspect_open_socket(
            _FakeSocket([b"RFB 003.008\n"]),
            "127.0.0.1",
            5900,
            0.5,
            service_detect=True,
        )
        self.assertEqual((vnc.product, vnc.version), ("VNC", "003.008"))

        ssh = portmapper._inspect_open_socket(
            _FakeSocket([b"SSH-2.0-OpenSSH_9.6p1\r\n"]),
            "127.0.0.1",
            22,
            0.5,
            service_detect=True,
        )
        self.assertEqual((ssh.product, ssh.version), ("OpenSSH", "9.6p1"))

    def test_inspect_open_socket_tls_certificate(self) -> None:
        fake_ssock = mock.MagicMock()
        fake_ssock.__enter__.return_value = fake_ssock
        fake_ssock.version.return_value = "TLSv1.3"
        fake_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        fake_ssock.recv.return_value = b""
        fake_ssock.getpeercert.return_value = b"der-cert"
        fake_ctx = mock.MagicMock()
        fake_ctx.wrap_socket.return_value = fake_ssock
        cert = portmapper.TLSCertInfo(subject="example.com", days_left=42)

        with mock.patch(
            "portmapper.ssl.create_default_context", return_value=fake_ctx
        ), mock.patch(
            "portmapper.decode_peer_certificate", return_value=cert
        ) as decode:
            details = portmapper._inspect_open_socket(
                _FakeSocket([]),
                "127.0.0.1",
                443,
                0.5,
                service_detect=True,
                tls_cert=True,
            )
        self.assertEqual(details.tls, "TLSv1.3 (TLS_AES_256_GCM_SHA384)")
        self.assertIs(details.cert, cert)
        decode.assert_called_once_with(b"der-cert")

    def test_probe_propagates_service_details(self) -> None:
        class _Conn:
            def __enter__(self) -> "_Conn":
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def settimeout(self, _timeout: float) -> None:
                return None

            def connect(self, _address: tuple[str, int]) -> None:
                return None

        details = portmapper.ServiceDetails(
            banner="SSH-2.0-OpenSSH_9.6p1",
            tls="TLSv1.3 (cipher)",
            product="OpenSSH",
            version="9.6p1",
            http_status=200,
            http_title="Lab",
            cert=portmapper.TLSCertInfo(subject="example.com"),
        )
        with mock.patch("portmapper.socket.socket", return_value=_Conn()), mock.patch(
            "portmapper._inspect_open_socket", return_value=details
        ):
            result = portmapper.probe_tcp_port(
                "127.0.0.1",
                22,
                socket.AF_INET,
                0.5,
                threading.Event(),
                grab_banner=True,
                service_detect=True,
                tls_cert=True,
            )
        self.assertEqual(result.status, "open")
        self.assertEqual(result.banner, details.banner)
        self.assertEqual(result.tls, details.tls)
        self.assertEqual(result.product, "OpenSSH")
        self.assertEqual(result.version, "9.6p1")
        self.assertEqual(result.http_status, 200)
        self.assertEqual(result.http_title, "Lab")
        self.assertIs(result.cert, details.cert)


class TestPacingRetriesAndAsync(unittest.TestCase):
    def test_rate_limiter_and_jitter(self) -> None:
        limiter = portmapper.RateLimiter(0.0)
        self.assertTrue(limiter.acquire(threading.Event()))

        paced = portmapper.RateLimiter(500.0)
        stop = threading.Event()
        self.assertTrue(paced.acquire(stop))
        stop.set()
        self.assertFalse(paced.acquire(stop))

        for _ in range(50):
            delay = portmapper.jittered_delay(0.2, 0.5)
            self.assertGreaterEqual(delay, 0.1)
            self.assertLessEqual(delay, 0.3)
        self.assertEqual(portmapper.jittered_delay(0.0, 0.5), 0.0)

    def test_async_rate_limiter(self) -> None:
        async def run() -> float:
            limiter = portmapper.AsyncRateLimiter(500.0)
            start = time.monotonic()
            await limiter.acquire()
            await limiter.acquire()
            await limiter.acquire()
            return time.monotonic() - start

        self.assertGreaterEqual(asyncio.run(run()), 0.002)
        asyncio.run(portmapper.AsyncRateLimiter(0.0).acquire())

    def test_probe_retries_only_filtered_results(self) -> None:
        calls: list[dict[str, object]] = []

        def fake_probe(*_args: object, **kwargs: object) -> portmapper.ProbeResult:
            calls.append(kwargs)
            if len(calls) == 1:
                return portmapper.ProbeResult(ip="127.0.0.1", port=80, status="filtered")
            return portmapper.ProbeResult(ip="127.0.0.1", port=80, status="open")

        with mock.patch("portmapper.probe_tcp_port", side_effect=fake_probe):
            result = portmapper._probe_with_retries(
                "127.0.0.1",
                80,
                socket.AF_INET,
                0.1,
                threading.Event(),
                False,
                1,
                True,
                True,
            )
        self.assertEqual(result.status, "open")
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["service_detect"], True)
        self.assertEqual(calls[0]["tls_cert"], True)

    def test_async_probe_and_engine(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        port = server.getsockname()[1]
        try:
            result = asyncio.run(
                portmapper.probe_tcp_port_async(
                    "127.0.0.1", port, socket.AF_INET, 0.5, threading.Event()
                )
            )
            self.assertEqual(result.status, "open")
            self.assertIsNotNone(result.latency_ms)

            nets, total = portmapper.parse_targets(["127.0.0.1"])
            report = portmapper.scan_targets(
                networks=nets,
                target_labels=["127.0.0.1"],
                ports=[port],
                timeout=0.5,
                concurrency=4,
                total_hosts=total,
                engine="asyncio",
                show_progress=False,
            )
            self.assertEqual(report.engine, "asyncio")
            self.assertEqual(report.hosts["127.0.0.1"].open_ports[0].port, port)
        finally:
            server.close()

    def test_async_probe_detail_path(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        port = server.getsockname()[1]
        stop = threading.Event()

        def serve() -> None:
            server.settimeout(0.1)
            while not stop.is_set():
                try:
                    conn, _ = server.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    try:
                        conn.sendall(b"SSH-2.0-OpenSSH_9.6p1\r\n")
                    except OSError:
                        pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            result = asyncio.run(
                portmapper.probe_tcp_port_async(
                    "127.0.0.1",
                    port,
                    socket.AF_INET,
                    0.5,
                    threading.Event(),
                    grab_banner=True,
                    service_detect=True,
                )
            )
        finally:
            stop.set()
            thread.join(timeout=1.0)
            server.close()
        self.assertEqual(result.status, "open")
        self.assertIn("SSH-2.0-OpenSSH_9.6p1", result.banner)
        self.assertEqual((result.product, result.version), ("OpenSSH", "9.6p1"))

    def test_async_probe_closed_port(self) -> None:
        port = _closed_port()
        result = asyncio.run(
            portmapper.probe_tcp_port_async(
                "127.0.0.1", port, socket.AF_INET, 0.3, threading.Event()
            )
        )
        self.assertEqual(result.status, "closed")

    def test_invalid_engine_rejected(self) -> None:
        nets, total = portmapper.parse_targets(["127.0.0.1"])
        with self.assertRaises(portmapper.InputError):
            portmapper.scan_targets(
                networks=nets,
                target_labels=["127.0.0.1"],
                ports=[80],
                timeout=0.1,
                concurrency=1,
                total_hosts=total,
                engine="magic",
            )


class TestDiffAndReports(unittest.TestCase):
    def test_baseline_loading_and_no_change_diff(self) -> None:
        report = _open_report()
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "baseline.json"
            path.write_text(portmapper.format_json_report(report), encoding="utf-8")
            baseline = portmapper.load_diff_baseline(str(path))
            self.assertEqual(
                baseline[("10.0.0.1", 22)], ("ssh", "", "", "", "", "", "")
            )
            diff = portmapper.compute_diff(report, baseline, str(path))
            self.assertEqual(diff.total_changes, 0)

            bad_json = Path(tmpdir) / "bad.json"
            bad_json.write_text("{oops", encoding="utf-8")
            with self.assertRaises(portmapper.InputError):
                portmapper.load_diff_baseline(str(bad_json))

            empty_hosts = Path(tmpdir) / "empty.json"
            empty_hosts.write_text('{"hosts": []}', encoding="utf-8")
            self.assertEqual(portmapper.load_diff_baseline(str(empty_hosts)), {})
            empty_diff = portmapper.compute_diff(
                report, {}, str(empty_hosts)
            )
            self.assertEqual(empty_diff.new_ports, [("10.0.0.1", 22)])

            mixed = Path(tmpdir) / "mixed.json"
            mixed.write_text(
                json.dumps(
                    {
                        "hosts": [
                            {"ip": "not-an-ip", "open_ports": [{"port": 22}]},
                            {
                                "ip": "10.0.0.1",
                                "open_ports": [{"port": 22, "service": "ssh"}],
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            mixed_baseline = portmapper.load_diff_baseline(str(mixed))
            self.assertNotIn(("not-an-ip", 22), mixed_baseline)
            self.assertIn(("10.0.0.1", 22), mixed_baseline)

            not_report = Path(tmpdir) / "list.json"
            not_report.write_text("[]", encoding="utf-8")
            with self.assertRaises(portmapper.InputError):
                portmapper.load_diff_baseline(str(not_report))

            with self.assertRaises(portmapper.InputError):
                portmapper.load_diff_baseline(str(Path(tmpdir) / "missing.json"))
            with self.assertRaises(portmapper.InputError):
                portmapper.load_diff_baseline(tmpdir)

    def test_diff_computation_and_formatting(self) -> None:
        descriptor_baseline = {
            ("10.0.0.1", 22): ("ssh", "OpenSSH", "9.6", "", "", "", ""),
            ("10.0.0.2", 443): ("https", "nginx", "1.24", "", "", "", ""),
        }
        report = portmapper.ScanReport(
            targets=["10.0.0.1"],
            ports=[22, 80],
            timeout=0.5,
            concurrency=10,
            started_at="2026-12-03 00:00:00 UTC",
            elapsed_seconds=0.12,
            hosts_scanned=1,
            interrupted=False,
            hosts={
                "10.0.0.1": portmapper.HostScanResult(
                    ip="10.0.0.1",
                    open_ports=[
                        portmapper.OpenPort(
                            port=22,
                            service="ssh",
                            product="OpenSSH",
                            version="9.5",
                        ),
                        portmapper.OpenPort(
                            port=80,
                            service="http",
                            http_status=200,
                            http_title="<script>alert(1)</script>",
                        ),
                    ],
                )
            },
        )
        diff = portmapper.compute_diff(report, descriptor_baseline, "baseline.json")
        self.assertEqual(diff.new_ports, [("10.0.0.1", 80)])
        self.assertEqual(diff.removed_ports, [("10.0.0.2", 443)])
        self.assertEqual(diff.changed_ports, [("10.0.0.1", 22)])

        text = portmapper.format_text_report(report, diff=diff)
        self.assertIn("[+] NEW      10.0.0.1:80/tcp", text)
        self.assertIn("[-] REMOVED  10.0.0.2:443/tcp", text)
        self.assertIn("[~] CHANGED  10.0.0.1:22/tcp", text)
        self.assertIn("[NEW]", text)
        self.assertIn("[CHANGED]", text)

        payload = json.loads(portmapper.format_json_report(report, diff=diff))
        self.assertEqual(payload["diff"]["new_ports"], [{"ip": "10.0.0.1", "port": 80}])
        entries = {item["port"]: item for item in payload["hosts"][0]["open_ports"]}
        self.assertEqual(entries[80]["change"], "new")
        self.assertEqual(entries[22]["change"], "changed")

        rows = list(csv.DictReader(io.StringIO(portmapper.format_csv_report(report, diff=diff))))
        changes = {int(row["port"]): row["change"] for row in rows}
        self.assertEqual(changes[80], "new")
        self.assertEqual(changes[22], "changed")

        markdown = portmapper.format_markdown_report(report, diff=diff)
        self.assertIn("**NEW**", markdown)
        self.assertIn("**REMOVED**", markdown)
        self.assertIn("**CHANGED**", markdown)

        html_text = portmapper.format_html_report(report, diff=diff)
        self.assertIn("<!DOCTYPE html>", html_text)
        self.assertIn('id="search"', html_text)
        self.assertIn("badge-new", html_text)
        self.assertIn("badge-removed", html_text)
        self.assertIn("badge-changed", html_text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_text)
        self.assertNotIn("<script>alert(1)</script>", html_text)


class TestV2MainWiring(unittest.TestCase):
    def test_config_file_applies_defaults_and_cli_wins(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            config_path = Path(tmpdir) / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "targets": ["127.0.0.1"],
                        "ports": "22",
                        "timeout": 0.2,
                        "concurrency": 2,
                        "no_color": True,
                        "no_progress": True,
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch(
                "portmapper.scan_targets", side_effect=lambda **_kwargs: _empty_report([22])
            ) as scan:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                    io.StringIO()
                ):
                    code = portmapper.main(["--config", str(config_path)])
            self.assertEqual(code, 0)
            kwargs = scan.call_args.kwargs
            self.assertEqual(kwargs["ports"], [22])
            self.assertEqual(kwargs["timeout"], 0.2)
            self.assertEqual(kwargs["concurrency"], 2)

            with mock.patch(
                "portmapper.scan_targets", side_effect=lambda **_kwargs: _empty_report([80])
            ) as scan:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                    io.StringIO()
                ):
                    code = portmapper.main(
                        ["--config", str(config_path), "-T", "0.9", "-c", "3", "-p", "80"]
                    )
            self.assertEqual(code, 0)
            kwargs = scan.call_args.kwargs
            self.assertEqual(kwargs["ports"], [80])
            self.assertEqual(kwargs["timeout"], 0.9)
            self.assertEqual(kwargs["concurrency"], 3)

    def test_profile_and_new_scan_flags_are_wired(self) -> None:
        with mock.patch(
            "portmapper.scan_targets", side_effect=lambda **_kwargs: _empty_report()
        ) as scan:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                io.StringIO()
            ):
                code = portmapper.main(
                    [
                        "127.0.0.1",
                        "-p",
                        "80",
                        "--profile",
                        "aggressive",
                        "--no-color",
                        "--no-progress",
                    ]
                )
        self.assertEqual(code, 0)
        kwargs = scan.call_args.kwargs
        self.assertEqual(kwargs["timeout"], 0.5)
        self.assertEqual(kwargs["concurrency"], 500)

        with mock.patch(
            "portmapper.scan_targets", side_effect=lambda **_kwargs: _empty_report()
        ) as scan:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                io.StringIO()
            ):
                code = portmapper.main(
                    [
                        "127.0.0.1",
                        "-p",
                        "22,80",
                        "--exclude-ports",
                        "22",
                        "--engine",
                        "asyncio",
                        "--rate",
                        "250",
                        "--jitter",
                        "0.2",
                        "--retries",
                        "2",
                        "--no-color",
                        "--no-progress",
                    ]
                )
        self.assertEqual(code, 0)
        kwargs = scan.call_args.kwargs
        self.assertEqual(kwargs["ports"], [80])
        self.assertEqual(kwargs["excluded_ports"], [22])
        self.assertEqual(kwargs["engine"], "asyncio")
        self.assertEqual(kwargs["rate"], 250.0)
        self.assertEqual(kwargs["jitter"], 0.2)
        self.assertEqual(kwargs["retries"], 2)

    def test_multi_format_output_and_fail_on_open(self) -> None:
        report = _open_report(service="http", port=80)
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir) / "scan"
            stdout = io.StringIO()
            with mock.patch(
                "portmapper.scan_targets", side_effect=lambda **_kwargs: report
            ), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(
                io.StringIO()
            ):
                code = portmapper.main(
                    [
                        "10.0.0.1",
                        "-p",
                        "80",
                        "--format",
                        "html,json,csv,md,text",
                        "-o",
                        str(base),
                        "--no-color",
                        "--no-progress",
                    ]
                )
            self.assertEqual(code, 0)
            for suffix in [".html", ".json", ".csv", ".md", ".txt"]:
                self.assertTrue((Path(str(base) + suffix)).exists(), suffix)
            self.assertEqual(
                stdout.getvalue().count("Results saved to"), 5
            )
            self.assertIn("<!DOCTYPE html>", (Path(str(base) + ".html")).read_text(encoding="utf-8"))
            parsed = json.loads((Path(str(base) + ".json")).read_text(encoding="utf-8"))
            self.assertEqual(parsed["summary"]["open_ports_found"], 1)
            self.assertIn("PortMapper v2.0.0", (Path(str(base) + ".txt")).read_text(encoding="utf-8"))
            self.assertIn("# PortMapper v2.0.0", (Path(str(base) + ".md")).read_text(encoding="utf-8"))

            with mock.patch(
                "portmapper.scan_targets", side_effect=lambda **_kwargs: report
            ), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                io.StringIO()
            ):
                fail_code = portmapper.main(
                    ["10.0.0.1", "-p", "80", "--fail-on-open", "--no-color", "--no-progress"]
                )
            self.assertEqual(fail_code, 3)

            with mock.patch(
                "portmapper.scan_targets", side_effect=lambda **_kwargs: _empty_report([80])
            ), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(
                io.StringIO()
            ):
                ok_code = portmapper.main(
                    ["10.0.0.1", "-p", "80", "--fail-on-open", "--no-color", "--no-progress"]
                )
            self.assertEqual(ok_code, 0)

    def test_diff_mode_from_cli(self) -> None:
        baseline_report = portmapper.ScanReport(
            targets=["10.0.0.1"],
            ports=[22, 443],
            timeout=0.5,
            concurrency=10,
            started_at="2026-12-03 00:00:00 UTC",
            elapsed_seconds=0.1,
            hosts_scanned=1,
            interrupted=False,
            hosts={
                "10.0.0.1": portmapper.HostScanResult(
                    ip="10.0.0.1",
                    open_ports=[
                        portmapper.OpenPort(port=22, service="ssh", product="OpenSSH", version="9.6"),
                        portmapper.OpenPort(port=443, service="https"),
                    ],
                )
            },
        )
        current_report = portmapper.ScanReport(
            targets=["10.0.0.1"],
            ports=[22, 80],
            timeout=0.5,
            concurrency=10,
            started_at="2026-12-03 00:00:00 UTC",
            elapsed_seconds=0.1,
            hosts_scanned=1,
            interrupted=False,
            hosts={
                "10.0.0.1": portmapper.HostScanResult(
                    ip="10.0.0.1",
                    open_ports=[
                        portmapper.OpenPort(port=22, service="ssh", product="OpenSSH", version="9.5"),
                        portmapper.OpenPort(port=80, service="http"),
                    ],
                )
            },
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            baseline_path = Path(tmpdir) / "baseline.json"
            baseline_path.write_text(
                portmapper.format_json_report(baseline_report), encoding="utf-8"
            )
            stdout = io.StringIO()
            with mock.patch(
                "portmapper.scan_targets", side_effect=lambda **_kwargs: current_report
            ), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(
                io.StringIO()
            ):
                code = portmapper.main(
                    [
                        "10.0.0.1",
                        "-p",
                        "22,80",
                        "--diff",
                        str(baseline_path),
                        "--no-color",
                        "--no-progress",
                    ]
                )
            self.assertEqual(code, 0)
            output = stdout.getvalue()
            self.assertIn("Changes vs Baseline:", output)
            self.assertIn("NEW      10.0.0.1:80/tcp", output)
            self.assertIn("REMOVED  10.0.0.1:443/tcp", output)
            self.assertIn("CHANGED  10.0.0.1:22/tcp", output)


class TestV2SubprocessCLI(unittest.TestCase):
    def test_version_reports_2_0_0(self) -> None:
        proc = subprocess.run(
            [sys.executable, "portmapper.py", "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("PortMapper 2.0.0", proc.stdout)

    def test_invalid_format_returns_clean_error(self) -> None:
        proc = subprocess.run(
            [sys.executable, "portmapper.py", "127.0.0.1", "--format", "pdf"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Invalid format", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main()
