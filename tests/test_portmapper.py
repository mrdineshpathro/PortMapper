import contextlib
import csv
import errno
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import portmapper


class TestBannerAndHelp(unittest.TestCase):
    def test_banner_contains_required_metadata_and_reminder(self) -> None:
        banner = portmapper.render_banner(portmapper.Palette(enabled=False))
        self.assertIn("Tool: PortMapper", banner)
        self.assertIn("GitHub: https://github.com/mrdineshpathro", banner)
        self.assertIn("Instagram: https://www.instagram.com/mr_dineshpatro", banner)
        self.assertIn("Support: https://buymeacoffee.com/mrdineshpathro", banner)
        self.assertIn("Scan only systems you own or have explicit permission to test", banner)

    def test_help_displays_banner_and_examples(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = portmapper.main(["--help"])
        output = stdout.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Tool: PortMapper", output)
        self.assertIn("Example Commands:", output)
        self.assertIn("--ports", output)
        self.assertIn("--timeout", output)
        self.assertIn("--concurrency", output)
        self.assertIn("--output", output)
        self.assertIn("--banner", output)
        self.assertIn("--rdns", output)
        self.assertIn("--discover", output)
        self.assertIn("--input-list", output)
        self.assertIn("--exclude", output)


class TestInputParsing(unittest.TestCase):
    def test_parse_single_ip_cidr_and_ip_ranges(self) -> None:
        nets, count = portmapper.parse_targets(["192.168.1.10"])
        self.assertEqual(count, 1)
        self.assertEqual([str(h) for h in portmapper.iter_target_hosts(nets)], ["192.168.1.10"])

        nets, count = portmapper.parse_targets(["192.168.1.0/29"])
        self.assertEqual(count, 6)
        self.assertEqual(
            [str(h) for h in portmapper.iter_target_hosts(nets)],
            [f"192.168.1.{i}" for i in range(1, 7)],
        )

        nets, count = portmapper.parse_targets(["192.168.1.0/31"])
        self.assertEqual(count, 2)
        self.assertEqual(
            [str(h) for h in portmapper.iter_target_hosts(nets)],
            ["192.168.1.0", "192.168.1.1"],
        )

        nets, count = portmapper.parse_targets(["192.168.1.10-192.168.1.13"])
        self.assertEqual(count, 4)
        self.assertEqual(
            [str(h) for h in portmapper.iter_target_hosts(nets)],
            ["192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.13"],
        )

        nets, count = portmapper.parse_targets(["192.168.1.20-23"])
        self.assertEqual(count, 4)
        self.assertEqual(
            [str(h) for h in portmapper.iter_target_hosts(nets)],
            ["192.168.1.20", "192.168.1.21", "192.168.1.22", "192.168.1.23"],
        )

    def test_parse_ipv6_and_overlapping_dedup(self) -> None:
        nets, count = portmapper.parse_targets(["::1"])
        self.assertEqual(count, 1)
        self.assertEqual([str(h) for h in portmapper.iter_target_hosts(nets)], ["::1"])

        nets, count = portmapper.parse_targets(["192.168.1.0/29,192.168.1.3"])
        self.assertEqual(count, 6)
        self.assertEqual(len(list(portmapper.iter_target_hosts(nets))), 6)

    def test_exclusions_and_input_file(self) -> None:
        exclusions = portmapper.parse_exclusions(["192.168.1.1,192.168.1.4-5"])
        nets, count = portmapper.parse_targets(["192.168.1.0/29"], exclusions=exclusions)
        self.assertEqual(count, 3)
        self.assertEqual(
            [str(h) for h in portmapper.iter_target_hosts(nets, exclusions=exclusions)],
            ["192.168.1.2", "192.168.1.3", "192.168.1.6"],
        )

        with self.assertRaises(portmapper.InputError):
            all_excl = portmapper.parse_exclusions(["192.168.1.0/24"])
            portmapper.parse_targets(["192.168.1.10"], exclusions=all_excl)

        with tempfile.TemporaryDirectory() as tmpdir:
            tfile = Path(tmpdir) / "targets.txt"
            tfile.write_text(
                "# Authorized lab targets\n"
                "127.0.0.1\n"
                "192.168.1.10, 192.168.1.11 # inline comment\n\n",
                encoding="utf-8",
            )
            loaded = portmapper.load_targets_from_file(str(tfile))
            self.assertEqual(loaded, ["127.0.0.1", "192.168.1.10", "192.168.1.11"])

            with self.assertRaises(portmapper.InputError):
                portmapper.load_targets_from_file(str(Path(tmpdir) / "missing.txt"))
            with self.assertRaises(portmapper.InputError):
                portmapper.load_targets_from_file(tmpdir)

    def test_invalid_targets_rejected(self) -> None:
        invalid_cases = [
            [],
            [""],
            ["999.999.999.999"],
            ["192.168.1.0/99"],
            ["not_an_ip"],
            ["192.168.1.1,"],
            ["fe80::1%eth0"],
            ["192.168.1.20-10"],
            ["192.168.1.1-300"],
            ["192.168.1.1-::1"],
            ["192.168.1.1-"],
        ]
        for raw in invalid_cases:
            with self.subTest(raw=raw):
                with self.assertRaises(portmapper.InputError):
                    portmapper.parse_targets(raw)

    def test_large_cidr_guard(self) -> None:
        with self.assertRaises(portmapper.InputError):
            portmapper.parse_targets(["10.0.0.0/8"], allow_large=False)

        nets, count = portmapper.parse_targets(["10.0.0.0/8"], allow_large=True)
        self.assertEqual(len(nets), 1)
        self.assertEqual(count, 16777214)

    def test_parse_ports_valid_and_presets(self) -> None:
        self.assertEqual(portmapper.parse_ports(None), sorted(portmapper.COMMON_PORTS))
        self.assertEqual(portmapper.parse_ports("common"), sorted(portmapper.COMMON_PORTS))
        self.assertEqual(len(portmapper.parse_ports("top100")), 100)
        self.assertEqual(portmapper.parse_ports("web"), sorted(portmapper.PORT_PRESETS["web"]))
        self.assertEqual(portmapper.parse_ports("db"), sorted(portmapper.PORT_PRESETS["db"]))
        self.assertEqual(portmapper.parse_ports("admin"), sorted(portmapper.PORT_PRESETS["admin"]))
        self.assertEqual(
            portmapper.parse_ports("admin,8080"),
            sorted(set(portmapper.PORT_PRESETS["admin"]) | {8080}),
        )
        self.assertEqual(portmapper.parse_ports("80"), [80])
        self.assertEqual(portmapper.parse_ports("443,22,80,22"), [22, 80, 443])
        self.assertEqual(
            portmapper.parse_ports("20-23,80,8000-8002"),
            [20, 21, 22, 23, 80, 8000, 8001, 8002],
        )
        all_ports = portmapper.parse_ports("all")
        self.assertEqual(len(all_ports), 65535)
        self.assertEqual(all_ports[0], 1)
        self.assertEqual(all_ports[-1], 65535)

    def test_parse_ports_invalid(self) -> None:
        for bad in ["", "   ", "0", "65536", "100-50", "80-", "-80", "abc", "80,,443", "1-2-3"]:
            with self.subTest(bad=bad):
                with self.assertRaises(portmapper.InputError):
                    portmapper.parse_ports(bad)

    def test_parse_timeout_delay_and_concurrency(self) -> None:
        self.assertEqual(portmapper.parse_timeout("0.5"), 0.5)
        for bad_t in ["0", "-1", "nan", "inf", "abc"]:
            with self.assertRaises(portmapper.InputError):
                portmapper.parse_timeout(bad_t)

        self.assertEqual(portmapper.parse_delay("0"), 0.0)
        self.assertEqual(portmapper.parse_delay("0.05"), 0.05)
        for bad_d in ["-0.1", "nan", "inf", "slow"]:
            with self.assertRaises(portmapper.InputError):
                portmapper.parse_delay(bad_d)

        self.assertEqual(portmapper.parse_concurrency("50"), 50)
        for bad_c in ["0", "-5", "99999", "fast"]:
            with self.assertRaises(portmapper.InputError):
                portmapper.parse_concurrency(bad_c)


class TestScanningAndErrorHandling(unittest.TestCase):
    def test_live_loopback_scan_and_all_output_formats(self) -> None:
        srv1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            srv1.bind(("127.0.0.1", 0))
            srv1.listen(5)
            srv2.bind(("127.0.0.1", 0))
            srv2.listen(5)
            closed_probe.bind(("127.0.0.1", 0))
            closed_port = closed_probe.getsockname()[1]
            closed_probe.close()

            p1 = srv1.getsockname()[1]
            p2 = srv2.getsockname()[1]
            port_arg = f"{min(p1, p2)},{max(p1, p2)},{closed_port}"

            with tempfile.TemporaryDirectory() as tmpdir:
                txt_path = Path(tmpdir) / "report.txt"
                json_path = Path(tmpdir) / "report.json"
                csv_path = Path(tmpdir) / "report.csv"
                md_path = Path(tmpdir) / "report.md"

                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = portmapper.main(
                        [
                            "127.0.0.1",
                            "-p",
                            port_arg,
                            "-T",
                            "0.5",
                            "-c",
                            "10",
                            "--no-color",
                            "-o",
                            str(txt_path),
                        ]
                    )

                self.assertEqual(code, 0)
                out_text = stdout.getvalue()
                self.assertIn("Host: 127.0.0.1 (2 open ports)", out_text)
                self.assertIn(f"{p1}/tcp", out_text)
                self.assertIn(f"{p2}/tcp", out_text)
                self.assertNotIn(f"{closed_port}/tcp", out_text)
                self.assertTrue(txt_path.exists())
                file_text = txt_path.read_text(encoding="utf-8")
                self.assertIn(f"PortMapper v{portmapper.VERSION} Scan Report", file_text)
                self.assertIn(f"{p1}/tcp", file_text)

                with contextlib.redirect_stdout(io.StringIO()):
                    code2 = portmapper.main(
                        [
                            "-t",
                            "127.0.0.1",
                            "-p",
                            port_arg,
                            "--format",
                            "json",
                            "-o",
                            str(json_path),
                        ]
                    )
                self.assertEqual(code2, 0)
                parsed = json.loads(json_path.read_text(encoding="utf-8"))
                self.assertEqual(parsed["tool"], "PortMapper")
                self.assertEqual(parsed["version"], portmapper.VERSION)
                self.assertEqual(parsed["summary"]["hosts_scanned"], 1)
                self.assertEqual(parsed["summary"]["open_ports_found"], 2)
                found_ports = [item["port"] for item in parsed["hosts"][0]["open_ports"]]
                self.assertEqual(found_ports, sorted([p1, p2]))

                with contextlib.redirect_stdout(io.StringIO()):
                    code3 = portmapper.main(
                        [
                            "127.0.0.1",
                            "-p",
                            port_arg,
                            "--format",
                            "csv",
                            "-o",
                            str(csv_path),
                        ]
                    )
                self.assertEqual(code3, 0)
                with csv_path.open("r", encoding="utf-8", newline="") as handle:
                    rows = list(csv.DictReader(handle))
                self.assertEqual(len(rows), 2)
                self.assertEqual([int(r["port"]) for r in rows], sorted([p1, p2]))

                with contextlib.redirect_stdout(io.StringIO()):
                    code4 = portmapper.main(
                        [
                            "127.0.0.1",
                            "-p",
                            port_arg,
                            "--format",
                            "md",
                            "-o",
                            str(md_path),
                        ]
                    )
                self.assertEqual(code4, 0)
                md_text = md_path.read_text(encoding="utf-8")
                self.assertIn(f"# PortMapper v{portmapper.VERSION} Scan Report", md_text)
                self.assertIn(f"`{p1}/tcp`", md_text)
        finally:
            srv1.close()
            srv2.close()
            closed_probe.close()

    def test_live_banner_grabbing_and_sanitization(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]
        stop_srv = threading.Event()

        def _serve_banner() -> None:
            srv.settimeout(0.1)
            while not stop_srv.is_set():
                try:
                    conn, _ = srv.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    conn.sendall(b"\x1b[31mSSH-2.0-TestBanner_1.0\x1b[0m\r\n\x07")

        thread = threading.Thread(target=_serve_banner, daemon=True)
        thread.start()
        try:
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = portmapper.main(
                    ["127.0.0.1", "-p", str(port), "-b", "-T", "0.5", "--no-color"]
                )
            self.assertEqual(code, 0)
            out = stdout.getvalue()
            self.assertIn("BANNER / TLS", out)
            self.assertIn("SSH-2.0-TestBanner_1.0", out)
            self.assertNotIn("\x1b[31m", out)
        finally:
            stop_srv.set()
            thread.join(timeout=1.0)
            srv.close()

    def test_sanitize_banner_http_summary_and_truncation(self) -> None:
        raw_http = (
            b"HTTP/1.1 200 OK\r\n"
            b"Date: Wed, 02 Dec 2026 00:00:00 GMT\r\n"
            b"Server: nginx/1.24.0\r\n\r\n"
        )
        self.assertEqual(
            portmapper.sanitize_banner(raw_http),
            "HTTP/1.1 200 OK | Server: nginx/1.24.0",
        )
        long_banner = b"A" * 200
        cleaned = portmapper.sanitize_banner(long_banner, max_chars=20)
        self.assertEqual(len(cleaned), 20)
        self.assertTrue(cleaned.endswith("..."))

    def test_grouped_numeric_ip_sorting_and_rdns(self) -> None:
        nets, total = portmapper.parse_targets(["192.168.10.0/28"])

        def fake_probe(
            ip_str: str,
            port: int,
            family: int,
            timeout: float,
            stop_event: threading.Event,
            grab_banner: bool = False,
        ) -> portmapper.ProbeResult:
            if ip_str in ("192.168.10.10", "192.168.10.2") and port in (22, 80):
                return portmapper.ProbeResult(
                    ip=ip_str,
                    port=port,
                    status="open",
                    service=portmapper.resolve_service_name(port),
                    latency_ms=1.25,
                )
            return portmapper.ProbeResult(ip=ip_str, port=port, status="closed")

        def fake_gethostbyaddr(ip_str: str) -> tuple[str, list[str], list[str]]:
            if ip_str == "192.168.10.2":
                return ("app01.lab.local", [], [ip_str])
            raise socket.herror("Unknown host")

        with mock.patch("portmapper.probe_tcp_port", side_effect=fake_probe), mock.patch.dict(
            portmapper._RDNS_CACHE, {}, clear=True
        ), mock.patch("portmapper.socket.gethostbyaddr", side_effect=fake_gethostbyaddr):
            report = portmapper.scan_targets(
                networks=nets,
                target_labels=["192.168.10.0/28"],
                ports=[80, 22],
                timeout=0.1,
                concurrency=4,
                total_hosts=total,
                rdns=True,
                shuffle=True,
            )

        grouped_ips = [h.ip for h in report.hosts_with_open_ports]
        self.assertEqual(grouped_ips, ["192.168.10.2", "192.168.10.10"])
        rendered = portmapper.format_text_report(report)
        self.assertIn("192.168.10.2 (app01.lab.local)", rendered)
        self.assertLess(rendered.index("192.168.10.2"), rendered.index("192.168.10.10"))
        self.assertIn("22/tcp", rendered)
        self.assertIn("ssh", rendered)
        self.assertIn("80/tcp", rendered)
        self.assertIn("http", rendered)

    def test_host_discovery_presweep_skips_offline_hosts(self) -> None:
        nets, total = portmapper.parse_targets(["192.168.50.1-192.168.50.4"])
        probed: list[tuple[str, int]] = []

        def fake_probe(
            ip_str: str,
            port: int,
            family: int,
            timeout: float,
            stop_event: threading.Event,
            grab_banner: bool = False,
        ) -> portmapper.ProbeResult:
            probed.append((ip_str, port))
            if ip_str == "192.168.50.2" and port == 8080:
                return portmapper.ProbeResult(
                    ip=ip_str, port=port, status="open", service="http-alt", latency_ms=0.8
                )
            if ip_str == "192.168.50.2":
                return portmapper.ProbeResult(ip=ip_str, port=port, status="closed")
            return portmapper.ProbeResult(ip=ip_str, port=port, status="filtered")

        with mock.patch("portmapper.probe_tcp_port", side_effect=fake_probe):
            report = portmapper.scan_targets(
                networks=nets,
                target_labels=["192.168.50.1-192.168.50.4"],
                ports=[8080, 8443, 9000],
                timeout=0.1,
                concurrency=4,
                total_hosts=total,
                discover=True,
                ping_ports=[22, 80],
            )

        self.assertTrue(report.discover_used)
        self.assertEqual(report.discovered_alive_count, 1)
        self.assertEqual(report.skipped_offline_count, 3)
        self.assertEqual([h.ip for h in report.hosts_with_open_ports], ["192.168.50.2"])
        # Offline hosts should never be probed on the main scan ports (8080, 8443, 9000).
        self.assertNotIn(("192.168.50.1", 8080), probed)
        self.assertNotIn(("192.168.50.3", 8443), probed)

    def test_unreachable_host_handled_gracefully(self) -> None:
        nets, total = portmapper.parse_targets(["192.0.2.10"])
        calls = 0

        def fake_socket(*args: object, **kwargs: object) -> mock.MagicMock:
            nonlocal calls
            calls += 1
            sock = mock.MagicMock()
            sock.__enter__.return_value = sock
            sock.connect.side_effect = OSError(errno.EHOSTUNREACH, "No route to host")
            return sock

        with mock.patch("portmapper.socket.socket", side_effect=fake_socket):
            report = portmapper.scan_targets(
                networks=nets,
                target_labels=["192.0.2.10"],
                ports=[21, 22, 23, 80, 443],
                timeout=0.1,
                concurrency=1,
                total_hosts=total,
            )

        self.assertEqual(len(report.unreachable_hosts), 1)
        self.assertEqual(report.unreachable_hosts[0].ip, "192.0.2.10")
        self.assertEqual(calls, 1)
        rendered = portmapper.format_text_report(report)
        self.assertIn("Unreachable Hosts:", rendered)
        self.assertIn("192.0.2.10", rendered)

    def test_socket_permission_error_handled_gracefully(self) -> None:
        nets, total = portmapper.parse_targets(["192.168.1.50"])

        def fake_socket(*args: object, **kwargs: object) -> mock.MagicMock:
            sock = mock.MagicMock()
            sock.__enter__.return_value = sock
            sock.connect.side_effect = PermissionError(errno.EACCES, "Permission denied")
            return sock

        with mock.patch("portmapper.socket.socket", side_effect=fake_socket):
            report = portmapper.scan_targets(
                networks=nets,
                target_labels=["192.168.1.50"],
                ports=[80],
                timeout=0.1,
                concurrency=1,
                total_hosts=total,
            )

        self.assertEqual(len(report.permission_error_hosts), 1)
        rendered = portmapper.format_text_report(report)
        self.assertIn("Socket Permission Errors:", rendered)
        self.assertIn("Permission denied", rendered)

    def test_output_path_validation_and_permission_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            with self.assertRaises(portmapper.InputError):
                portmapper.validate_output_path(tmpdir)
            with self.assertRaises(portmapper.InputError):
                portmapper.validate_output_path(str(Path(tmpdir) / "missing_dir" / "out.txt"))

            target_file = Path(tmpdir) / "readonly.txt"
            target_file.write_text("existing", encoding="utf-8")
            with mock.patch("portmapper.os.access", return_value=False):
                stderr = io.StringIO()
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    code = portmapper.main(["127.0.0.1", "-o", str(target_file)])
                self.assertEqual(code, 1)
                self.assertIn("Permission Error", stderr.getvalue())

    def test_keyboard_interrupt_handled_gracefully(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()

        def fake_scan(*args: object, **kwargs: object) -> portmapper.ScanReport:
            return portmapper.ScanReport(
                targets=["127.0.0.1"],
                ports=[22, 80],
                timeout=0.5,
                concurrency=10,
                started_at="2026-12-02 00:00:00 UTC",
                elapsed_seconds=0.12,
                hosts_scanned=1,
                interrupted=True,
                hosts={
                    "127.0.0.1": portmapper.HostScanResult(
                        ip="127.0.0.1",
                        open_ports=[portmapper.OpenPort(port=22, service="ssh")],
                    )
                },
            )

        with mock.patch("portmapper.scan_targets", side_effect=fake_scan):
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = portmapper.main(["127.0.0.1", "-p", "22,80"])
        self.assertEqual(code, 130)
        self.assertIn("Scan interrupted by user", stdout.getvalue())
        self.assertIn("22/tcp", stdout.getvalue())

    def test_scan_targets_catches_keyboard_interrupt_in_wait(self) -> None:
        nets, total = portmapper.parse_targets(["127.0.0.1"])

        with mock.patch(
            "portmapper.concurrent.futures.wait", side_effect=KeyboardInterrupt()
        ):
            report = portmapper.scan_targets(
                networks=nets,
                target_labels=["127.0.0.1"],
                ports=[80, 443],
                timeout=0.1,
                concurrency=2,
                total_hosts=total,
            )

        self.assertTrue(report.interrupted)

    def test_concurrent_service_resolution_is_thread_safe(self) -> None:
        with mock.patch.dict(portmapper._SERVICE_CACHE, {}, clear=True):
            with portmapper.concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
                results = list(
                    pool.map(portmapper.resolve_service_name, [22, 80, 443, 8443] * 100)
                )
        expected = ["ssh", "http", "https", "https-alt"] * 100
        self.assertEqual(results, expected)

    def test_tls_metadata_capture_and_delay(self) -> None:
        fake_raw_sock = mock.MagicMock()
        fake_ssock = mock.MagicMock()
        fake_ssock.__enter__.return_value = fake_ssock
        fake_ssock.version.return_value = "TLSv1.3"
        fake_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        fake_ssock.recv.return_value = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4\r\n\r\n"

        fake_ctx = mock.MagicMock()
        fake_ctx.wrap_socket.return_value = fake_ssock

        with mock.patch("portmapper.ssl.create_default_context", return_value=fake_ctx):
            banner, tls_info = portmapper._grab_open_socket_info(
                fake_raw_sock, "127.0.0.1", 443, 0.5
            )
        self.assertEqual(tls_info, "TLSv1.3 (TLS_AES_256_GCM_SHA384)")
        self.assertEqual(banner, "HTTP/1.1 200 OK | Server: Apache/2.4")

        nets, total = portmapper.parse_targets(["127.0.0.1"])
        with mock.patch(
            "portmapper.probe_tcp_port",
            return_value=portmapper.ProbeResult(ip="127.0.0.1", port=80, status="closed"),
        ):
            report = portmapper.scan_targets(
                networks=nets,
                target_labels=["127.0.0.1"],
                ports=[80],
                timeout=0.1,
                concurrency=1,
                total_hosts=total,
                delay=0.01,
            )
        self.assertGreaterEqual(report.elapsed_seconds, 0.008)


class TestSubprocessCLI(unittest.TestCase):
    def test_cli_invalid_target_returns_nonzero_without_traceback(self) -> None:
        proc = subprocess.run(
            [sys.executable, "portmapper.py", "invalid-target"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("Tool: PortMapper", proc.stdout)
        self.assertIn("Input Error", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_cli_input_list_and_exclude_end_to_end(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)
        port = srv.getsockname()[1]
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                tfile = Path(tmpdir) / "targets.txt"
                tfile.write_text("127.0.0.1\n127.0.0.2\n", encoding="utf-8")
                proc = subprocess.run(
                    [
                        sys.executable,
                        "portmapper.py",
                        "-iL",
                        str(tfile),
                        "--exclude",
                        "127.0.0.2",
                        "-p",
                        str(port),
                        "-T",
                        "0.5",
                        "--no-color",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0)
                self.assertIn("Host: 127.0.0.1 (1 open port)", proc.stdout)
                self.assertNotIn("Host: 127.0.0.2", proc.stdout)
                self.assertIn("Hosts scanned:     1", proc.stdout)
                self.assertIn("Excluded:          127.0.0.2/32", proc.stdout)
        finally:
            srv.close()


if __name__ == "__main__":
    unittest.main()
