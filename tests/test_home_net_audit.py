"""home_net_audit 단위 테스트 (표준 라이브러리 unittest만 사용, 실제 네트워크는 건드리지 않음)."""

from __future__ import annotations

import io
import ipaddress
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import home_net_audit as hna

NET = ipaddress.IPv4Network("192.168.0.0/24")


def dev(
    ip: str,
    mac: str,
    ports: tuple[int, ...] | list[int] = (),
    hostname: str = "",
    local: bool = False,
) -> dict:
    return {
        "ip": ip,
        "mac": mac,
        "vendor": hna.lookup_vendor(mac),
        "hostname": hostname,
        "open_ports": list(ports),
        "is_local": local,
    }


class ParsePortsTests(unittest.TestCase):
    def test_default_ports(self) -> None:
        self.assertEqual(hna.parse_ports(None), sorted(hna.DEFAULT_PORTS))

    def test_list_and_range(self) -> None:
        self.assertEqual(hna.parse_ports("443, 22,8000-8002,22"), [22, 443, 8000, 8001, 8002])

    def test_bad_values_raise(self) -> None:
        for bad in ["abc", "0", "70000", "10-5", ",", "1-5000"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                hna.parse_ports(bad)


class ScanScopeTests(unittest.TestCase):
    def test_private_networks_allowed(self) -> None:
        for cidr in ["192.168.0.0/24", "10.0.0.0/22", "172.16.5.0/24", "169.254.1.0/24"]:
            with self.subTest(cidr=cidr):
                hna.validate_scan_network(ipaddress.IPv4Network(cidr))

    def test_public_and_special_networks_refused(self) -> None:
        for cidr in ["8.8.8.0/24", "1.1.1.1/32", "127.0.0.0/24", "224.0.0.0/24", "0.0.0.0/32"]:
            with self.subTest(cidr=cidr), self.assertRaises(ValueError):
                hna.validate_scan_network(ipaddress.IPv4Network(cidr))

    def test_too_large_refused(self) -> None:
        with self.assertRaises(ValueError):
            hna.validate_scan_network(ipaddress.IPv4Network("10.0.0.0/21"))

    def test_main_refuses_public_subnet_before_scanning(self) -> None:
        with (
            mock.patch.object(hna, "sweep_subnet") as sweep,
            mock.patch.object(hna, "fetch_public_ip") as pub,
        ):
            err = io.StringIO()
            with redirect_stderr(err):
                rc = hna.main(["--subnet", "8.8.8.0/24"])
        self.assertEqual(rc, 1)
        sweep.assert_not_called()
        pub.assert_not_called()
        self.assertIn("공인", err.getvalue())


class PingHostTests(unittest.TestCase):
    def test_windows_unreachable_exit_zero_is_false(self) -> None:
        fake_en = subprocess.CompletedProcess(
            args=["ping"],
            returncode=0,
            stdout="Reply from 192.168.0.10: Destination host unreachable.\n",
        )
        fake_ko = subprocess.CompletedProcess(
            args=["ping"],
            returncode=0,
            stdout="192.168.0.10의 응답: 대상 호스트에 연결할 수 없습니다.\n",
        )
        with mock.patch.object(hna.platform, "system", return_value="Windows"):
            for fake in (fake_en, fake_ko):
                with mock.patch.object(hna.subprocess, "run", return_value=fake):
                    self.assertFalse(hna.ping_host("192.168.0.99"))

    def test_windows_reply_with_ttl_is_true(self) -> None:
        fake = subprocess.CompletedProcess(
            args=["ping"],
            returncode=0,
            stdout="Reply from 192.168.0.1: bytes=32 time=1ms TTL=64\n",
        )
        with (
            mock.patch.object(hna.platform, "system", return_value="Windows"),
            mock.patch.object(hna.subprocess, "run", return_value=fake),
        ):
            self.assertTrue(hna.ping_host("192.168.0.1"))

    def test_linux_uses_returncode(self) -> None:
        ok = subprocess.CompletedProcess(args=["ping"], returncode=0)
        fail = subprocess.CompletedProcess(args=["ping"], returncode=1)
        with mock.patch.object(hna.platform, "system", return_value="Linux"):
            with mock.patch.object(hna.subprocess, "run", return_value=ok):
                self.assertTrue(hna.ping_host("192.168.0.1"))
            with mock.patch.object(hna.subprocess, "run", return_value=fail):
                self.assertFalse(hna.ping_host("192.168.0.99"))


class NeighborParsingAndOuiTests(unittest.TestCase):
    def test_linux_ip_neigh(self) -> None:
        out = (
            "192.168.0.1 dev wlan0 lladdr a4:2b:b0:11:22:33 REACHABLE\n"
            "192.168.0.7 dev wlan0  FAILED\n"
            "192.168.0.9 dev wlan0 INCOMPLETE\n"
            "10.0.0.5 dev eth1 lladdr 00:11:22:33:44:55 STALE\n"
        )
        self.assertEqual(hna.parse_neighbor_output(out, NET), {"192.168.0.1": "A4:2B:B0:11:22:33"})

    def test_windows_arp(self) -> None:
        out = (
            "Interface: 192.168.0.10 --- 0x7\n"
            "  Internet Address      Physical Address      Type\n"
            "  192.168.0.1           a4-2b-b0-11-22-33     dynamic\n"
            "  192.168.0.255         ff-ff-ff-ff-ff-ff     static\n"
            "  224.0.0.22            01-00-5e-00-00-16     static\n"
        )
        self.assertEqual(hna.parse_neighbor_output(out, NET), {"192.168.0.1": "A4:2B:B0:11:22:33"})

    def test_macos_arp_short_octets(self) -> None:
        out = "? (192.168.0.20) at 0:1b:63:a:b:c on en0 ifscope [ethernet]\n"
        self.assertEqual(hna.parse_neighbor_output(out, NET), {"192.168.0.20": "00:1B:63:0A:0B:0C"})

    def test_mac_regex_does_not_slice_ipv6_or_long_hex(self) -> None:
        out = (
            "192.168.0.30 fe80::12:34:56:78:9a:bc REACHABLE\n"
            "192.168.0.31 aa:bb:cc:dd:ee:ff:11 REACHABLE\n"
            "192.168.0.32 1122:33:44:55:66:77 REACHABLE\n"
            "192.168.0.33 aa:bb-cc:dd:ee:ff REACHABLE\n"
        )
        self.assertEqual(hna.parse_neighbor_output(out, NET), {})

    def test_ieee_multicast_macs_ignored(self) -> None:
        for mac in [
            "FF:FF:FF:FF:FF:FF",
            "00:00:00:00:00:00",
            "01:00:5E:00:00:16",
            "33:33:00:00:00:01",
            "01:80:C2:00:00:00",
            "03:11:22:33:44:55",
        ]:
            with self.subTest(mac=mac):
                self.assertTrue(hna.is_ignored_mac(mac))
        self.assertFalse(hna.is_ignored_mac("A4:2B:B0:11:22:33"))
        self.assertFalse(hna.is_ignored_mac("00:11:32:AA:BB:CC"))

    def test_offline_oui_lookup(self) -> None:
        self.assertEqual(hna.lookup_vendor("00:1B:63:0A:0B:0C"), "Apple")
        self.assertEqual(hna.lookup_vendor("00:12:47:11:22:33"), "Samsung")
        self.assertEqual(hna.lookup_vendor("B8:27:EB:11:22:33"), "Raspberry Pi")
        self.assertEqual(hna.lookup_vendor("00:11:32:11:22:33"), "Synology")
        self.assertEqual(hna.lookup_vendor("00:08:9B:11:22:33"), "QNAP")
        self.assertEqual(hna.lookup_vendor("A4:2B:B0:11:22:33"), "TP-Link")
        self.assertEqual(hna.lookup_vendor("90:9F:33:11:22:33"), "EFM/ipTIME")
        self.assertEqual(hna.lookup_vendor("24:0A:C4:11:22:33"), "Espressif")
        # Locally administered bit (0x02) -> randomized/private MAC
        self.assertEqual(hna.lookup_vendor("02:AA:BB:CC:DD:EE"), "랜덤/사설 MAC")
        self.assertEqual(hna.lookup_vendor("LOCAL_HOST"), "")
        self.assertEqual(hna.lookup_vendor("UNKNOWN_MAC_192.168.0.5"), "")


class BaselineTests(unittest.TestCase):
    TS = "2026-12-16 09:00:00"

    def baseline(self) -> dict[str, dict]:
        return hna.build_baseline(
            [
                dev("192.168.0.1", "A4:2B:B0:AA:AA:01", [80, 445]),
                dev("192.168.0.10", "LOCAL_HOST", [], local=True),
            ],
            self.TS,
        )

    def test_clean_run_has_no_alert(self) -> None:
        b = self.baseline()
        result = hna.compare_with_baseline(
            [
                dev("192.168.0.1", "A4:2B:B0:AA:AA:01", [80, 445]),
                dev("192.168.0.10", "LOCAL_HOST", [], local=True),
            ],
            b,
            self.TS,
        )
        self.assertFalse(result["has_alert"])
        self.assertEqual(result["approved_high_risk"][0][1], [445])
        self.assertEqual(result["ip_changes"], [])
        self.assertEqual(result["offline_devices"], [])

    def test_strict_keeps_approved_high_risk_as_alert(self) -> None:
        b = self.baseline()
        result = hna.compare_with_baseline(
            [dev("192.168.0.1", "A4:2B:B0:AA:AA:01", [80, 445])], b, self.TS, strict=True
        )
        self.assertTrue(result["has_alert"])
        self.assertEqual(result["high_risk_alerts"][0][1], [445])

    def test_new_device_new_port_ip_change_and_offline(self) -> None:
        b = self.baseline()
        devices = [
            dev("192.168.0.2", "A4:2B:B0:AA:AA:01", [80, 445, 23]),
            dev("192.168.0.50", "B8:27:EB:BB:BB:02", [5900]),
        ]
        result = hna.compare_with_baseline(devices, b, "2026-12-17 09:00:00")
        self.assertEqual([d["mac"] for d in result["unauthorized_devices"]], ["B8:27:EB:BB:BB:02"])
        self.assertEqual(result["new_port_alerts"][0][1], [23])
        self.assertEqual(
            sorted(p for _, ports in result["high_risk_alerts"] for p in ports),
            [23, 5900],
        )
        self.assertNotIn("B8:27:EB:BB:BB:02", b)
        self.assertEqual(b["A4:2B:B0:AA:AA:01"]["last_seen"], "2026-12-17 09:00:00")
        self.assertEqual(b["A4:2B:B0:AA:AA:01"]["last_ip"], "192.168.0.2")
        self.assertEqual(len(result["ip_changes"]), 1)
        self.assertEqual(result["ip_changes"][0]["old_ip"], "192.168.0.1")
        self.assertEqual(result["ip_changes"][0]["new_ip"], "192.168.0.2")
        self.assertEqual(result["ip_changes"][0]["vendor"], "TP-Link")
        self.assertEqual([o["mac"] for o in result["offline_devices"]], ["LOCAL_HOST"])

    def test_approve_all_updates_baseline(self) -> None:
        b = self.baseline()
        devices = [
            dev("192.168.0.1", "A4:2B:B0:AA:AA:01", [80, 445, 8080]),
            dev("192.168.0.50", "B8:27:EB:BB:BB:02", [22]),
        ]
        hna.compare_with_baseline(devices, b, self.TS, approve_all=True)
        self.assertEqual(b["A4:2B:B0:AA:AA:01"]["allowed_ports"], [80, 445, 8080])
        self.assertEqual(b["B8:27:EB:BB:BB:02"]["note"], "자동 승인됨")
        again = hna.compare_with_baseline(devices, b, self.TS)
        self.assertFalse(again["has_alert"])

    def test_selective_approve_mac_only_approves_target(self) -> None:
        b = self.baseline()
        devices = [
            dev("192.168.0.1", "A4:2B:B0:AA:AA:01", [80, 445]),
            dev("192.168.0.50", "B8:27:EB:BB:BB:02", [22]),
            dev("192.168.0.51", "00:11:32:CC:CC:03", [5000]),
        ]
        res = hna.compare_with_baseline(
            devices,
            b,
            self.TS,
            approve_macs={"b8-27-eb-bb-bb-02", "00:12:47:99:99:99"},
        )
        self.assertIn("B8:27:EB:BB:BB:02", b)
        self.assertEqual(b["B8:27:EB:BB:BB:02"]["note"], "선택 승인됨")
        self.assertNotIn("00:11:32:CC:CC:03", b)
        self.assertEqual(res["approved_devices"], ["B8:27:EB:BB:BB:02"])
        self.assertEqual(res["unmatched_approvals"], ["00:12:47:99:99:99"])

    def test_missing_vs_corrupt_baseline_and_atomic_save(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "known.json"
            self.assertIsNone(hna.load_baseline(path))

            for raw in [
                "{broken",
                "[1, 2]",
                '{"AA:BB:CC:DD:EE:FF": "bad"}',
                '{"AA:BB:CC:DD:EE:FF": {"allowed_ports": ["80"]}}',
                '{"AA:BB:CC:DD:EE:FF": {"allowed_ports": [true]}}',
                '{"AA:BB:CC:DD:EE:FF": {"last_ip": 123}}',
            ]:
                path.write_text(raw, encoding="utf-8")
                with self.subTest(raw=raw), self.assertRaises(hna.BaselineError):
                    hna.load_baseline(path)

            sample = self.baseline()
            hna.save_baseline(path, sample)
            self.assertEqual(hna.load_baseline(path), sample)
            self.assertEqual(list(Path(tmp).glob("*.tmp")), [])


class WebhookAndPublicIpTests(unittest.TestCase):
    def test_only_public_https_allowed(self) -> None:
        self.assertEqual(
            hna.validate_webhook_url(" https://hooks.slack.com/services/x "),
            "https://hooks.slack.com/services/x",
        )
        bad_urls = [
            "http://hooks.slack.com/x",
            "file:///etc/passwd",
            "https://",
            "ftp://a/b",
            "https://localhost/hook",
            "https://sub.localhost/hook",
            "https://printer.local/hook",
            "https://127.0.0.1/hook",
            "https://[::1]/hook",
            "https://192.168.0.1/hook",
            "https://10.0.0.1/hook",
            "https://172.16.0.1/hook",
            "https://169.254.169.254/latest",
            "https://[fe80::1]/hook",
        ]
        for bad in bad_urls:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                hna.validate_webhook_url(bad)

    def test_redact_url_hides_token(self) -> None:
        self.assertEqual(
            hna.redact_url("https://discord.com/api/webhooks/123/SECRET"),
            "https://discord.com/...",
        )

    def test_send_webhook_blocks_private_dns_and_redirects_and_sets_ua(self) -> None:
        url = "https://hooks.slack.com/services/T00/B00/SECRET"
        private_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with mock.patch.object(hna.socket, "getaddrinfo", return_value=private_addrinfo):
            ok, detail = hna.send_webhook(url, "hello")
        self.assertFalse(ok)
        self.assertIn("내부·루프백", detail)
        self.assertNotIn("SECRET", detail)

        public_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        seen_ua: list[str] = []

        class FakeOpener:
            def open(self, req: urllib.request.Request, timeout: float = 8) -> object:
                seen_ua.append(req.get_header("User-agent") or "")
                raise urllib.error.HTTPError(
                    req.full_url, 302, "리다이렉트가 차단되었습니다", {}, None
                )

        with (
            mock.patch.object(hna.socket, "getaddrinfo", return_value=public_addrinfo),
            mock.patch.object(hna.urllib.request, "build_opener", return_value=FakeOpener()),
        ):
            ok, detail = hna.send_webhook(url, "hello")
        self.assertFalse(ok)
        self.assertEqual(detail, "HTTP 302")
        self.assertEqual(seen_ua, [f"home-net-audit/{hna.__version__}"])

        handler = hna._NoRedirectHandler()
        req = urllib.request.Request(url, method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(req, None, 302, "Found", {}, "http://evil.example/")
        self.assertEqual(ctx.exception.code, 302)
        ctx.exception.close()

    def test_fetch_public_ip_bounded_and_validated(self) -> None:
        class FakeResp:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def __enter__(self) -> FakeResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

            def read(self, n: int = -1) -> bytes:
                return self._payload[:n] if n >= 0 else self._payload

        with mock.patch.object(
            hna.urllib.request, "urlopen", return_value=FakeResp(b'{"ip":"203.0.113.5"}')
        ) as m_open:
            self.assertEqual(hna.fetch_public_ip(), "203.0.113.5")
            req = m_open.call_args[0][0]
            self.assertEqual(req.get_header("User-agent"), f"home-net-audit/{hna.__version__}")

        for bad_payload in [
            b'["203.0.113.5"]',
            b'{"ip": "not-an-ip"}',
            b"{" + b" " * (hna.MAX_PUBLIC_IP_BYTES + 10) + b"}",
        ]:
            with (
                self.subTest(bad=bad_payload[:20]),
                mock.patch.object(
                    hna.urllib.request, "urlopen", return_value=FakeResp(bad_payload)
                ),
            ):
                self.assertIsNone(hna.fetch_public_ip())


class ReportRetentionTests(unittest.TestCase):
    def test_allocate_report_path_avoids_same_second_collision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            p1 = hna.allocate_report_path(d, "20261217_090000")
            p1.write_text("first", encoding="utf-8")
            p2 = hna.allocate_report_path(d, "20261217_090000")
            p2.write_text("second", encoding="utf-8")
            self.assertEqual(p1.name, "net_audit_20261217_090000.txt")
            self.assertEqual(p2.name, "net_audit_20261217_090000_01.txt")

    def test_rotation_same_second_keep_one_retains_newest_report(self) -> None:
        # 같은 초에 세 번 실행하고 1개만 보관하면, 두 번째 실행에서 삭제된
        # 접미사 없는 파일명을 세 번째(최신) 리포트가 재사용해 파일명
        # 정렬상 가장 오래된 것으로 보여 삭제되는 일이 없어야 합니다.
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            allocated = []
            for i in (1, 2, 3):
                p = hna.allocate_report_path(d, "20261217_090000")
                allocated.append(p.name)
                p.write_text(f"run{i}", encoding="utf-8")
                hna.prune_old_reports(d, keep=1)
            self.assertEqual(
                allocated,
                [
                    "net_audit_20261217_090000.txt",
                    "net_audit_20261217_090000_01.txt",
                    "net_audit_20261217_090000_02.txt",
                ],
            )
            remaining = sorted(d.iterdir())
            self.assertEqual([p.name for p in remaining], ["net_audit_20261217_090000_02.txt"])
            self.assertEqual(remaining[0].read_text(encoding="utf-8"), "run3")

    def test_prune_same_second_reused_name_keeps_newest_by_mtime(self) -> None:
        # 이미 재사용된 파일명이 있어도 같은 초 안에서는 수정 시각이
        # 가장 최근인 리포트를 남겨야 합니다.
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            older = d / "net_audit_20261217_090000_01.txt"
            newer = d / "net_audit_20261217_090000.txt"
            older.write_text("older", encoding="utf-8")
            newer.write_text("newer", encoding="utf-8")
            os.utime(older, ns=(1_000_000_000, 1_000_000_000))
            os.utime(newer, ns=(2_000_000_000, 2_000_000_000))

            removed = hna.prune_old_reports(d, keep=1)
            self.assertEqual([p.name for p in removed], [older.name])
            self.assertEqual(newer.read_text(encoding="utf-8"), "newer")

    def test_prune_old_reports_keeps_newest_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            stems = [
                "net_audit_20261215_090000",
                "net_audit_20261216_090000",
                "net_audit_20261217_090000",
                "net_audit_20261217_090000_01",
            ]
            for s in stems:
                (d / f"{s}.txt").write_text("t", encoding="utf-8")
                (d / f"{s}.json").write_text("{}", encoding="utf-8")
            (d / "notes.txt").write_text("keep me", encoding="utf-8")

            removed = hna.prune_old_reports(d, keep=2)
            self.assertEqual(len(removed), 4)
            remaining = sorted(p.name for p in d.iterdir())
            self.assertEqual(
                remaining,
                [
                    "net_audit_20261217_090000.json",
                    "net_audit_20261217_090000.txt",
                    "net_audit_20261217_090000_01.json",
                    "net_audit_20261217_090000_01.txt",
                    "notes.txt",
                ],
            )


class EndToEndTests(unittest.TestCase):
    """네트워크 함수를 가짜로 바꿔 main() 전체 흐름을 확인합니다."""

    def run_main(
        self,
        tmp: str,
        extra: tuple[str, ...] | list[str] = (),
        ports_by_ip: dict[str, list[int]] | None = None,
        arp_map: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        ports_by_ip = ports_by_ip or {"192.168.0.1": [80], "192.168.0.10": []}
        if arp_map is None:
            arp_map = {
                ip: f"A4:2B:B0:00:00:{ip.rsplit('.', 1)[1].zfill(2)}"
                for ip in ports_by_ip
                if ip != "192.168.0.10"
            }
        patches = [
            mock.patch.object(
                hna, "detect_local_ip_and_subnet", return_value=("192.168.0.10", NET)
            ),
            mock.patch.object(hna, "sweep_subnet", return_value=sorted(ports_by_ip)),
            mock.patch.object(hna, "read_arp_table", return_value=arp_map),
            mock.patch.object(
                hna,
                "scan_host_ports",
                side_effect=lambda ip, ports, timeout: ports_by_ip.get(ip, []),
            ),
            mock.patch.object(hna, "resolve_hostname", return_value=""),
            mock.patch.object(hna, "fetch_public_ip", return_value=None),
        ]
        for p in patches:
            p.start()
        try:
            out = io.StringIO()
            err = io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                rc = hna.main(
                    [
                        "--baseline",
                        str(Path(tmp) / "known.json"),
                        "--report-dir",
                        str(Path(tmp) / "reports"),
                        "--json",
                        *extra,
                    ]
                )
        finally:
            for p in patches:
                p.stop()
        return rc, out.getvalue(), err.getvalue()

    def test_first_run_uses_actual_baseline_name_and_detects_new_device_and_selective_approve(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc, out, _ = self.run_main(tmp, extra=["--init", "--approve-all"])
            self.assertEqual(rc, 0)
            self.assertIn("기준 목록(known.json)을 새로 만들었습니다", out)
            self.assertNotIn("known_devices.json", out)
            self.assertNotIn("--approve-all:", out)
            self.assertIn("제조사=TP-Link", out)
            self.assertTrue((Path(tmp) / "known.json").exists())

            two_new = {
                "192.168.0.1": [80],
                "192.168.0.10": [],
                "192.168.0.66": [23],
                "192.168.0.67": [22],
            }
            arp = {
                "192.168.0.1": "A4:2B:B0:00:00:01",
                "192.168.0.66": "B8:27:EB:00:00:66",
                "192.168.0.67": "00:11:32:00:00:67",
            }
            rc, out, _ = self.run_main(tmp, ports_by_ip=two_new, arp_map=arp)
            self.assertEqual(rc, 2)
            self.assertIn("미인가 기기: IP=192.168.0.66", out)
            self.assertIn("제조사=Raspberry Pi", out)

            # Selectively approve only one of the two new devices -> still exit code 2
            rc, out, _ = self.run_main(
                tmp,
                extra=["--approve", "B8:27:EB:00:00:66"],
                ports_by_ip=two_new,
                arp_map=arp,
            )
            self.assertEqual(rc, 2)
            self.assertIn("--approve: 지정한 기기(B8:27:EB:00:00:66)", out)

            # Now approve the second device -> exit code 0
            rc, _, _ = self.run_main(
                tmp,
                extra=["--approve", "00:11:32:00:00:67", "--keep-reports", "2"],
                ports_by_ip=two_new,
                arp_map=arp,
            )
            self.assertEqual(rc, 0)
            reports = sorted((Path(tmp) / "reports").glob("*.json"))
            self.assertEqual(len(reports), 2)
            data = json.loads(reports[-1].read_text(encoding="utf-8"))
            self.assertEqual(data["version"], "1.2.0")
            self.assertIn("ip_changes", data)
            self.assertIn("offline_devices", data)

    def test_corrupt_baseline_fails_without_wiping_unless_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            baseline = Path(tmp) / "known.json"
            baseline.write_text("{corrupt", encoding="utf-8")

            rc, _, err = self.run_main(tmp)
            self.assertEqual(rc, 1)
            self.assertIn("기존 파일 보호", err)
            self.assertEqual(baseline.read_text(encoding="utf-8"), "{corrupt")

            rc, _, _ = self.run_main(tmp, extra=["--init"])
            self.assertEqual(rc, 0)
            self.assertIsInstance(json.loads(baseline.read_text(encoding="utf-8")), dict)

    def test_invalid_approve_or_keep_reports_exits_one(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc, _, err = self.run_main(tmp, extra=["--approve", "not-a-mac"])
            self.assertEqual(rc, 1)
            self.assertIn("올바른 MAC 주소가 아닙니다", err)

            rc, _, err = self.run_main(tmp, extra=["--keep-reports", "0"])
            self.assertEqual(rc, 1)
            self.assertIn("--keep-reports", err)


if __name__ == "__main__":
    unittest.main()
