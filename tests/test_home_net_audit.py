"""home_net_audit 단위 테스트 (표준 라이브러리 unittest만 사용, 실제 네트워크는 건드리지 않음)."""

import io
import ipaddress
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import home_net_audit as hna  # noqa: E402

NET = ipaddress.IPv4Network("192.168.0.0/24")


def dev(ip, mac, ports=(), hostname="", local=False):
    return {"ip": ip, "mac": mac, "hostname": hostname, "open_ports": list(ports), "is_local": local}


class ParsePortsTests(unittest.TestCase):
    def test_default_ports(self):
        self.assertEqual(hna.parse_ports(None), sorted(hna.DEFAULT_PORTS))

    def test_list_and_range(self):
        self.assertEqual(hna.parse_ports("443, 22,8000-8002,22"), [22, 443, 8000, 8001, 8002])

    def test_bad_values_raise(self):
        for bad in ["abc", "0", "70000", "10-5", ",", "1-5000"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                hna.parse_ports(bad)


class ScanScopeTests(unittest.TestCase):
    def test_private_networks_allowed(self):
        for cidr in ["192.168.0.0/24", "10.0.0.0/22", "172.16.5.0/24", "169.254.1.0/24"]:
            with self.subTest(cidr=cidr):
                hna.validate_scan_network(ipaddress.IPv4Network(cidr))

    def test_public_and_special_networks_refused(self):
        for cidr in ["8.8.8.0/24", "1.1.1.1/32", "127.0.0.0/24", "224.0.0.0/24", "0.0.0.0/32"]:
            with self.subTest(cidr=cidr), self.assertRaises(ValueError):
                hna.validate_scan_network(ipaddress.IPv4Network(cidr))

    def test_too_large_refused(self):
        with self.assertRaises(ValueError):
            hna.validate_scan_network(ipaddress.IPv4Network("10.0.0.0/21"))

    def test_main_refuses_public_subnet_before_scanning(self):
        with mock.patch.object(hna, "sweep_subnet") as sweep, mock.patch.object(hna, "fetch_public_ip") as pub:
            err = io.StringIO()
            with redirect_stderr(err):
                rc = hna.main(["--subnet", "8.8.8.0/24"])
        self.assertEqual(rc, 1)
        sweep.assert_not_called()
        pub.assert_not_called()
        self.assertIn("공인", err.getvalue())


class NeighborParsingTests(unittest.TestCase):
    def test_linux_ip_neigh(self):
        out = (
            "192.168.0.1 dev wlan0 lladdr a4:2b:b0:11:22:33 REACHABLE\n"
            "192.168.0.7 dev wlan0  FAILED\n"
            "192.168.0.9 dev wlan0 INCOMPLETE\n"
            "10.0.0.5 dev eth1 lladdr 00:11:22:33:44:55 STALE\n"
        )
        self.assertEqual(hna.parse_neighbor_output(out, NET), {"192.168.0.1": "A4:2B:B0:11:22:33"})

    def test_windows_arp(self):
        out = (
            "Interface: 192.168.0.10 --- 0x7\n"
            "  Internet Address      Physical Address      Type\n"
            "  192.168.0.1           a4-2b-b0-11-22-33     dynamic\n"
            "  192.168.0.255         ff-ff-ff-ff-ff-ff     static\n"
            "  224.0.0.22            01-00-5e-00-00-16     static\n"
        )
        self.assertEqual(hna.parse_neighbor_output(out, NET), {"192.168.0.1": "A4:2B:B0:11:22:33"})

    def test_macos_arp_short_octets(self):
        out = "? (192.168.0.20) at 0:1b:63:a:b:c on en0 ifscope [ethernet]\n"
        self.assertEqual(hna.parse_neighbor_output(out, NET), {"192.168.0.20": "00:1B:63:0A:0B:0C"})


class BaselineTests(unittest.TestCase):
    TS = "2026-12-16 09:00:00"

    def baseline(self):
        return hna.build_baseline(
            [dev("192.168.0.1", "AA:AA:AA:AA:AA:01", [80, 445]), dev("192.168.0.10", "LOCAL_HOST", [], local=True)],
            self.TS,
        )

    def test_clean_run_has_no_alert(self):
        b = self.baseline()
        result = hna.compare_with_baseline(
            [dev("192.168.0.1", "AA:AA:AA:AA:AA:01", [80, 445])], b, self.TS
        )
        self.assertFalse(result["has_alert"])
        # 기준 목록에서 허용한 SMB(445)는 경고가 아닌 참고로 분류됩니다.
        self.assertEqual(result["approved_high_risk"][0][1], [445])

    def test_strict_keeps_approved_high_risk_as_alert(self):
        b = self.baseline()
        result = hna.compare_with_baseline(
            [dev("192.168.0.1", "AA:AA:AA:AA:AA:01", [80, 445])], b, self.TS, strict=True
        )
        self.assertTrue(result["has_alert"])
        self.assertEqual(result["high_risk_alerts"][0][1], [445])

    def test_new_device_and_new_port(self):
        b = self.baseline()
        devices = [
            dev("192.168.0.1", "AA:AA:AA:AA:AA:01", [80, 445, 23]),
            dev("192.168.0.50", "BB:BB:BB:BB:BB:02", [5900]),
        ]
        result = hna.compare_with_baseline(devices, b, "2026-12-17 09:00:00")
        self.assertEqual([d["mac"] for d in result["unauthorized_devices"]], ["BB:BB:BB:BB:BB:02"])
        self.assertEqual(result["new_port_alerts"][0][1], [23])
        self.assertEqual(sorted(p for _, ports in result["high_risk_alerts"] for p in ports), [23, 5900])
        self.assertNotIn("BB:BB:BB:BB:BB:02", b)
        self.assertEqual(b["AA:AA:AA:AA:AA:01"]["last_seen"], "2026-12-17 09:00:00")

    def test_approve_all_updates_baseline(self):
        b = self.baseline()
        devices = [
            dev("192.168.0.1", "AA:AA:AA:AA:AA:01", [80, 445, 8080]),
            dev("192.168.0.50", "BB:BB:BB:BB:BB:02", [22]),
        ]
        hna.compare_with_baseline(devices, b, self.TS, approve_all=True)
        self.assertEqual(b["AA:AA:AA:AA:AA:01"]["allowed_ports"], [80, 445, 8080])
        self.assertEqual(b["BB:BB:BB:BB:BB:02"]["note"], "자동 승인됨")
        again = hna.compare_with_baseline(devices, b, self.TS)
        self.assertFalse(again["has_alert"])

    def test_corrupt_baseline_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "known.json"
            path.write_text("{broken", encoding="utf-8")
            with self.assertRaises(hna.BaselineCorruptError):
                hna.load_baseline(path)
            path.write_text("[1, 2]", encoding="utf-8")
            with self.assertRaises(hna.BaselineCorruptError):
                hna.load_baseline(path)

    def test_save_baseline_is_atomic_and_restrictive_on_posix(self):
        import os
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "known.json"
            hna.save_baseline(path, {"AA:BB:CC:DD:EE:FF": {"last_ip": "192.168.0.2"}})
            self.assertEqual(hna.load_baseline(path)["AA:BB:CC:DD:EE:FF"]["last_ip"], "192.168.0.2")
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)


class WebhookTests(unittest.TestCase):
    def test_only_https_allowed(self):
        self.assertEqual(hna.validate_webhook_url(" https://hooks.slack.com/services/x "), "https://hooks.slack.com/services/x")
        for bad in [
            "http://hooks.slack.com/x",
            "file:///etc/passwd",
            "https://",
            "ftp://a/b",
            "https://localhost/hook",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://192.168.1.1/hook",
        ]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                hna.validate_webhook_url(bad)

    def test_redact_url_hides_token(self):
        self.assertEqual(hna.redact_url("https://discord.com/api/webhooks/123/SECRET"), "https://discord.com/...")


class EndToEndTests(unittest.TestCase):
    """네트워크 함수를 가짜로 바꿔 main() 전체 흐름을 확인합니다."""

    def run_main(self, tmp, extra=(), ports_by_ip=None):
        ports_by_ip = ports_by_ip or {"192.168.0.1": [80], "192.168.0.10": []}
        patches = [
            mock.patch.object(hna, "detect_local_ip_and_subnet", return_value=("192.168.0.10", NET)),
            mock.patch.object(hna, "sweep_subnet", return_value=sorted(ports_by_ip)),
            mock.patch.object(
                hna, "read_arp_table", return_value={ip: f"AA:00:00:00:00:{ip.rsplit('.', 1)[1].zfill(2)}" for ip in ports_by_ip if ip != "192.168.0.10"}
            ),
            mock.patch.object(hna, "scan_host_ports", side_effect=lambda ip, ports, timeout: ports_by_ip.get(ip, [])),
            mock.patch.object(hna, "resolve_hostname", return_value=""),
            mock.patch.object(hna, "fetch_public_ip", return_value=None),
        ]
        for p in patches:
            p.start()
        try:
            out = io.StringIO()
            with redirect_stdout(out):
                rc = hna.main(
                    ["--baseline", str(Path(tmp) / "known.json"), "--report-dir", str(Path(tmp) / "reports"), "--json", *extra]
                )
        finally:
            for p in patches:
                p.stop()
        return rc, out.getvalue()

    def test_first_run_creates_baseline_then_detects_new_device(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, out = self.run_main(tmp)
            self.assertEqual(rc, 0)
            self.assertIn("기준 목록(known_devices.json)을 새로 만들었습니다", out)
            self.assertTrue((Path(tmp) / "known.json").exists())

            rc, out = self.run_main(tmp, ports_by_ip={"192.168.0.1": [80], "192.168.0.10": [], "192.168.0.66": [23]})
            self.assertEqual(rc, 2)
            self.assertIn("미인가 기기: IP=192.168.0.66", out)
            reports = sorted((Path(tmp) / "reports").glob("*.json"))
            data = json.loads(reports[-1].read_text(encoding="utf-8"))
            self.assertTrue(data["has_alert"])
            self.assertEqual(data["unauthorized_devices"][0]["ip"], "192.168.0.66")

            rc, _ = self.run_main(
                tmp, extra=["--approve-all"], ports_by_ip={"192.168.0.1": [80], "192.168.0.10": [], "192.168.0.66": [23]}
            )
            self.assertEqual(rc, 0)
            rc, _ = self.run_main(tmp, ports_by_ip={"192.168.0.1": [80], "192.168.0.10": [], "192.168.0.66": [23]})
            self.assertEqual(rc, 0)

    def test_corrupt_baseline_refuses_auto_trust_without_init(self):
        with tempfile.TemporaryDirectory() as tmp:
            baseline_file = Path(tmp) / "known.json"
            baseline_file.write_text("{corrupt", encoding="utf-8")
            err = io.StringIO()
            with redirect_stderr(err):
                rc, _ = self.run_main(tmp)
            self.assertEqual(rc, 1)
            self.assertIn("손상", err.getvalue())
            self.assertEqual(baseline_file.read_text(encoding="utf-8"), "{corrupt")


if __name__ == "__main__":
    unittest.main()
