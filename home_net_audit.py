#!/usr/bin/env python3
"""
가정용 네트워크 보안 자동 점검 스크립트 (home_net_audit.py)
====================================================================
Windows / macOS / Linux / NAS·라즈베리파이에서 별도 패키지 설치 없이
Python 3 기본 라이브러리만으로 다음 항목을 자동 점검합니다.

1. 내부 네트워크 활성 기기 탐색 및 ARP 테이블 기반 MAC 주소·제조사(OUI) 수집
2. 기준 목록(known_devices.json) 대비 신규·미인가 기기(MAC), IP 변경, 오프라인 기기 탐지
3. 주요 위험 포트(Telnet, FTP, SMB, RDP, VNC 등) 오픈 여부 및 신규 포트 탐지
4. 점검 리포트 자동 저장·보관 개수 관리(audit_reports/) 및 이상 발견 시 웹훅(Slack/Discord) 알림

[기본 사용법]
  1) 최초 1회 기준 목록 생성 (현재 집 안 기기가 정상인 상태에서 실행):
     python3 home_net_audit.py --init

  2) 정기 보안 점검 실행 (미인가 기기·신규/고위험 포트 탐지):
     python3 home_net_audit.py

  3) 이상 발견 시 Discord/Slack 웹훅으로 자동 알림:
     python3 home_net_audit.py --webhook-url "https://hooks.slack.com/services/..."

  4) 새로 추가한 정상 기기를 기준 목록에 승인 등록 (선택 또는 전체):
     python3 home_net_audit.py --approve AA:BB:CC:DD:EE:FF
     python3 home_net_audit.py --approve-all

[정기 자동 실행 등록 예시]
  - Linux / macOS / NAS (crontab -e, 매일 오전 9시 실행):
    0 9 * * * /usr/bin/python3 /경로/home_net_audit.py --webhook-url "웹훅URL"

  - Windows (관리자 PowerShell, 매일 오전 9시 실행):
    schtasks /create /tn "HomeNetAudit" /tr "python C:\\경로\\home_net_audit.py" /sc daily /st 09:00
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import datetime
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable
from pathlib import Path
from typing import Any

__version__ = "1.2.0"

# 한 번에 점검할 수 있는 최대 주소 수(/22 = 1,024개). 집 네트워크는 보통 /24입니다.
MAX_SCAN_ADDRESSES = 1024
# 사용자 지정 포트 개수 상한
MAX_PORTS = 1024
# 외부 공인 IP 조회 응답 최대 바이트
MAX_PUBLIC_IP_BYTES = 4096

# 점검 대상 포트와 설명
DEFAULT_PORTS: dict[int, str] = {
    21: "FTP (평문 파일전송)",
    22: "SSH (원격 터미널)",
    23: "Telnet (비암호화 원격접속)",
    53: "DNS",
    80: "HTTP (웹 관리/서비스)",
    135: "MS-RPC",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB (파일공유)",
    3306: "MySQL/MariaDB",
    3389: "RDP (윈도우 원격데스크톱)",
    5000: "UPnP/NAS 관리",
    5900: "VNC (원격화면)",
    8080: "HTTP-Alt (관리페이지/프록시)",
    8443: "HTTPS-Alt",
}

# 가정용 환경에서 열려 있을 경우 우선 점검이 필요한 고위험 포트
HIGH_RISK_PORTS: set[int] = {21, 23, 135, 139, 445, 3306, 3389, 5900}

# 주요 가정·소호 네트워크 기기 오프라인 OUI 제조사 테이블 (상위 3옥텟 기준)
OUI_VENDORS: dict[str, str] = {
    # Apple
    "00:03:93": "Apple",
    "00:1B:63": "Apple",
    "3C:15:C2": "Apple",
    "A4:83:E7": "Apple",
    "DC:A9:04": "Apple",
    "F0:18:98": "Apple",
    # Samsung
    "00:12:47": "Samsung",
    "00:1A:8A": "Samsung",
    "38:01:97": "Samsung",
    "5C:0A:5B": "Samsung",
    "8C:77:12": "Samsung",
    "CC:07:AB": "Samsung",
    # Intel
    "00:13:02": "Intel",
    "00:1B:21": "Intel",
    "3C:97:0E": "Intel",
    "48:51:B7": "Intel",
    "A4:34:D9": "Intel",
    "F4:8C:50": "Intel",
    # Raspberry Pi
    "28:CD:C1": "Raspberry Pi",
    "2C:CF:67": "Raspberry Pi",
    "B8:27:EB": "Raspberry Pi",
    "D8:3A:DD": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    # Synology
    "00:11:32": "Synology",
    "90:09:D0": "Synology",
    # QNAP
    "00:08:9B": "QNAP",
    "24:5E:BE": "QNAP",
    # TP-Link
    "14:CC:20": "TP-Link",
    "50:C7:BF": "TP-Link",
    "A4:2B:B0": "TP-Link",
    "C0:25:E9": "TP-Link",
    "EC:08:6B": "TP-Link",
    # ASUS
    "04:D4:C4": "ASUS",
    "1C:87:2C": "ASUS",
    "2C:56:DC": "ASUS",
    "AC:9E:17": "ASUS",
    "F0:79:59": "ASUS",
    # Netgear
    "00:14:6C": "Netgear",
    "20:4E:7F": "Netgear",
    "A0:40:A0": "Netgear",
    "C0:3F:0E": "Netgear",
    # EFM Networks (ipTIME)
    "00:08:9F": "EFM/ipTIME",
    "00:26:66": "EFM/ipTIME",
    "64:E5:99": "EFM/ipTIME",
    "70:5D:CC": "EFM/ipTIME",
    "88:36:6C": "EFM/ipTIME",
    "90:9F:33": "EFM/ipTIME",
    # LG Electronics
    "00:1C:62": "LG",
    "00:E0:91": "LG",
    "34:4D:F7": "LG",
    "64:BC:0C": "LG",
    "A8:23:FE": "LG",
    # Espressif (IoT / ESP32 / ESP8266)
    "24:0A:C4": "Espressif",
    "30:AE:A4": "Espressif",
    "7C:9E:BD": "Espressif",
    "A4:CF:12": "Espressif",
    "EC:62:60": "Espressif",
    # Google / Ubiquiti / Realtek / Dell / Lenovo / HP / Xiaomi / Sony / Nintendo / Microsoft
    "3C:5A:B4": "Google",
    "F4:F5:D8": "Google",
    "04:18:D6": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti",
    "00:E0:4C": "Realtek",
    "00:14:22": "Dell",
    "F8:B1:56": "Dell",
    "00:21:CC": "Lenovo",
    "98:FA:9B": "Lenovo",
    "00:1A:4B": "HP",
    "3C:D9:2B": "HP",
    "28:6C:07": "Xiaomi",
    "64:09:80": "Xiaomi",
    "00:1D:BA": "Sony",
    "AC:9B:0A": "Sony",
    "00:1B:EA": "Nintendo",
    "98:B6:E9": "Nintendo",
    "00:50:F2": "Microsoft",
    "28:18:78": "Microsoft",
    "00:1A:70": "Cisco/Linksys",
    "C0:C1:C0": "Cisco/Linksys",
}

MAC_REGEX = re.compile(
    r"(?<![0-9a-fA-F:-])"
    r"(?:(?:[0-9a-fA-F]{1,2}:){5}|(?:[0-9a-fA-F]{1,2}-){5})"
    r"[0-9a-fA-F]{1,2}"
    r"(?![0-9a-fA-F:-])"
)
STRICT_MAC_REGEX = re.compile(r"^[0-9A-F]{2}(?::[0-9A-F]{2}){5}$")
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
REPORT_FILE_REGEX = re.compile(r"^(net_audit_\d{8}_\d{6}(?:_\d{2})?)\.(?:txt|json)$")


class BaselineError(ValueError):
    """기준 목록 파일(known_devices.json) 읽기·검증 오류."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTPS->HTTP 다운그레이드 및 리다이렉트 기반 SSRF를 막기 위해 리다이렉트를 차단합니다."""

    def redirect_request(  # type: ignore[override]
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        raise urllib.error.HTTPError(
            req.full_url, code, "리다이렉트가 차단되었습니다", headers, fp
        )


def normalize_mac(raw_mac: str) -> str:
    """MAC 주소를 대문자 콜론(AA:BB:CC:DD:EE:FF) 형식으로 정규화합니다."""
    parts = re.split(r"[:-]", raw_mac.strip())
    if len(parts) != 6:
        return raw_mac.upper()
    return ":".join(p.zfill(2).upper() for p in parts)


def is_ignored_mac(mac: str) -> bool:
    """브로드캐스트·IEEE 멀티캐스트·무효 MAC 주소를 제외합니다."""
    mac = mac.upper()
    if mac in {"FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"}:
        return True
    first_octet = mac.split(":", 1)[0]
    try:
        # IEEE 802.3 첫 옥텟 최하위 비트(I/G bit)가 1이면 멀티캐스트 주소입니다.
        if int(first_octet, 16) & 1 == 1:
            return True
    except ValueError:
        return False
    return False


def lookup_vendor(mac: str) -> str:
    """오프라인 OUI 테이블에서 MAC 주소의 제조사를 조회합니다."""
    norm = mac.upper()
    if not STRICT_MAC_REGEX.fullmatch(norm):
        return ""
    vendor = OUI_VENDORS.get(norm[:8])
    if vendor:
        return vendor
    # 첫 옥텟 2번째 하위 비트(U/L bit)가 1이면 로컬 관리(랜덤) MAC 주소입니다.
    if int(norm[:2], 16) & 2:
        return "랜덤/사설 MAC"
    return ""


def parse_approve_macs(raw_macs: Iterable[str]) -> set[str]:
    """--approve 인자로 받은 MAC 주소 목록을 검증·정규화합니다."""
    approved: set[str] = set()
    for raw in raw_macs:
        text = raw.strip()
        if not text:
            raise ValueError("--approve MAC 주소가 비어 있습니다.")
        if not MAC_REGEX.fullmatch(text):
            raise ValueError(
                f"--approve 값 '{text}' 은(는) 올바른 MAC 주소가 아닙니다. 예: AA:BB:CC:DD:EE:FF"
            )
        norm = normalize_mac(text)
        if is_ignored_mac(norm):
            raise ValueError(f"--approve 값 '{norm}' 은(는) 승인할 수 없는 특수 MAC 주소입니다.")
        approved.add(norm)
    return approved


def detect_local_ip_and_subnet() -> tuple[str, ipaddress.IPv4Network]:
    """현재 호스트의 로컬 IP와 /24 서브넷을 자동 감지합니다."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        local_ip = sock.getsockname()[0]
    except OSError:
        local_ip = socket.gethostbyname(socket.gethostname())
    finally:
        sock.close()

    if ipaddress.IPv4Address(local_ip).is_loopback:
        raise RuntimeError(
            "로컬 IP를 찾지 못했습니다(루프백 주소만 보임). "
            "--subnet 192.168.0.0/24 처럼 직접 지정해 주세요."
        )
    network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
    return local_ip, network


def validate_scan_network(network: ipaddress.IPv4Network) -> None:
    """점검 대상을 내 집 안 사설 네트워크로 제한합니다.

    이 도구는 본인이 관리하는 네트워크만 점검하도록 만들어졌습니다. 인터넷의 공인 주소 대역,
    루프백·멀티캐스트 대역, 지나치게 큰 대역은 거절합니다.
    """
    if network.is_loopback or network.is_multicast or network.is_unspecified or network.is_reserved:
        raise ValueError(f"{network} 은(는) 점검할 수 없는 특수 대역입니다.")
    if not (network.is_private or network.is_link_local):
        raise ValueError(
            f"{network} 은(는) 공인(인터넷) 주소 대역입니다. "
            "이 도구는 본인이 관리하는 사설 네트워크"
            " (예: 192.168.0.0/24, 10.0.0.0/24)만 점검합니다."
        )
    if network.num_addresses > MAX_SCAN_ADDRESSES:
        raise ValueError(
            f"{network} 은(는) 주소가 {network.num_addresses:,}개라 너무 큽니다. "
            f"최대 /22({MAX_SCAN_ADDRESSES:,}개)까지 점검할 수 있습니다."
        )


def ping_host(ip_str: str, timeout_ms: int = 400) -> bool:
    """OS에 맞는 단일 ICMP Ping을 전송해 호스트 응답 여부를 확인합니다."""
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip_str]
    elif system == "darwin":
        cmd = ["ping", "-c", "1", "-W", str(timeout_ms), ip_str]
    else:
        timeout_sec = max(1, (timeout_ms + 999) // 1000)
        cmd = ["ping", "-c", "1", "-W", str(timeout_sec), ip_str]

    try:
        if system == "windows":
            # Windows ping은 'Destination host unreachable'에도 종료 코드 0을 반환할 수 있어
            # stdout에 'TTL=' 응답이 있는지를 함께 확인합니다.
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(2, timeout_ms / 1000 + 1.5),
                check=False,
            )
            return result.returncode == 0 and "ttl=" in (result.stdout or "").lower()

        result_other = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=max(2, timeout_ms / 1000 + 1.5),
            check=False,
        )
        return result_other.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def sweep_subnet(network: ipaddress.IPv4Network, max_workers: int = 64) -> list[str]:
    """서브넷 내 호스트를 병렬 Ping하여 활성 호스트 목록을 수집하고 ARP 캐시를 갱신합니다."""
    hosts = [str(ip) for ip in network.hosts()]
    active_ips: list[str] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_to_ip = {executor.submit(ping_host, ip): ip for ip in hosts}
        for future in concurrent.futures.as_completed(future_to_ip):
            ip = future_to_ip[future]
            try:
                if future.result():
                    active_ips.append(ip)
            except Exception:
                continue

    return sorted(active_ips, key=ipaddress.IPv4Address)


def parse_neighbor_output(output: str, network: ipaddress.IPv4Network) -> dict[str, str]:
    """`arp -a` / `ip neigh` 출력에서 대상 서브넷 안의 IP -> MAC 매핑을 뽑습니다."""
    ip_to_mac: dict[str, str] = {}
    for line in output.splitlines():
        lowered = line.lower()
        # 응답이 없어 MAC을 모르는 항목(incomplete/failed)은 건너뜁니다.
        if "incomplete" in lowered or " failed" in lowered:
            continue
        ip_match = IP_REGEX.search(line)
        mac_match = MAC_REGEX.search(line)
        if not ip_match or not mac_match:
            continue

        ip_str = ip_match.group(0)
        mac_str = normalize_mac(mac_match.group(0))
        if is_ignored_mac(mac_str):
            continue

        try:
            if ipaddress.IPv4Address(ip_str) in network:
                ip_to_mac[ip_str] = mac_str
        except ValueError:
            continue
    return ip_to_mac


def read_arp_table(network: ipaddress.IPv4Network) -> dict[str, str]:
    """OS ARP 테이블에서 대상 서브넷 내 IP -> MAC 매핑을 추출합니다."""
    commands: list[list[str]] = [["arp", "-a"]]
    if platform.system().lower() == "linux":
        commands.insert(0, ["ip", "neigh"])

    for cmd in commands:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                check=False,
            )
            output = proc.stdout or ""
        except (subprocess.SubprocessError, OSError):
            continue

        ip_to_mac = parse_neighbor_output(output, network)
        if ip_to_mac:
            return ip_to_mac

    return {}


def resolve_hostname(ip_str: str) -> str:
    """역방향 DNS로 호스트명을 조회합니다(실패 시 빈 문자열 반환)."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip_str)
        return hostname
    except OSError:
        return ""


def check_port(ip_str: str, port: int, timeout: float = 0.5) -> bool:
    """지정된 IP:Port에 TCP 연결을 시도해 오픈 여부를 반환합니다."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((ip_str, port)) == 0


def scan_host_ports(
    ip_str: str, ports: list[int], timeout: float = 0.5
) -> list[int]:
    """단일 호스트의 지정 포트 목록을 병렬 점검합니다."""
    open_ports: list[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, len(ports) or 1)) as ex:
        future_map = {ex.submit(check_port, ip_str, p, timeout): p for p in ports}
        for future in concurrent.futures.as_completed(future_map):
            port = future_map[future]
            try:
                if future.result():
                    open_ports.append(port)
            except Exception:
                continue
    return sorted(open_ports)


def fetch_public_ip(timeout: float = 4.0) -> str | None:
    """현재 네트워크의 외부 공인 IP를 조회합니다."""
    req = urllib.request.Request(
        "https://api.ipify.org?format=json",
        headers={"User-Agent": f"home-net-audit/{__version__}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_PUBLIC_IP_BYTES + 1)
            if len(raw) > MAX_PUBLIC_IP_BYTES:
                return None
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                return None
            ip_val = data.get("ip")
            if not isinstance(ip_val, str):
                return None
            cleaned = ip_val.strip()
            if not cleaned:
                return None
            ipaddress.ip_address(cleaned)
            return cleaned
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None


def _validate_baseline_data(data: Any, path: Path) -> dict[str, dict[str, Any]]:
    if not isinstance(data, dict):
        raise BaselineError(
            f"기준 목록 파일({path})의 최상위 JSON 구조는 객체({{}})여야 합니다. "
            "백업 후 --init 으로 재생성하세요."
        )
    validated: dict[str, dict[str, Any]] = {}
    for key, entry in data.items():
        if not isinstance(key, str) or not key.strip() or not isinstance(entry, dict):
            raise BaselineError(
                f"기준 목록 파일({path})에 잘못된 기기 항목이 포함되어 있습니다. "
                "백업 후 --init 으로 재생성하세요."
            )
        allowed_ports = entry.get("allowed_ports", [])
        if not isinstance(allowed_ports, list) or any(
            isinstance(p, bool) or not isinstance(p, int) or not 1 <= p <= 65535
            for p in allowed_ports
        ):
            raise BaselineError(
                f"기준 목록 파일({path})의 '{key}' 항목 allowed_ports 형식이 잘못되었습니다."
            )
        for field in ("last_ip", "hostname", "first_seen", "last_seen", "note"):
            val = entry.get(field)
            if val is not None and not isinstance(val, str):
                raise BaselineError(
                    f"기준 목록 파일({path})의 '{key}' 항목 '{field}' 필드가 문자열이 아닙니다."
                )
        validated[key] = {
            "last_ip": entry.get("last_ip", ""),
            "hostname": entry.get("hostname", ""),
            "allowed_ports": sorted(set(allowed_ports)),
            "first_seen": entry.get("first_seen", ""),
            "last_seen": entry.get("last_seen", ""),
            "note": entry.get("note", ""),
        }
    return validated


def load_baseline(path: Path) -> dict[str, dict[str, Any]] | None:
    """저장된 기준 기기 목록(known_devices.json)을 불러옵니다.

    파일이 없으면 None을 반환합니다. 파일이 존재하지만 읽을 수 없거나 손상된 경우
    기존 기준 목록이 조용히 덮어씌워지지 않도록 BaselineError를 발생시킵니다.
    """
    if not path.exists():
        return None
    try:
        with path.open("r", encoding="utf-8-sig") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise BaselineError(
            f"기준 목록 파일({path})을 읽거나 해석할 수 없습니다({type(exc).__name__}). "
            "기존 파일 보호를 위해 중단합니다. 새로 만들려면 백업 후 --init 을 사용하세요."
        ) from None
    return _validate_baseline_data(data, path)


def save_baseline(path: Path, baseline: dict[str, dict[str, Any]]) -> None:
    """기준 기기 목록을 임시 파일 + os.replace로 원자적으로 저장합니다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as f:
            tmp_path = Path(f.name)
            json.dump(baseline, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def _is_disallowed_webhook_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    )


def validate_webhook_url(webhook_url: str) -> str:
    """웹훅 주소는 외부 공개 https 대상만 허용합니다(평문 전송 및 내부망 SSRF 방지)."""
    cleaned = webhook_url.strip()
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("웹훅 URL은 https:// 로 시작해야 합니다.")
    host = parsed.hostname.lower().rstrip(".")
    if host == "localhost" or host.endswith((".localhost", ".local")):
        raise ValueError("웹훅 URL에 루프백 또는 로컬 호스트는 사용할 수 없습니다.")
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None
    if ip_obj is not None and _is_disallowed_webhook_ip(ip_obj):
        raise ValueError(
            "웹훅 URL에 루프백·사설·링크로컬 등 내부 IP 주소는 사용할 수 없습니다."
        )
    return cleaned


def _verify_webhook_dns_public(hostname: str, port: int) -> None:
    """웹훅 호스트명이 사설·루프백·링크로컬 IP로 해석되지 않는지 확인합니다."""
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    for info in infos:
        addr = info[4][0]
        # IPv6 scope ID(%eth0 등) 제거
        addr_clean = addr.split("%", 1)[0]
        ip_obj = ipaddress.ip_address(addr_clean)
        if _is_disallowed_webhook_ip(ip_obj):
            raise ValueError("웹훅 대상이 내부·루프백 IP로 해석되어 전송을 차단했습니다.")


def redact_url(url: str) -> str:
    """오류 메시지에 웹훅 토큰이 찍히지 않도록 경로를 가립니다."""
    parsed = urllib.parse.urlsplit(url)
    return f"{parsed.scheme}://{parsed.hostname or ''}/..."


def send_webhook(webhook_url: str, message: str) -> tuple[bool, str]:
    """Discord/Slack 및 일반 JSON 웹훅으로 요약 알림을 전송합니다."""
    try:
        safe_url = validate_webhook_url(webhook_url)
        parsed = urllib.parse.urlsplit(safe_url)
        assert parsed.hostname is not None
        _verify_webhook_dns_public(parsed.hostname, parsed.port or 443)
    except (ValueError, OSError) as exc:
        return False, str(exc).replace(webhook_url, redact_url(webhook_url))

    # Discord는 content, Slack은 text 필드를 사용하므로 두 필드를 모두 포함
    payload = json.dumps(
        {"text": message, "content": message[:1900]},
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        safe_url,
        data=payload,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": f"home-net-audit/{__version__}",
        },
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler)
    try:
        with opener.open(req, timeout=8) as resp:
            return (200 <= resp.status < 300), f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        code = exc.code
        if getattr(exc, "fp", None) is not None:
            with contextlib.suppress(Exception):
                exc.close()
        return False, f"HTTP {code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        return False, f"{type(exc).__name__}: {reason}".replace(safe_url, redact_url(safe_url))


def parse_ports(port_arg: str | None) -> list[int]:
    """사용자 지정 포트 문자열(예: '22,80,443,8000-8010')을 파싱합니다.

    잘못된 값이 있으면 ValueError를 냅니다.
    """
    if not port_arg:
        return sorted(DEFAULT_PORTS.keys())
    ports: set[int] = set()
    for token in port_arg.split(","):
        token = token.strip()
        if not token:
            continue
        try:
            if "-" in token:
                start_s, end_s = token.split("-", 1)
                start, end = int(start_s), int(end_s)
                if start > end:
                    raise ValueError
                candidates: Iterable[int] = range(start, end + 1)
            else:
                candidates = [int(token)]
        except ValueError:
            raise ValueError(
                f"포트 '{token}' 을(를) 이해하지 못했습니다. 예: 22,80,443 또는 8000-8010"
            ) from None
        for p in candidates:
            if not 1 <= p <= 65535:
                raise ValueError(f"포트 번호 {p} 은(는) 1~65535 범위를 벗어났습니다.")
            ports.add(p)
            if len(ports) > MAX_PORTS:
                raise ValueError(f"포트는 한 번에 최대 {MAX_PORTS}개까지 점검할 수 있습니다.")
    if not ports:
        raise ValueError("점검할 포트가 없습니다.")
    return sorted(ports)


def device_key(dev: dict[str, Any]) -> str:
    """기준 목록에서 기기를 구별하는 키입니다. MAC을 모르면 IP로 대신합니다."""
    return dev["mac"]


def new_baseline_entry(dev: dict[str, Any], timestamp_str: str, note: str = "") -> dict[str, Any]:
    return {
        "last_ip": dev["ip"],
        "hostname": dev["hostname"],
        "allowed_ports": list(dev["open_ports"]),
        "first_seen": timestamp_str,
        "last_seen": timestamp_str,
        "note": note,
    }


def build_baseline(devices: list[dict[str, Any]], timestamp_str: str) -> dict[str, dict[str, Any]]:
    """현재 발견된 기기 상태로 새 기준 목록을 만듭니다."""
    return {
        device_key(dev): new_baseline_entry(
            dev, timestamp_str, "현재 실행 PC" if dev["is_local"] else ""
        )
        for dev in devices
    }


def compare_with_baseline(
    devices: list[dict[str, Any]],
    baseline: dict[str, dict[str, Any]],
    timestamp_str: str,
    approve_all: bool = False,
    approve_macs: set[str] | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """기준 목록과 비교해 미인가 기기, 신규 포트, 고위험 포트, IP 변경, 오프라인 기기를 찾습니다.

    baseline은 제자리에서 갱신됩니다(last_seen 등, approve_all 또는 approve_macs이면 승인 반영).
    strict가 아니면 기준 목록에서 이미 허용한 고위험 포트(예: NAS의 SMB)는
    경고 대신 참고로 분류합니다.
    """
    unauthorized: list[dict[str, Any]] = []
    new_ports: list[tuple[dict[str, Any], list[int]]] = []
    high_risk: list[tuple[dict[str, Any], list[int]]] = []
    approved_high_risk: list[tuple[dict[str, Any], list[int]]] = []
    ip_changes: list[dict[str, str]] = []
    approved_keys: set[str] = set()

    approve_set = {normalize_mac(m) for m in (approve_macs or set())}
    seen_keys: set[str] = set()

    for dev in devices:
        key = device_key(dev)
        seen_keys.add(key)
        open_ports = list(dev["open_ports"])
        known = key in baseline
        allowed = set(baseline[key].get("allowed_ports", [])) if known else set()
        approve_this = approve_all or (key in approve_set)

        risky = [p for p in open_ports if p in HIGH_RISK_PORTS]
        alert_risky = risky if strict else [p for p in risky if p not in allowed]
        info_risky = [p for p in risky if p not in alert_risky]
        if alert_risky:
            high_risk.append((dev, alert_risky))
        if info_risky:
            approved_high_risk.append((dev, info_risky))

        if not known:
            unauthorized.append(dev)
            if approve_this:
                note = "자동 승인됨" if approve_all else "선택 승인됨"
                baseline[key] = new_baseline_entry(dev, timestamp_str, note)
                approved_keys.add(key)
            continue

        prev_ip = baseline[key].get("last_ip", "")
        if prev_ip and prev_ip != dev["ip"]:
            ip_changes.append(
                {
                    "mac": key,
                    "old_ip": prev_ip,
                    "new_ip": dev["ip"],
                    "hostname": dev["hostname"] or baseline[key].get("hostname", ""),
                    "vendor": dev.get("vendor") or lookup_vendor(key),
                }
            )

        newly_opened = sorted(set(open_ports) - allowed)
        if newly_opened:
            new_ports.append((dev, newly_opened))
            if approve_this:
                baseline[key]["allowed_ports"] = sorted(allowed | set(open_ports))
                approved_keys.add(key)
        elif key in approve_set:
            approved_keys.add(key)

        baseline[key]["last_ip"] = dev["ip"]
        baseline[key]["last_seen"] = timestamp_str
        if dev["hostname"]:
            baseline[key]["hostname"] = dev["hostname"]

    offline_devices: list[dict[str, str]] = []
    for key, entry in sorted(baseline.items()):
        if key not in seen_keys:
            offline_devices.append(
                {
                    "mac": key,
                    "last_ip": entry.get("last_ip", ""),
                    "hostname": entry.get("hostname", ""),
                    "vendor": lookup_vendor(key),
                    "last_seen": entry.get("last_seen", ""),
                    "note": entry.get("note", ""),
                }
            )

    unmatched_approvals = sorted(approve_set - seen_keys)

    return {
        "unauthorized_devices": unauthorized,
        "new_port_alerts": new_ports,
        "high_risk_alerts": high_risk,
        "approved_high_risk": approved_high_risk,
        "ip_changes": ip_changes,
        "offline_devices": offline_devices,
        "approved_devices": sorted(approved_keys),
        "unmatched_approvals": unmatched_approvals,
        "has_alert": bool(unauthorized or new_ports or high_risk),
    }


def allocate_report_path(report_dir: Path, file_ts: str) -> Path:
    """같은 초에 여러 번 실행해도 리포트 파일명이 겹치지 않도록 고유 경로를 할당합니다.

    보관 개수 관리로 삭제되어 빈 낮은 번호를 재사용하면, 최신 리포트가
    파일명 정렬상 가장 오래된 것으로 보여 바로 삭제될 수 있습니다. 그래서
    같은 시각의 기존 리포트 중 가장 큰 번호 다음을 할당해 파일명 순서가
    생성 순서를 그대로 따르게 합니다(접미사 없음 = 0번).
    """
    prefix = f"net_audit_{file_ts}"
    pattern = re.compile(rf"^{re.escape(prefix)}(?:_(\d{{2}}))?\.(?:txt|json)$")
    used: set[int] = set()
    if report_dir.is_dir():
        for entry in report_dir.iterdir():
            match = pattern.fullmatch(entry.name)
            if match:
                used.add(int(match.group(1)) if match.group(1) else 0)
    if not used:
        return report_dir / f"{prefix}.txt"
    seq = max(used) + 1
    if seq > 99:
        # 번호가 99까지 찼으면 빈 번호를 재사용합니다. 이 경우에도
        # prune_old_reports가 같은 시각 안에서는 수정 시각으로 순서를
        # 판단하므로 최신 리포트가 삭제되지 않습니다.
        free = [s for s in range(100) if s not in used]
        if not free:
            raise RuntimeError(
                "같은 시각에 너무 많은 리포트가 생성되어 파일명을 할당할 수 없습니다."
            )
        seq = free[0]
    if seq == 0:
        return report_dir / f"{prefix}.txt"
    return report_dir / f"{prefix}_{seq:02d}.txt"


def prune_old_reports(report_dir: Path, keep: int) -> list[Path]:
    """report_dir에서 최근 keep회분 리포트(.txt/.json 쌍)만 남기고 오래된 파일을 삭제합니다."""
    if keep < 1 or not report_dir.is_dir():
        return []
    grouped: dict[str, list[Path]] = {}
    for entry in report_dir.iterdir():
        if not entry.is_file():
            continue
        match = REPORT_FILE_REGEX.fullmatch(entry.name)
        if not match:
            continue
        grouped.setdefault(match.group(1), []).append(entry)

    def creation_order(item: tuple[str, list[Path]]) -> tuple[str, int, str]:
        stem, paths = item
        mtime_ns = 0
        for file_path in paths:
            with contextlib.suppress(OSError):
                mtime_ns = max(mtime_ns, file_path.stat().st_mtime_ns)
        # 파일명의 시각이 다르면 그 순서대로, 같은 초 안에서는 접미사 번호가
        # 재사용됐을 수 있으므로 실제 수정 시각 순으로 판단합니다.
        return (stem[len("net_audit_") : len("net_audit_") + 15], mtime_ns, stem)

    stems = [stem for stem, _ in sorted(grouped.items(), key=creation_order)]
    if len(stems) <= keep:
        return []

    removed: list[Path] = []
    for old_stem in stems[:-keep]:
        for file_path in sorted(grouped[old_stem]):
            try:
                file_path.unlink()
                removed.append(file_path)
            except OSError:
                continue
    return removed


def describe_ports(ports: Iterable[int], fallback: str) -> str:
    return ", ".join(f"{p}({DEFAULT_PORTS.get(p, fallback)})" for p in ports)


def build_report(
    *,
    timestamp_str: str,
    local_ip: str,
    network: ipaddress.IPv4Network,
    public_ip: str | None,
    baseline_path: Path,
    devices: list[dict[str, Any]],
    result: dict[str, Any],
    created_initial: bool,
    approved_all: bool = False,
    approved_macs: set[str] | None = None,
) -> str:
    """사람이 읽는 텍스트 리포트를 만듭니다."""
    lines: list[str] = [
        "=" * 68,
        f"가정용 네트워크 보안 자동 점검 리포트 ({timestamp_str})",
        "=" * 68,
        f"- 실행 환경   : {platform.system()} {platform.release()} (로컬 IP: {local_ip})",
        f"- 점검 서브넷 : {network}",
        f"- 외부 공인 IP: {public_ip or '조회 안 함/실패'}",
        f"- 기준 파일   : {baseline_path}",
        f"- 탐지 기기 수: 총 {len(devices)}대",
        "",
    ]

    if created_initial:
        lines.append(
            f"[안내] 기준 목록({baseline_path.name})을 새로 만들었습니다. "
            "다음 실행부터 이 목록에 없는 기기와 새로 열린 포트를 경고합니다."
        )
        lines.append("")
    elif approved_all:
        lines.append(
            "[안내] --approve-all: 아래에 나온 신규 기기와 새 포트를 기준 목록에 승인해 두었습니다."
        )
        lines.append("")
    elif approved_macs:
        approved_list = ", ".join(sorted(approved_macs))
        lines.append(
            f"[안내] --approve: 지정한 기기({approved_list})를 기준 목록에 선택 승인했습니다."
        )
        if result.get("unmatched_approvals"):
            missing_list = ", ".join(result["unmatched_approvals"])
            lines.append(
                f"[주의] --approve 지정 MAC 중 이번 점검에서 발견되지 않은 기기: {missing_list}"
            )
        lines.append("")

    lines.append("[1] 미인가·신규 기기 탐지 결과")
    if result["unauthorized_devices"]:
        for dev in result["unauthorized_devices"]:
            vendor = dev.get("vendor") or lookup_vendor(dev["mac"])
            vendor_label = f" | 제조사={vendor}" if vendor else ""
            host_label = f" ({dev['hostname']})" if dev["hostname"] else ""
            ports_str = ", ".join(str(p) for p in dev["open_ports"]) or "없음"
            lines.append(
                f"  [경고] 미인가 기기: IP={dev['ip']} | MAC={dev['mac']}"
                f"{vendor_label}{host_label} | 오픈 포트={ports_str}"
            )
    else:
        lines.append("  - 미인가 기기 없음 (정상)")
    lines.append("")

    lines.append("[2] 신규 오픈 포트 변화 탐지")
    if result["new_port_alerts"]:
        for dev, added_ports in result["new_port_alerts"]:
            lines.append(
                f"  [경고] 신규 포트 개방: IP={dev['ip']} (MAC={dev['mac']})"
                f" -> {describe_ports(added_ports, 'Custom')}"
            )
    else:
        lines.append("  - 기준 대비 새로 열린 포트 없음 (정상)")
    lines.append("")

    lines.append("[3] 고위험 오픈 포트 현황 (Telnet/FTP/SMB/RDP/VNC 등)")
    if result["high_risk_alerts"]:
        for dev, risky in result["high_risk_alerts"]:
            lines.append(
                f"  [주의] 고위험 포트 열림: IP={dev['ip']} (MAC={dev['mac']})"
                f" -> {describe_ports(risky, 'Risk')}"
            )
    else:
        lines.append("  - 승인되지 않은 고위험 오픈 포트 없음 (정상)")
    for dev, risky in result.get("approved_high_risk", []):
        lines.append(
            f"  [참고] 기준 목록에서 허용한 고위험 포트: IP={dev['ip']}"
            f" -> {describe_ports(risky, 'Risk')}"
        )
    lines.append("")

    lines.append("[4] 기준 기기 상태 변화 (IP 변경 / 오프라인 기기)")
    ip_changes = result.get("ip_changes", [])
    offline_devices = result.get("offline_devices", [])
    if ip_changes:
        for chg in ip_changes:
            vendor_label = f" | 제조사={chg['vendor']}" if chg.get("vendor") else ""
            host_label = f" ({chg['hostname']})" if chg.get("hostname") else ""
            lines.append(
                f"  [정보] IP 변경: MAC={chg['mac']}{vendor_label}{host_label} "
                f"| {chg['old_ip']} -> {chg['new_ip']}"
            )
    else:
        lines.append("  - 기준 기기 IP 변경 없음")
    if offline_devices:
        for off in offline_devices:
            vendor_label = f" | 제조사={off['vendor']}" if off.get("vendor") else ""
            host_label = f" ({off['hostname']})" if off.get("hostname") else ""
            last_seen = off.get("last_seen") or "알 수 없음"
            lines.append(
                f"  [정보] 오프라인 기준 기기: MAC={off['mac']}{vendor_label}{host_label} "
                f"| 마지막 IP={off.get('last_ip') or '없음'} | 마지막 확인={last_seen}"
            )
    else:
        lines.append("  - 오프라인 기준 기기 없음")
    lines.append("")

    lines.append("[5] 전체 탐지 기기 상세 목록")
    for dev in devices:
        tag = " [현재 PC]" if dev["is_local"] else ""
        vendor = dev.get("vendor") or lookup_vendor(dev["mac"])
        vendor_label = f" | 제조사={vendor}" if vendor else ""
        host_label = f" | 호스트명={dev['hostname']}" if dev["hostname"] else ""
        ports_str = (
            ", ".join(f"{p}/{DEFAULT_PORTS.get(p, 'TCP').split()[0]}" for p in dev["open_ports"])
            if dev["open_ports"]
            else "없음"
        )
        lines.append(
            f"  - {dev['ip']:<15} | MAC={dev['mac']:<17}{vendor_label}{host_label}{tag} "
            f"| 포트: {ports_str}"
        )

    return "\n".join(lines) + "\n"


def build_json_report(
    *,
    timestamp_str: str,
    network: ipaddress.IPv4Network,
    devices: list[dict[str, Any]],
    result: dict[str, Any],
) -> dict[str, Any]:
    """다른 도구에서 읽기 쉬운 JSON 리포트를 만듭니다."""

    def pairs(items: list[tuple[dict[str, Any], list[int]]]) -> list[dict[str, Any]]:
        return [{"ip": d["ip"], "mac": d["mac"], "ports": ports} for d, ports in items]

    return {
        "tool": "home-net-audit",
        "version": __version__,
        "timestamp": timestamp_str,
        "subnet": str(network),
        "devices": devices,
        "unauthorized_devices": [
            {
                "ip": d["ip"],
                "mac": d["mac"],
                "vendor": d.get("vendor") or lookup_vendor(d["mac"]),
            }
            for d in result["unauthorized_devices"]
        ],
        "new_port_alerts": pairs(result["new_port_alerts"]),
        "high_risk_alerts": pairs(result["high_risk_alerts"]),
        "approved_high_risk": pairs(result.get("approved_high_risk", [])),
        "ip_changes": result.get("ip_changes", []),
        "offline_devices": result.get("offline_devices", []),
        "has_alert": result["has_alert"],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "가정용 네트워크 미인가 기기 및 오픈 포트 자동 보안 점검 도구 "
            "(본인이 관리하는 사설 네트워크 전용)"
        )
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--subnet",
        help="점검할 사설 서브넷 CIDR (예: 192.168.0.0/24, 최대 /22). 미지정 시 자동 감지",
    )
    parser.add_argument(
        "--ports",
        help=(
            "점검할 TCP 포트 목록(쉼표 구분, 범위 가능: 8000-8010). "
            "미지정 시 주요 위험 포트 15개 점검"
        ),
    )
    parser.add_argument(
        "--baseline",
        default="known_devices.json",
        help="기준 기기 목록 JSON 파일 경로 (기본값: known_devices.json)",
    )
    parser.add_argument(
        "--report-dir",
        default="audit_reports",
        help="점검 리포트 저장 폴더 (기본값: audit_reports)",
    )
    parser.add_argument(
        "--keep-reports",
        type=int,
        default=None,
        metavar="N",
        help="저장 폴더에 최근 N회분 리포트만 남기고 오래된 리포트 삭제 (1 이상)",
    )
    parser.add_argument(
        "--init",
        action="store_true",
        help="현재 발견된 기기와 포트 상태를 새 기준 목록(Baseline)으로 저장",
    )
    parser.add_argument(
        "--approve",
        action="append",
        default=[],
        metavar="MAC",
        help="지정한 MAC 주소의 기기·포트만 기준 목록에 선택 승인 (여러 번 지정 가능)",
    )
    parser.add_argument(
        "--approve-all",
        action="store_true",
        help="신규로 발견된 모든 기기와 포트를 기존 기준 목록에 추가 승인",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="기준 목록에서 허용한 고위험 포트도 매번 경고로 처리(종료 코드 2)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="텍스트 리포트와 함께 같은 이름의 .json 리포트도 저장",
    )
    parser.add_argument(
        "--no-public-ip",
        action="store_true",
        help="외부 공인 IP 조회를 생략하고 오프라인으로만 점검",
    )
    parser.add_argument(
        "--webhook-url",
        help="이상 탐지 시 알림을 보낼 Slack/Discord 웹훅 URL (외부 공개 https만 허용)",
    )
    parser.add_argument(
        "--always-notify",
        action="store_true",
        help="이상이 없을 때도 웹훅 알림 전송",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0.5,
        help="포트 점검 타임아웃(초, 0.1~10, 기본값: 0.5)",
    )
    return parser


def collect_devices(
    all_ips: list[str],
    arp_map: dict[str, str],
    local_ip: str,
    ports: list[int],
    timeout: float,
) -> list[dict[str, Any]]:
    """발견한 IP마다 열린 포트, 호스트명, 오프라인 OUI 제조사를 모읍니다."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as executor:
        port_futures = {executor.submit(scan_host_ports, ip, ports, timeout): ip for ip in all_ips}
        name_futures = {executor.submit(resolve_hostname, ip): ip for ip in all_ips}
        open_ports_by_ip = {
            port_futures[f]: f.result() for f in concurrent.futures.as_completed(port_futures)
        }
        hostnames_by_ip = {
            name_futures[f]: f.result() for f in concurrent.futures.as_completed(name_futures)
        }

    devices: list[dict[str, Any]] = []
    for ip in all_ips:
        mac = arp_map.get(ip, "LOCAL_HOST" if ip == local_ip else f"UNKNOWN_MAC_{ip}")
        devices.append(
            {
                "ip": ip,
                "mac": mac,
                "vendor": lookup_vendor(mac),
                "hostname": hostnames_by_ip.get(ip, ""),
                "open_ports": open_ports_by_ip.get(ip, []),
                "is_local": ip == local_ip,
            }
        )
    return devices


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    baseline_path = Path(args.baseline).resolve()
    report_dir = Path(args.report_dir).resolve()

    # 입력값과 기존 기준 파일부터 확인해서, 문제가 있으면 네트워크를 건드리기 전에 멈춥니다.
    try:
        ports = parse_ports(args.ports)
        if not 0.1 <= args.timeout <= 10:
            raise ValueError("--timeout 은 0.1~10초 사이여야 합니다.")
        if args.keep_reports is not None and args.keep_reports < 1:
            raise ValueError("--keep-reports 는 1 이상의 정수여야 합니다.")
        approve_macs = parse_approve_macs(args.approve)
        webhook_url = validate_webhook_url(args.webhook_url) if args.webhook_url else None
        requested_net = ipaddress.IPv4Network(args.subnet, strict=False) if args.subnet else None
        if requested_net is not None:
            validate_scan_network(requested_net)
        loaded_baseline = None if args.init else load_baseline(baseline_path)
    except ValueError as exc:
        print(f"[오류] {exc}", file=sys.stderr)
        return 1

    try:
        local_ip, detected_net = detect_local_ip_and_subnet()
    except (RuntimeError, OSError, ValueError) as exc:
        if requested_net is None:
            print(f"[오류] {exc}", file=sys.stderr)
            return 1
        local_ip, detected_net = "", requested_net

    network = requested_net or detected_net
    try:
        validate_scan_network(network)
    except ValueError as exc:
        print(f"[오류] {exc}", file=sys.stderr)
        return 1

    now = datetime.datetime.now()
    timestamp_str = now.strftime("%Y-%m-%d %H:%M:%S")
    file_ts = now.strftime("%Y%m%d_%H%M%S")

    print(f"[*] 점검 시작: {timestamp_str}")
    print(
        f"[*] 로컬 IP: {local_ip or '알 수 없음'} | 대상 서브넷: {network} "
        f"| 점검 포트 수: {len(ports)}개"
    )
    print("[*] 본인이 관리하는 네트워크에서만 실행하세요.")

    public_ip = None if args.no_public_ip else fetch_public_ip()
    if public_ip:
        print(f"[*] 외부 공인 IP: {public_ip}")

    print("[*] 1/3 내부 네트워크 활성 호스트 및 ARP 테이블 수집 중...")
    active_ips = sweep_subnet(network)
    arp_map = read_arp_table(network)

    local_in_net = bool(local_ip) and ipaddress.IPv4Address(local_ip) in network
    all_ips = sorted(
        set(active_ips) | set(arp_map.keys()) | ({local_ip} if local_in_net else set()),
        key=ipaddress.IPv4Address,
    )

    print(f"[*] 2/3 발견된 기기 {len(all_ips)}대의 오픈 포트 및 호스트명 점검 중...")
    devices = collect_devices(all_ips, arp_map, local_ip, ports, args.timeout)

    print("[*] 3/3 기준 목록과 대조 및 위험 분석 중...")
    created_initial = False
    if args.init or loaded_baseline is None:
        baseline = build_baseline(devices, timestamp_str)
        created_initial = True
    else:
        baseline = loaded_baseline

    effective_approve_all = args.approve_all and not created_initial
    effective_approve_macs = set() if created_initial else approve_macs

    result = compare_with_baseline(
        devices,
        baseline,
        timestamp_str,
        approve_all=effective_approve_all,
        approve_macs=effective_approve_macs,
        strict=args.strict,
    )
    save_baseline(baseline_path, baseline)

    report_text = build_report(
        timestamp_str=timestamp_str,
        local_ip=local_ip,
        network=network,
        public_ip=public_ip,
        baseline_path=baseline_path,
        devices=devices,
        result=result,
        created_initial=created_initial,
        approved_all=effective_approve_all,
        approved_macs=effective_approve_macs,
    )
    report_dir.mkdir(parents=True, exist_ok=True)
    report_file = allocate_report_path(report_dir, file_ts)
    report_file.write_text(report_text, encoding="utf-8")
    if args.json:
        json_file = report_file.with_suffix(".json")
        json_file.write_text(
            json.dumps(
                build_json_report(
                    timestamp_str=timestamp_str,
                    network=network,
                    devices=devices,
                    result=result,
                ),
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

    if args.keep_reports is not None:
        prune_old_reports(report_dir, args.keep_reports)

    print()
    print(report_text)
    print(f"[*] 리포트 저장 완료: {report_file}")

    approved_set = set(result.get("approved_devices", []))
    if effective_approve_all:
        # 승인한 항목은 더 이상 이상으로 보지 않습니다. --strict면 고위험 포트는 계속 경고합니다.
        has_alert = bool(args.strict and result["high_risk_alerts"])
    elif effective_approve_macs:
        rem_unauth = [
            d for d in result["unauthorized_devices"] if device_key(d) not in approved_set
        ]
        rem_new_ports = [
            (d, p) for d, p in result["new_port_alerts"] if device_key(d) not in approved_set
        ]
        rem_high_risk = (
            result["high_risk_alerts"]
            if args.strict
            else [
                (d, p) for d, p in result["high_risk_alerts"] if device_key(d) not in approved_set
            ]
        )
        has_alert = bool(rem_unauth or rem_new_ports or rem_high_risk)
    else:
        has_alert = result["has_alert"]

    if webhook_url and (has_alert or args.always_notify):
        status_title = "보안 경고 발견" if has_alert else "정기 점검 정상"
        summary = (
            f"[{status_title}] 가정용 네트워크 점검 ({timestamp_str})\n"
            f"- 대상: {network} (총 {len(devices)}대)\n"
            f"- 미인가 기기: {len(result['unauthorized_devices'])}대\n"
            f"- 신규 오픈 포트 기기: {len(result['new_port_alerts'])}대\n"
            f"- 고위험 포트 기기: {len(result['high_risk_alerts'])}대\n"
            f"- IP 변경 기기: {len(result['ip_changes'])}대 | "
            f"오프라인 기준 기기: {len(result['offline_devices'])}대\n"
            f"- 상세 리포트: {report_file.name}"
        )
        ok, detail = send_webhook(webhook_url, summary)
        print(f"[*] 웹훅 알림 전송 {'성공' if ok else '실패'} ({detail})")

    return 2 if has_alert else 0


if __name__ == "__main__":
    sys.exit(main())
