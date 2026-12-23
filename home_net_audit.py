#!/usr/bin/env python3
"""
가정용 네트워크 보안 자동 점검 스크립트 (home_net_audit.py)
====================================================================
Windows / macOS / Linux / NAS·라즈베리파이에서 별도 패키지 설치 없이
Python 3 기본 라이브러리만으로 다음 항목을 자동 점검합니다.

1. 내부 네트워크 활성 기기 탐색 및 ARP 테이블 기반 MAC 주소 수집
2. 기준 목록(known_devices.json) 대비 신규·미인가 기기(MAC) 탐지
3. 주요 위험 포트(Telnet, FTP, SMB, RDP, VNC, SSH 등) 오픈 여부 및 신규 포트 탐지
4. 점검 리포트 자동 저장(audit_reports/) 및 이상 발견 시 웹훅(Slack/Discord) 알림

[기본 사용법]
  1) 최초 1회 기준 목록 생성 (현재 집 안 기기가 정상인 상태에서 실행):
     python3 home_net_audit.py --init

  2) 정기 보안 점검 실행 (미인가 기기·신규/고위험 포트 탐지):
     python3 home_net_audit.py

  3) 이상 발견 시 Discord/Slack 웹훅으로 자동 알림:
     python3 home_net_audit.py --webhook-url "https://hooks.slack.com/services/..."

  4) 새로 추가한 정상 기기를 기준 목록에 승인 등록:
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
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

__version__ = "1.1.0"

# 한 번에 점검할 수 있는 최대 주소 수(/22 = 1,024개). 집 네트워크는 보통 /24입니다.
MAX_SCAN_ADDRESSES = 1024
# 사용자 지정 포트 개수 상한
MAX_PORTS = 1024

# 점검 대상 포트와 설명
DEFAULT_PORTS: Dict[int, str] = {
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
HIGH_RISK_PORTS: Set[int] = {21, 23, 135, 139, 445, 3306, 3389, 5900}

MAC_REGEX = re.compile(r"(?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}")
IP_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def normalize_mac(raw_mac: str) -> str:
    """MAC 주소를 대문자 콜론(AA:BB:CC:DD:EE:FF) 형식으로 정규화합니다."""
    parts = re.split(r"[:-]", raw_mac.strip())
    if len(parts) != 6:
        return raw_mac.upper()
    return ":".join(p.zfill(2).upper() for p in parts)


def is_ignored_mac(mac: str) -> bool:
    """브로드캐스트·멀티캐스트·무효 MAC 주소를 제외합니다."""
    mac = mac.upper()
    if mac in {"FF:FF:FF:FF:FF:FF", "00:00:00:00:00:00"}:
        return True
    # IPv4/IPv6 멀티캐스트 접두사 제외
    if mac.startswith(("01:00:5E:", "33:33:")):
        return True
    return False


def detect_local_ip_and_subnet() -> Tuple[str, ipaddress.IPv4Network]:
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
            "로컬 IP를 찾지 못했습니다(루프백 주소만 보임). --subnet 192.168.0.0/24 처럼 직접 지정해 주세요."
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
            f"{network} 은(는) 공인(인터넷) 주소 대역입니다. 이 도구는 본인이 관리하는 사설 네트워크"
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
        result = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=max(2, timeout_ms / 1000 + 1.5),
            check=False,
        )
        return result.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def sweep_subnet(network: ipaddress.IPv4Network, max_workers: int = 64) -> List[str]:
    """서브넷 내 호스트를 병렬 Ping하여 활성 호스트 목록을 수집하고 ARP 캐시를 갱신합니다."""
    hosts = [str(ip) for ip in network.hosts()]
    active_ips: List[str] = []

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


def parse_neighbor_output(output: str, network: ipaddress.IPv4Network) -> Dict[str, str]:
    """`arp -a` / `ip neigh` 출력에서 대상 서브넷 안의 IP -> MAC 매핑을 뽑습니다."""
    ip_to_mac: Dict[str, str] = {}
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


def read_arp_table(network: ipaddress.IPv4Network) -> Dict[str, str]:
    """OS ARP 테이블에서 대상 서브넷 내 IP -> MAC 매핑을 추출합니다."""
    commands: List[List[str]] = [["arp", "-a"]]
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
    ip_str: str, ports: List[int], timeout: float = 0.5
) -> List[int]:
    """단일 호스트의 지정 포트 목록을 병렬 점검합니다."""
    open_ports: List[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(ports) or 1)) as ex:
        future_map = {ex.submit(check_port, ip_str, p, timeout): p for p in ports}
        for future in concurrent.futures.as_completed(future_map):
            port = future_map[future]
            try:
                if future.result():
                    open_ports.append(port)
            except Exception:
                continue
    return sorted(open_ports)


def fetch_public_ip(timeout: float = 4.0) -> Optional[str]:
    """현재 네트워크의 외부 공인 IP를 조회합니다."""
    req = urllib.request.Request(
        "https://api.ipify.org?format=json",
        headers={"User-Agent": f"home-net-audit/{__version__}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(4096).decode("utf-8"))
            return str(data.get("ip", "")).strip() or None
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None


class BaselineCorruptError(ValueError):
    """기준 기기 목록 파일이 손상되었을 때 발생합니다."""


def load_baseline(path: Path) -> Dict[str, dict]:
    """저장된 기준 기기 목록(known_devices.json)을 불러옵니다.

    파일이 존재하지만 JSON 형식이 손상되었거나 객체(dict)가 아닌 경우
    미인가 기기가 자동 신뢰되지 않도록 BaselineCorruptError를 발생시킵니다.
    """
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        raise BaselineCorruptError(
            f"기준 목록 파일({path})을 읽을 수 없거나 JSON이 손상되었습니다. "
            "파일을 복구하거나 --init 으로 명시적으로 재생성하세요."
        ) from exc
    if not isinstance(data, dict):
        raise BaselineCorruptError(
            f"기준 목록 파일({path})의 형식이 올바르지 않습니다(JSON 객체 필요). "
            "--init 으로 명시적으로 재생성하세요."
        )
    return data


def save_baseline(path: Path, baseline: Dict[str, dict]) -> None:
    """기준 기기 목록을 임시 파일에 기록한 뒤 원자적으로 교체합니다."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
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
            f.flush()
            os.fsync(f.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _is_forbidden_webhook_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_webhook_url(webhook_url: str) -> str:
    """웹훅 주소는 외부 공인 호스트의 https만 허용합니다."""
    cleaned = webhook_url.strip()
    parsed = urllib.parse.urlsplit(cleaned)
    hostname = (parsed.hostname or "").strip().lower()
    if parsed.scheme != "https" or not hostname:
        raise ValueError("웹훅 URL은 https:// 로 시작해야 합니다.")
    if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith((".local", ".internal")):
        raise ValueError("웹훅 URL에 내부 호스트를 사용할 수 없습니다.")
    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        ip_obj = None
    if ip_obj is not None and _is_forbidden_webhook_ip(ip_obj):
        raise ValueError("웹훅 URL에 사설·루프백·링크로컬 IP를 사용할 수 없습니다.")
    return cleaned


def redact_url(url: str) -> str:
    """오류 메시지에 웹훅 토큰이 찍히지 않도록 경로를 가립니다."""
    parsed = urllib.parse.urlsplit(url)
    return f"{parsed.scheme}://{parsed.hostname or ''}/..."


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Webhook redirects are disabled", headers, fp)


def send_webhook(webhook_url: str, message: str) -> Tuple[bool, str]:
    """Discord/Slack 및 일반 JSON 웹훅으로 요약 알림을 전송합니다."""
    parsed = urllib.parse.urlsplit(webhook_url)
    hostname = parsed.hostname or ""
    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        for _, _, _, _, sockaddr in infos:
            ip_obj = ipaddress.ip_address(sockaddr[0])
            if _is_forbidden_webhook_ip(ip_obj):
                return False, f"Blocked non-public webhook target ({redact_url(webhook_url)})"
    except OSError as exc:
        return False, f"DNS resolution failed ({redact_url(webhook_url)}): {type(exc).__name__}"

    # Discord는 content, Slack은 text 필드를 사용하므로 두 필드를 모두 포함
    payload = json.dumps(
        {"text": message, "content": message[:1900]},
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": f"home-net-audit/{__version__}",
        },
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=8) as resp:
            return (200 <= resp.status < 300), f"HTTP {resp.status}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, f"{type(exc).__name__} ({redact_url(webhook_url)})"


def parse_ports(port_arg: Optional[str]) -> List[int]:
    """사용자 지정 포트 문자열(예: '22,80,443,8000-8010')을 파싱합니다.

    잘못된 값이 있으면 ValueError를 냅니다.
    """
    if not port_arg:
        return sorted(DEFAULT_PORTS.keys())
    ports: Set[int] = set()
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
            raise ValueError(f"포트 '{token}' 을(를) 이해하지 못했습니다. 예: 22,80,443 또는 8000-8010") from None
        for p in candidates:
            if not 1 <= p <= 65535:
                raise ValueError(f"포트 번호 {p} 은(는) 1~65535 범위를 벗어났습니다.")
            ports.add(p)
            if len(ports) > MAX_PORTS:
                raise ValueError(f"포트는 한 번에 최대 {MAX_PORTS}개까지 점검할 수 있습니다.")
    if not ports:
        raise ValueError("점검할 포트가 없습니다.")
    return sorted(ports)


def device_key(dev: dict) -> str:
    """기준 목록에서 기기를 구별하는 키입니다. MAC을 모르면 IP로 대신합니다."""
    return dev["mac"]


def new_baseline_entry(dev: dict, timestamp_str: str, note: str = "") -> dict:
    return {
        "last_ip": dev["ip"],
        "hostname": dev["hostname"],
        "allowed_ports": list(dev["open_ports"]),
        "first_seen": timestamp_str,
        "last_seen": timestamp_str,
        "note": note,
    }


def build_baseline(devices: List[dict], timestamp_str: str) -> Dict[str, dict]:
    """현재 발견된 기기 상태로 새 기준 목록을 만듭니다."""
    return {
        device_key(dev): new_baseline_entry(dev, timestamp_str, "현재 실행 PC" if dev["is_local"] else "")
        for dev in devices
    }


def compare_with_baseline(
    devices: List[dict],
    baseline: Dict[str, dict],
    timestamp_str: str,
    approve_all: bool = False,
    strict: bool = False,
) -> dict:
    """기준 목록과 비교해 미인가 기기, 새로 열린 포트, 고위험 포트를 찾습니다.

    baseline은 제자리에서 갱신됩니다(last_seen 등, approve_all이면 승인 항목 추가).
    strict가 아니면 기준 목록에서 이미 허용한 고위험 포트(예: NAS의 SMB)는 경고 대신 안내로 분류합니다.
    """
    unauthorized: List[dict] = []
    new_ports: List[Tuple[dict, List[int]]] = []
    high_risk: List[Tuple[dict, List[int]]] = []
    approved_high_risk: List[Tuple[dict, List[int]]] = []

    for dev in devices:
        key = device_key(dev)
        open_ports = list(dev["open_ports"])
        known = key in baseline
        allowed = set(baseline[key].get("allowed_ports", [])) if known else set()

        risky = [p for p in open_ports if p in HIGH_RISK_PORTS]
        alert_risky = risky if strict else [p for p in risky if p not in allowed]
        info_risky = [p for p in risky if p not in alert_risky]
        if alert_risky:
            high_risk.append((dev, alert_risky))
        if info_risky:
            approved_high_risk.append((dev, info_risky))

        if not known:
            unauthorized.append(dev)
            if approve_all:
                baseline[key] = new_baseline_entry(dev, timestamp_str, "자동 승인됨")
            continue

        newly_opened = sorted(set(open_ports) - allowed)
        if newly_opened:
            new_ports.append((dev, newly_opened))
            if approve_all:
                baseline[key]["allowed_ports"] = sorted(allowed | set(open_ports))
        baseline[key]["last_ip"] = dev["ip"]
        baseline[key]["last_seen"] = timestamp_str
        if dev["hostname"]:
            baseline[key]["hostname"] = dev["hostname"]

    return {
        "unauthorized_devices": unauthorized,
        "new_port_alerts": new_ports,
        "high_risk_alerts": high_risk,
        "approved_high_risk": approved_high_risk,
        "has_alert": bool(unauthorized or new_ports or high_risk),
    }


def describe_ports(ports: Iterable[int], fallback: str) -> str:
    return ", ".join(f"{p}({DEFAULT_PORTS.get(p, fallback)})" for p in ports)


def build_report(
    *,
    timestamp_str: str,
    local_ip: str,
    network: ipaddress.IPv4Network,
    public_ip: Optional[str],
    baseline_path: Path,
    devices: List[dict],
    result: dict,
    created_initial: bool,
    approved: bool,
) -> str:
    """사람이 읽는 텍스트 리포트를 만듭니다."""
    lines: List[str] = [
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
            "[안내] 기준 목록(known_devices.json)을 새로 만들었습니다. "
            "다음 실행부터 이 목록에 없는 기기와 새로 열린 포트를 경고합니다."
        )
        lines.append("")
    if approved:
        lines.append("[안내] --approve-all: 아래에 나온 신규 기기와 새 포트를 기준 목록에 승인해 두었습니다.")
        lines.append("")

    lines.append("[1] 미인가·신규 기기 탐지 결과")
    if result["unauthorized_devices"]:
        for dev in result["unauthorized_devices"]:
            host_label = f" ({dev['hostname']})" if dev["hostname"] else ""
            ports_str = ", ".join(str(p) for p in dev["open_ports"]) or "없음"
            lines.append(
                f"  [경고] 미인가 기기: IP={dev['ip']} | MAC={dev['mac']}{host_label} | 오픈 포트={ports_str}"
            )
    else:
        lines.append("  - 미인가 기기 없음 (정상)")
    lines.append("")

    lines.append("[2] 신규 오픈 포트 변화 탐지")
    if result["new_port_alerts"]:
        for dev, added_ports in result["new_port_alerts"]:
            lines.append(
                f"  [경고] 신규 포트 개방: IP={dev['ip']} (MAC={dev['mac']}) -> {describe_ports(added_ports, 'Custom')}"
            )
    else:
        lines.append("  - 기준 대비 새로 열린 포트 없음 (정상)")
    lines.append("")

    lines.append("[3] 고위험 오픈 포트 현황 (Telnet/FTP/SMB/RDP/VNC 등)")
    if result["high_risk_alerts"]:
        for dev, risky in result["high_risk_alerts"]:
            lines.append(
                f"  [주의] 고위험 포트 열림: IP={dev['ip']} (MAC={dev['mac']}) -> {describe_ports(risky, 'Risk')}"
            )
    else:
        lines.append("  - 승인되지 않은 고위험 오픈 포트 없음 (정상)")
    for dev, risky in result.get("approved_high_risk", []):
        lines.append(
            f"  [참고] 기준 목록에서 허용한 고위험 포트: IP={dev['ip']} -> {describe_ports(risky, 'Risk')}"
        )
    lines.append("")

    lines.append("[4] 전체 탐지 기기 상세 목록")
    for dev in devices:
        tag = " [현재 PC]" if dev["is_local"] else ""
        host_label = f" | 호스트명={dev['hostname']}" if dev["hostname"] else ""
        ports_str = (
            ", ".join(f"{p}/{DEFAULT_PORTS.get(p, 'TCP').split()[0]}" for p in dev["open_ports"])
            if dev["open_ports"]
            else "없음"
        )
        lines.append(
            f"  - {dev['ip']:<15} | MAC={dev['mac']:<17}{host_label}{tag} | 포트: {ports_str}"
        )

    return "\n".join(lines) + "\n"


def build_json_report(
    *, timestamp_str: str, network: ipaddress.IPv4Network, devices: List[dict], result: dict
) -> dict:
    """다른 도구에서 읽기 쉬운 JSON 리포트를 만듭니다."""

    def pairs(items: List[Tuple[dict, List[int]]]) -> List[dict]:
        return [{"ip": d["ip"], "mac": d["mac"], "ports": ports} for d, ports in items]

    return {
        "tool": "home-net-audit",
        "version": __version__,
        "timestamp": timestamp_str,
        "subnet": str(network),
        "devices": devices,
        "unauthorized_devices": [{"ip": d["ip"], "mac": d["mac"]} for d in result["unauthorized_devices"]],
        "new_port_alerts": pairs(result["new_port_alerts"]),
        "high_risk_alerts": pairs(result["high_risk_alerts"]),
        "approved_high_risk": pairs(result.get("approved_high_risk", [])),
        "has_alert": result["has_alert"],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="가정용 네트워크 미인가 기기 및 오픈 포트 자동 보안 점검 도구 (본인이 관리하는 사설 네트워크 전용)"
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--subnet", help="점검할 사설 서브넷 CIDR (예: 192.168.0.0/24, 최대 /22). 미지정 시 자동 감지")
    parser.add_argument(
        "--ports",
        help="점검할 TCP 포트 목록(쉼표 구분, 범위 가능: 8000-8010). 미지정 시 주요 위험 포트 15개 점검",
    )
    parser.add_argument("--baseline", default="known_devices.json", help="기준 기기 목록 JSON 파일 경로 (기본값: known_devices.json)")
    parser.add_argument("--report-dir", default="audit_reports", help="점검 리포트 저장 폴더 (기본값: audit_reports)")
    parser.add_argument("--init", action="store_true", help="현재 발견된 기기와 포트 상태를 새 기준 목록(Baseline)으로 저장")
    parser.add_argument("--approve-all", action="store_true", help="신규로 발견된 기기와 포트를 기존 기준 목록에 추가 승인")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="기준 목록에서 허용한 고위험 포트도 매번 경고로 처리(종료 코드 2)",
    )
    parser.add_argument("--json", action="store_true", help="텍스트 리포트와 함께 같은 이름의 .json 리포트도 저장")
    parser.add_argument("--no-public-ip", action="store_true", help="외부 공인 IP 조회를 생략하고 오프라인으로만 점검")
    parser.add_argument("--webhook-url", help="이상 탐지 시 알림을 보낼 Slack/Discord 웹훅 URL (https만 허용; 미지정 시 HOME_NET_AUDIT_WEBHOOK_URL 환경변수 사용)")
    parser.add_argument("--always-notify", action="store_true", help="이상이 없을 때도 웹훅 알림 전송")
    parser.add_argument("--timeout", type=float, default=0.5, help="포트 점검 타임아웃(초, 0.1~10, 기본값: 0.5)")
    return parser


def collect_devices(
    all_ips: List[str], arp_map: Dict[str, str], local_ip: str, ports: List[int], timeout: float
) -> List[dict]:
    """발견한 IP마다 열린 포트와 호스트명을 모읍니다."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(all_ips) or 1)) as executor:
        port_futures = {executor.submit(scan_host_ports, ip, ports, timeout): ip for ip in all_ips}
        name_futures = {executor.submit(resolve_hostname, ip): ip for ip in all_ips}
        open_ports_by_ip = {port_futures[f]: f.result() for f in concurrent.futures.as_completed(port_futures)}
        hostnames_by_ip = {name_futures[f]: f.result() for f in concurrent.futures.as_completed(name_futures)}

    devices: List[dict] = []
    for ip in all_ips:
        mac = arp_map.get(ip, "LOCAL_HOST" if ip == local_ip else f"UNKNOWN_MAC_{ip}")
        devices.append(
            {
                "ip": ip,
                "mac": mac,
                "hostname": hostnames_by_ip.get(ip, ""),
                "open_ports": open_ports_by_ip.get(ip, []),
                "is_local": ip == local_ip,
            }
        )
    return devices


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    # 입력값부터 확인해서, 잘못된 옵션이면 네트워크를 건드리기 전에 멈춥니다.
    try:
        ports = parse_ports(args.ports)
        if not 0.1 <= args.timeout <= 10:
            raise ValueError("--timeout 은 0.1~10초 사이여야 합니다.")
        raw_webhook = args.webhook_url or os.environ.get("HOME_NET_AUDIT_WEBHOOK_URL", "").strip()
        webhook_url = validate_webhook_url(raw_webhook) if raw_webhook else None
        requested_net = ipaddress.IPv4Network(args.subnet, strict=False) if args.subnet else None
        if requested_net is not None:
            validate_scan_network(requested_net)
    except ValueError as exc:
        print(f"[오류] {exc}", file=sys.stderr)
        return 1

    if requested_net is not None:
        local_ip, detected_net = "", requested_net
    else:
        try:
            local_ip, detected_net = detect_local_ip_and_subnet()
        except (RuntimeError, OSError, ValueError) as exc:
            print(f"[오류] {exc}", file=sys.stderr)
            return 1

    network = requested_net or detected_net
    try:
        validate_scan_network(network)
    except ValueError as exc:
        print(f"[오류] {exc}", file=sys.stderr)
        return 1

    now = datetime.datetime.now()
    timestamp_str = now.strftime("%Y-%m-%d %H:%M:%S")
    file_ts = now.strftime("%Y%m%d_%H%M%S")
    baseline_path = Path(args.baseline).resolve()
    report_dir = Path(args.report_dir).resolve()

    print(f"[*] 점검 시작: {timestamp_str}")
    print(f"[*] 로컬 IP: {local_ip or '알 수 없음'} | 대상 서브넷: {network} | 점검 포트 수: {len(ports)}개")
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
    if args.init:
        baseline = build_baseline(devices, timestamp_str)
        created_initial = True
    else:
        try:
            baseline = load_baseline(baseline_path)
        except BaselineCorruptError as exc:
            print(f"[오류] {exc}", file=sys.stderr)
            return 1
        if not baseline:
            baseline = build_baseline(devices, timestamp_str)
            created_initial = True

    result = compare_with_baseline(
        devices, baseline, timestamp_str, approve_all=args.approve_all, strict=args.strict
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
        approved=args.approve_all,
    )
    report_dir.mkdir(parents=True, exist_ok=True)
    report_file = report_dir / f"net_audit_{file_ts}.txt"
    report_file.write_text(report_text, encoding="utf-8")
    if args.json:
        json_file = report_file.with_suffix(".json")
        json_file.write_text(
            json.dumps(
                build_json_report(timestamp_str=timestamp_str, network=network, devices=devices, result=result),
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )

    print("")
    print(report_text)
    print(f"[*] 리포트 저장 완료: {report_file}")

    has_alert = result["has_alert"]
    if args.approve_all:
        # 승인한 항목은 더 이상 이상으로 보지 않습니다. --strict면 고위험 포트는 계속 경고합니다.
        has_alert = bool(args.strict and result["high_risk_alerts"])

    if webhook_url and (has_alert or args.always_notify):
        status_title = "보안 경고 발견" if has_alert else "정기 점검 정상"
        summary = (
            f"[{status_title}] 가정용 네트워크 점검 ({timestamp_str})\n"
            f"- 대상: {network} (총 {len(devices)}대)\n"
            f"- 미인가 기기: {len(result['unauthorized_devices'])}대\n"
            f"- 신규 오픈 포트 기기: {len(result['new_port_alerts'])}대\n"
            f"- 고위험 포트 기기: {len(result['high_risk_alerts'])}대\n"
            f"- 상세 리포트: {report_file.name}"
        )
        ok, detail = send_webhook(webhook_url, summary)
        print(f"[*] 웹훅 알림 전송 {'성공' if ok else '실패'} ({detail})")

    return 2 if has_alert else 0


if __name__ == "__main__":
    sys.exit(main())
