[한국어](README.md) | [English](README.en.md)

# home-net-audit

Windows, macOS, Linux, NAS 및 라즈베리파이 환경에서 **별도 패키지 설치 없이 Python 3 기본 라이브러리만으로** 가정용 네트워크의 미인가 기기와 오픈 포트를 자동 점검하는 경량 보안 감사 도구입니다.

> **본인이 관리하는 네트워크에서만 사용하세요.** 이 도구는 집이나 내가 관리하는 사무실의 사설 네트워크(예: `192.168.0.0/24`)만 점검하도록 만들어졌습니다. 공인 주소 대역이나 `/22`보다 큰 대역은 실행 전에 거절합니다. 남의 네트워크를 허락 없이 점검하면 법적으로 문제가 될 수 있습니다.

## 주요 기능

- **내부 네트워크 활성 기기 탐색 및 오프라인 OUI 제조사 식별**: 로컬 서브넷(`/24`)을 병렬 Ping으로 스캔하고 OS ARP 테이블(`arp -a` / `ip neigh`)을 파싱해 IP·MAC 주소·호스트명·제조사(Apple, Samsung, Intel, Raspberry Pi, Synology, QNAP, TP-Link, ASUS, Netgear, EFM/ipTIME, LG, Espressif 등 및 랜덤 MAC)를 수집합니다.
- **미인가·신규 기기 및 상태 변화 탐지**: 기준 목록(`known_devices.json`)과 대조해 등록되지 않은 새 기기(MAC)를 즉시 경고하고, 기존 기기의 IP 변경(`ip_changes`)과 오프라인 기기(`offline_devices`)를 함께 기록합니다.
- **오픈 포트 및 고위험 포트 점검**: 주요 15개 TCP 포트(FTP, SSH, Telnet, SMB, RDP, VNC 등)를 점검해 기준 대비 새로 열린 포트와 고위험 포트를 탐지합니다.
- **리포트 자동 저장·보관 관리 및 웹훅 알림**: `audit_reports/` 폴더에 타임스탬프별 텍스트/JSON 리포트를 저장하고 `--keep-reports`로 보관 개수를 관리하며, 이상 발견 시 외부 공개 HTTPS Slack/Discord 웹훅으로 요약 알림을 전송합니다.

## 빠른 시작

### 1. 기준 목록 초기화 (최초 1회)

집 안의 정상 기기만 연결된 상태에서 기준 목록(`known_devices.json`)을 생성합니다.

```bash
python3 home_net_audit.py --init
```

### 2. 정기 보안 점검 실행

```bash
python3 home_net_audit.py
```

- 이상이 없으면 종료 코드 `0`, 미인가 기기·신규 포트·승인되지 않은 고위험 포트가 발견되면 종료 코드 `2`, 잘못된 옵션이나 손상된 기준 파일 오류면 `1`을 반환합니다.
- 기준 목록에서 이미 허용한 고위험 포트(예: NAS의 SMB 445)는 리포트에 참고로만 표시합니다. 매번 경고로 받고 싶으면 `--strict`를 붙이세요.

### 3. 이상 발견 시 웹훅 알림 전송

```bash
python3 home_net_audit.py --webhook-url "https://hooks.slack.com/services/..."
```

### 4. 새로 추가한 정상 기기 승인

특정 MAC 주소만 선택 승인(`--approve`, 여러 번 지정 가능)하거나, 발견된 전체 변경 사항을 승인(`--approve-all`)할 수 있습니다.

```bash
python3 home_net_audit.py --approve A4:2B:B0:11:22:33
python3 home_net_audit.py --approve-all
```

## 주요 옵션

| 옵션 | 설명 | 기본값 |
| :--- | :--- | :--- |
| `--subnet` | 점검할 사설 서브넷 CIDR (예: `192.168.0.0/24`, 최대 `/22`) | 로컬 IP 기반 자동 감지 |
| `--ports` | 점검할 TCP 포트 목록 (쉼표 구분, `8000-8010` 같은 범위 가능, 최대 1,024개) | 주요 15개 포트 |
| `--baseline` | 기준 기기 목록 JSON 파일 경로 | `known_devices.json` |
| `--report-dir` | 점검 리포트 저장 폴더 | `audit_reports` |
| `--keep-reports N` | 최근 `N`회분 리포트(`.txt`/`.json` 쌍)만 남기고 오래된 리포트 삭제 | 제한 없음 |
| `--init` | 현재 네트워크 상태를 새 기준 목록으로 저장 | `false` |
| `--approve MAC` | 특정 MAC 주소의 기기·포트만 기준 목록에 선택 승인 (반복 지정 가능) | 없음 |
| `--approve-all` | 신규 기기·포트를 기준 목록에 일괄 승인 | `false` |
| `--strict` | 기준 목록에서 허용한 고위험 포트도 매번 경고(종료 코드 2) | `false` |
| `--json` | 같은 이름의 `.json` 리포트도 함께 저장 | `false` |
| `--no-public-ip` | 외부 공인 IP 조회 생략 (완전 오프라인 점검) | `false` |
| `--webhook-url` | Slack/Discord 알림 웹훅 URL (외부 공개 `https://`만 허용, 리다이렉트 차단) | 없음 |
| `--always-notify` | 이상이 없을 때도 웹훅 알림 전송 | `false` |
| `--timeout` | 포트 점검 타임아웃(초, 0.1~10) | `0.5` |

## 정기 자동 실행 등록

- **Linux / macOS / NAS (`crontab -e`, 매일 오전 9시)**:
  ```cron
  0 9 * * * /usr/bin/python3 /경로/home_net_audit.py --keep-reports 30 --webhook-url "웹훅URL"
  ```
- **Windows (관리자 PowerShell, 매일 오전 9시)**:
  ```powershell
  schtasks /create /tn "HomeNetAudit" /tr "python C:\경로\home_net_audit.py --keep-reports 30" /sc daily /st 09:00
  ```

## 알아 두면 좋은 점

- `known_devices.json`과 `audit_reports/`에는 집 안 기기의 IP·MAC 주소가 담깁니다. `.gitignore`에 넣어 두었으니 저장소에 올리지 마세요.
- 기준 목록 파일이 손상되었을 때는 데이터 유실을 막기 위해 덮어쓰지 않고 종료 코드 `1`로 중단합니다. 백업 후 `--init`으로 다시 생성하세요.
- ARP 테이블에서 MAC을 못 찾은 기기는 `UNKNOWN_MAC_<IP>`로 기록됩니다. 이런 기기는 IP가 바뀌면 새 기기로 보일 수 있습니다.
- 외부 공인 IP 조회(`api.ipify.org`)가 싫으면 `--no-public-ip`를 쓰세요.

## 테스트 및 린트

실제 네트워크를 건드리지 않는 단위 테스트와 린트입니다.

```bash
python3 -m unittest discover -s tests -v
ruff check .
```

## 기여하기

기여 방법과 받지 않는 기여(공격 기능 등)는 [CONTRIBUTING.md](CONTRIBUTING.md)를 참고해 주세요.

## 라이선스

이 프로젝트는 [MIT License](LICENSE)를 따릅니다.
