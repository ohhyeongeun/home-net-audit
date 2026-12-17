# Changelog

## [1.2.0] - 2026-12-17

### Added
- 오프라인 OUI 제조사 조회 테이블(Apple, Samsung, Intel, Raspberry Pi, Synology, QNAP, TP-Link, ASUS, Netgear, EFM/ipTIME, LG, Espressif 등 및 랜덤/사설 MAC 판별)을 텍스트·JSON 리포트에 표시
- 기준 기기의 IP 변경 탐지(`ip_changes`) 및 오프라인 기준 기기 목록(`offline_devices`) 표시
- `--approve <MAC>`(반복 지정 가능): 특정 MAC 주소의 기기·포트만 선택 승인
- `--keep-reports <N>`: 최근 N회분 리포트(.txt/.json 쌍)만 유지하고 오래된 리포트 자동 정리
- `pyproject.toml`(패키지 메타데이터, `home-net-audit` 콘솔 스크립트, `ruff` 설정) 및 CI `ruff check` 단계 추가

### Changed
- 손상되거나 읽을 수 없는 기준 목록(`known_devices.json`)을 빈 파일로 오인해 덮어쓰지 않도록 보호합니다(`--init`을 명시하지 않으면 오류 코드 1로 중단). 기준 목록은 임시 파일 + `os.replace`로 원자적 저장합니다.
- 웹훅 전송을 강화했습니다: 루프백·사설·링크로컬 등 내부망 대상 차단(URL 및 DNS 해석 IP 모두 검증), HTTP 리다이렉트 차단(HTTPS->HTTP 다운그레이드 방지), `User-Agent`를 `home-net-audit/1.2.0`으로 통일.
- `fetch_public_ip` 응답 크기 제한 및 JSON 객체·IP 유효성 검증 추가.
- `MAC_REGEX` 경계 강화(IPv6·긴 16진수 문자열 오탐 방지) 및 모든 IEEE 멀티캐스트 MAC(첫 옥텟 최하위 비트 1) 자동 제외.

### Fixed
- Windows `ping_host`가 `Destination host unreachable`(종료 코드 0) 응답을 활성 호스트로 오탐하던 문제(`TTL=` 응답 확인)
- 리포트 안내문에 기준 파일명이 `known_devices.json`으로 고정 표시되던 문제
- 같은 초에 연속 실행 시 리포트 파일명이 덮어씌워지던 충돌 문제
- `--init --approve-all` 동시 실행 시 오해 소지가 있는 승인 안내 배너가 함께 출력되던 문제

## [1.1.0] - 2026-12-16

### Added
- `--strict`: 기준 목록에서 허용한 고위험 포트도 매번 경고로 처리
- `--json`: 텍스트 리포트와 같은 이름의 JSON 리포트 저장
- `--ports`에 범위 입력(예: `8000-8010`) 지원, `--version` 옵션
- 표준 라이브러리 `unittest` 테스트 18개와 Windows·macOS·Linux CI

### Changed
- 점검 대상을 **사설·링크 로컬 대역(최대 /22)** 으로 제한합니다. 공인 주소 대역이나 너무 큰 대역은 실행 전에 거절합니다.
- 기준 목록에서 이미 허용한 고위험 포트(예: NAS의 SMB)는 경고가 아닌 참고로 표시해, 승인 후에도 매일 종료 코드 2가 나오던 문제를 고쳤습니다.
- `--approve-all`로 승인한 실행은 종료 코드 0으로 끝납니다(`--strict`와 고위험 포트가 함께면 2).
- 웹훅 주소는 `https://`만 허용하고, 전송 실패 메시지에서 웹훅 토큰을 가립니다.

### Fixed
- `--ports 22,abc`처럼 잘못된 값을 넣으면 파이썬 오류 화면이 나오던 문제
- 로컬 IP를 찾지 못하면 `127.0.1.0/24` 같은 루프백 대역을 점검하던 문제
- `ip neigh`의 `FAILED`/`INCOMPLETE` 항목을 기기로 오인할 수 있던 문제

## [1.0.0] - 2026-12-12

- 첫 공개: 활성 기기 탐색, 기준 목록 대비 미인가 기기·신규 포트 탐지, 리포트 저장, 웹훅 알림
