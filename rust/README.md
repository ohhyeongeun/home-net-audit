# home-net-audit (Rust 구현)

[한국어](README.md) | [English](README.en.md) | [简体中文](README.zh.md)

Python판 `home_net_audit.py` v1.2.0과 CLI·출력·종료 코드·보안 검사를 맞춘 병행 Rust 구현입니다. 기존 `known_devices.json` 기준 파일과 리포트 형식을 그대로 공유합니다.

## 빌드와 실행

```bash
cargo build --release
./target/release/home-net-audit --init          # 최초 기준 목록 생성
./target/release/home-net-audit                 # 정기 점검 (이상 시 종료 코드 2)
./target/release/home-net-audit --webhook-url "https://hooks.slack.com/services/..."
```

## Python판과의 차이

- 웹훅·공인 IP 조회는 DNS를 한 번만 해석해 전부 공인 IP인지 확인한 뒤 그 IP로 직접 연결합니다(재결합 TOCTOU 방지). 리다이렉트는 따르지 않습니다.
- 잘못된 웹훅 포트(예: 99999)와 CGNAT(100.64.0.0/10) 대상도 거부합니다.
- 기준 파일은 원자적 교체로 저장하고 Unix에서는 권한 0600을 적용합니다.
- Windows에서는 역방향 DNS 호스트명 조회를 생략합니다.
