# home-net-audit (Rust implementation)

[한국어](README.md) | [English](README.en.md) | [简体中文](README.zh.md)

A parallel Rust implementation matching the Python `home_net_audit.py` v1.2.0 CLI, output, exit codes, and security checks. It shares the existing `known_devices.json` baseline and report formats.

## Build and run

```bash
cargo build --release
./target/release/home-net-audit --init
./target/release/home-net-audit                 # exit code 2 on alerts
./target/release/home-net-audit --webhook-url "https://hooks.slack.com/services/..."
```

## Differences from the Python version

- Webhook/public-IP requests resolve DNS once, verify all addresses are public, then connect to the pinned IP (no re-resolution TOCTOU). Redirects are not followed.
- Invalid webhook ports (e.g. 99999) and CGNAT (100.64.0.0/10) targets are rejected.
- The baseline is saved atomically with 0600 permissions on Unix.
- Reverse-DNS hostname lookup is skipped on Windows.
