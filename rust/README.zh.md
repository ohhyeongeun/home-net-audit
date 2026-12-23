# home-net-audit（Rust 实现）

[한국어](README.md) | [English](README.en.md) | [简体中文](README.zh.md)

与 Python 版 `home_net_audit.py` v1.2.0 的 CLI、输出、退出代码和安全检查保持一致的并行 Rust 实现。共享现有的 `known_devices.json` 基准文件和报告格式。

## 构建与运行

```bash
cargo build --release
./target/release/home-net-audit --init
./target/release/home-net-audit                 # 发现异常时退出代码为 2
./target/release/home-net-audit --webhook-url "https://hooks.slack.com/services/..."
```

## 与 Python 版的差异

- Webhook/公网 IP 请求只解析一次 DNS，确认全部为公网 IP 后直接连接该 IP（防止重绑定 TOCTOU），且不跟随重定向。
- 拒绝无效的 webhook 端口（如 99999）和 CGNAT（100.64.0.0/10）目标。
- 基准文件以原子替换方式保存，Unix 下权限为 0600。
- Windows 下跳过反向 DNS 主机名查询。
