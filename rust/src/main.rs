//! 가정용 네트워크 보안 자동 점검 도구 (Rust 구현)
//! Python판 home_net_audit.py v1.2.0과 CLI·출력·종료 코드·보안 검사를 맞춘 병행 구현입니다.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

const VERSION: &str = "1.2.0";
const MAX_SCAN_ADDRESSES: u64 = 1024;
const MAX_PORTS: usize = 1024;
const MAX_PUBLIC_IP_BYTES: usize = 4096;

fn default_ports() -> Vec<(u16, &'static str)> {
    vec![
        (21, "FTP (평문 파일전송)"), (22, "SSH (원격 터미널)"),
        (23, "Telnet (비암호화 원격접속)"), (53, "DNS"),
        (80, "HTTP (웹 관리/서비스)"), (135, "MS-RPC"), (139, "NetBIOS"),
        (443, "HTTPS"), (445, "SMB (파일공유)"), (3306, "MySQL/MariaDB"),
        (3389, "RDP (윈도우 원격데스크톱)"), (5000, "UPnP/NAS 관리"),
        (5900, "VNC (원격화면)"), (8080, "HTTP-Alt (관리페이지/프록시)"),
        (8443, "HTTPS-Alt"),
    ]
}
fn port_desc(p: u16) -> Option<&'static str> {
    default_ports().into_iter().find(|(x, _)| *x == p).map(|(_, d)| d)
}
const HIGH_RISK: [u16; 8] = [21, 23, 135, 139, 445, 3306, 3389, 5900];

// ---------- MAC / OUI ----------
pub fn normalize_mac(raw: &str) -> String {
    let parts: Vec<&str> = raw.trim().split([':', '-']).collect();
    if parts.len() != 6 { return raw.to_uppercase(); }
    parts.iter().map(|p| format!("{:0>2}", p.to_uppercase())).collect::<Vec<_>>().join(":")
}
pub fn is_ignored_mac(mac: &str) -> bool {
    let mac = mac.to_uppercase();
    if mac == "FF:FF:FF:FF:FF:FF" || mac == "00:00:00:00:00:00" { return true; }
    match u8::from_str_radix(mac.split(':').next().unwrap_or(""), 16) {
        Ok(v) => v & 1 == 1,
        Err(_) => false,
    }
}
fn strict_mac(mac: &str) -> bool {
    let p: Vec<&str> = mac.split(':').collect();
    p.len() == 6 && p.iter().all(|x| x.len() == 2 && x.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()))
}
pub fn lookup_vendor(mac: &str) -> String {
    let norm = mac.to_uppercase();
    if !strict_mac(&norm) { return String::new(); }
    if let Some(v) = oui_vendor(&norm[..8]) { return v.to_string(); }
    if u8::from_str_radix(&norm[..2], 16).unwrap_or(0) & 2 != 0 { return "랜덤/사설 MAC".into(); }
    String::new()
}
fn oui_vendor(prefix: &str) -> Option<&'static str> {
    Some(match prefix {
        "00:03:93" | "00:1B:63" | "3C:15:C2" | "A4:83:E7" | "DC:A9:04" | "F0:18:98" => "Apple",
        "00:12:47" | "00:1A:8A" | "38:01:97" | "5C:0A:5B" | "8C:77:12" | "CC:07:AB" => "Samsung",
        "00:13:02" | "00:1B:21" | "3C:97:0E" | "48:51:B7" | "A4:34:D9" | "F4:8C:50" => "Intel",
        "28:CD:C1" | "2C:CF:67" | "B8:27:EB" | "D8:3A:DD" | "DC:A6:32" | "E4:5F:01" => "Raspberry Pi",
        "00:11:32" | "90:09:D0" => "Synology",
        "00:08:9B" | "24:5E:BE" => "QNAP",
        "14:CC:20" | "50:C7:BF" | "A4:2B:B0" | "C0:25:E9" | "EC:08:6B" => "TP-Link",
        "04:D4:C4" | "1C:87:2C" | "2C:56:DC" | "AC:9E:17" | "F0:79:59" => "ASUS",
        "00:14:6C" | "20:4E:7F" | "A0:40:A0" | "C0:3F:0E" => "Netgear",
        "00:08:9F" | "00:26:66" | "64:E5:99" | "70:5D:CC" | "88:36:6C" | "90:9F:33" => "EFM/ipTIME",
        "00:1C:62" | "00:E0:91" | "34:4D:F7" | "64:BC:0C" | "A8:23:FE" => "LG",
        "24:0A:C4" | "30:AE:A4" | "7C:9E:BD" | "A4:CF:12" | "EC:62:60" => "Espressif",
        "3C:5A:B4" | "F4:F5:D8" => "Google",
        "04:18:D6" | "FC:EC:DA" => "Ubiquiti",
        "00:E0:4C" => "Realtek",
        "00:14:22" | "F8:B1:56" => "Dell",
        "00:21:CC" | "98:FA:9B" => "Lenovo",
        "00:1A:4B" | "3C:D9:2B" => "HP",
        "28:6C:07" | "64:09:80" => "Xiaomi",
        "00:1D:BA" | "AC:9B:0A" => "Sony",
        "00:1B:EA" | "98:B6:E9" => "Nintendo",
        "00:50:F2" | "28:18:78" => "Microsoft",
        "00:1A:70" | "C0:C1:C0" => "Cisco/Linksys",
        _ => return None,
    })
}

/// MAC 후보 스캔: Python MAC_REGEX와 동일하게 경계(앞뒤가 hex/:/- 아님)와 단일 구분자를 강제.
fn find_mac(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let boundary_bad = |c: u8| c.is_ascii_hexdigit() || c == b':' || c == b'-';
    for start in 0..b.len() {
        if !b[start].is_ascii_hexdigit() { continue; }
        if start > 0 && boundary_bad(b[start - 1]) { continue; }
        for sep in [b':', b'-'] {
            let mut pos = start; let mut ok = true;
            for i in 0..6 {
                let gstart = pos;
                while pos < b.len() && b[pos].is_ascii_hexdigit() && pos - gstart < 2 { pos += 1; }
                if pos == gstart { ok = false; break; }
                // 3자리 이상 hex 그룹이면 거부 (다음 문자도 hex)
                if pos < b.len() && b[pos].is_ascii_hexdigit() { ok = false; break; }
                if i < 5 {
                    if pos >= b.len() || b[pos] != sep { ok = false; break; }
                    pos += 1;
                }
            }
            if ok && (pos >= b.len() || !boundary_bad(b[pos])) {
                return Some(s[start..pos].to_string());
            }
        }
    }
    None
}
fn find_ip(s: &str) -> Option<String> {
    let b = s.as_bytes();
    for start in 0..b.len() {
        if !b[start].is_ascii_digit() { continue; }
        if start > 0 && (b[start-1].is_ascii_alphanumeric() || b[start-1] == b'_') { continue; }
        let mut pos = start; let mut ok = true;
        for i in 0..4 {
            let g = pos;
            while pos < b.len() && b[pos].is_ascii_digit() && pos - g < 3 { pos += 1; }
            if pos == g || (pos < b.len() && b[pos].is_ascii_digit()) { ok = false; break; }
            if i < 3 { if pos >= b.len() || b[pos] != b'.' { ok = false; break; } pos += 1; }
        }
        if ok && (pos >= b.len() || !(b[pos].is_ascii_alphanumeric() || b[pos] == b'_')) {
            return Some(s[start..pos].to_string());
        }
    }
    None
}
pub fn parse_approve_macs(raw: &[String]) -> Result<BTreeSet<String>, String> {
    let mut out = BTreeSet::new();
    for r in raw {
        let t = r.trim();
        if t.is_empty() { return Err("--approve MAC 주소가 비어 있습니다.".into()); }
        match find_mac(t) {
            Some(m) if m == t => {}
            _ => return Err(format!("--approve 값 '{t}' 은(는) 올바른 MAC 주소가 아닙니다. 예: AA:BB:CC:DD:EE:FF")),
        }
        let norm = normalize_mac(t);
        if is_ignored_mac(&norm) {
            return Err(format!("--approve 값 '{norm}' 은(는) 승인할 수 없는 특수 MAC 주소입니다."));
        }
        out.insert(norm);
    }
    Ok(out)
}

// ---------- 네트워크 범위 ----------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network { pub addr: Ipv4Addr, pub prefix: u8 }
impl Network {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (ip_s, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, p.parse::<u8>().map_err(|_| format!("'{s}' 은(는) 올바른 IPv4 네트워크가 아닙니다."))?),
            None => (s, 32),
        };
        if prefix > 32 { return Err(format!("'{s}' 은(는) 올바른 IPv4 네트워크가 아닙니다.")); }
        let ip: Ipv4Addr = ip_s.parse().map_err(|_| format!("'{s}' 은(는) 올바른 IPv4 네트워크가 아닙니다."))?;
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        Ok(Self { addr: Ipv4Addr::from(u32::from(ip) & mask), prefix })
    }
    pub fn num_addresses(&self) -> u64 { 1u64 << (32 - self.prefix) }
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) };
        u32::from(ip) & mask == u32::from(self.addr)
    }
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let base = u32::from(self.addr); let n = self.num_addresses();
        if self.prefix >= 31 { return (0..n).map(|i| Ipv4Addr::from(base + i as u32)).collect(); }
        (1..n - 1).map(|i| Ipv4Addr::from(base + i as u32)).collect()
    }
}
impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{}/{}", self.addr, self.prefix) }
}
fn in_range(ip: u32, base: &str, prefix: u8) -> bool {
    Network::parse(&format!("{base}/{prefix}")).map(|n| n.contains(Ipv4Addr::from(ip))).unwrap_or(false)
}
fn net_within(net: &Network, base: &str, prefix: u8) -> bool {
    net.prefix >= prefix && in_range(u32::from(net.addr), base, prefix)
}
pub fn validate_scan_network(net: &Network) -> Result<(), String> {
    let a = u32::from(net.addr);
    let loopback = net_within(net, "127.0.0.0", 8);
    let multicast = in_range(a, "224.0.0.0", 4);
    let unspecified = net.addr == Ipv4Addr::UNSPECIFIED;
    let reserved = in_range(a, "240.0.0.0", 4);
    if loopback || multicast || unspecified || reserved {
        return Err(format!("{net} 은(는) 점검할 수 없는 특수 대역입니다."));
    }
    // Python ipaddress is_private/is_link_local 범위와 동일하게 유지
    let private = [("10.0.0.0",8),("172.16.0.0",12),("192.168.0.0",16),("169.254.0.0",16),
        ("192.0.0.0",29),("192.0.2.0",24),("198.18.0.0",15),("198.51.100.0",24),("203.0.113.0",24)]
        .iter().any(|(b,p)| net_within(net, b, *p));
    if !private {
        return Err(format!("{net} 은(는) 공인(인터넷) 주소 대역입니다. 이 도구는 본인이 관리하는 사설 네트워크 (예: 192.168.0.0/24, 10.0.0.0/24)만 점검합니다."));
    }
    if net.num_addresses() > MAX_SCAN_ADDRESSES {
        return Err(format!("{net} 은(는) 주소가 {}개라 너무 큽니다. 최대 /22({}개)까지 점검할 수 있습니다.",
            comma(net.num_addresses()), comma(MAX_SCAN_ADDRESSES)));
    }
    Ok(())
}
fn comma(n: u64) -> String {
    let s = n.to_string(); let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 { out.push(','); }
        out.push(c);
    } out
}

// ---------- 기기 / 기준 목록 ----------
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Device {
    pub ip: String, pub mac: String, pub vendor: String, pub hostname: String,
    pub open_ports: Vec<u16>, pub is_local: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Default)]
pub struct BaselineEntry {
    // Python판 json.dump(sort_keys=True)와 같은 알파벳 순서로 직렬화
    #[serde(default)] pub allowed_ports: Vec<u16>,
    #[serde(default)] pub first_seen: String,
    #[serde(default)] pub hostname: String,
    #[serde(default)] pub last_ip: String,
    #[serde(default)] pub last_seen: String,
    #[serde(default)] pub note: String,
}
pub type Baseline = BTreeMap<String, BaselineEntry>;

pub fn load_baseline(path: &Path) -> Result<Option<Baseline>, String> {
    if !path.exists() { return Ok(None); }
    let raw = std::fs::read(path).map_err(|e| baseline_read_err(path, &e.to_string()))?;
    let text = String::from_utf8_lossy(&raw).trim_start_matches('\u{feff}').to_string();
    let data: serde_json::Value = serde_json::from_str(&text)
        .map_err(|_| baseline_read_err(path, "JSONDecodeError"))?;
    validate_baseline_data(&data, path).map(Some)
}
fn baseline_read_err(path: &Path, kind: &str) -> String {
    format!("기준 목록 파일({})을 읽거나 해석할 수 없습니다({kind}). 기존 파일 보호를 위해 중단합니다. 새로 만들려면 백업 후 --init 을 사용하세요.", path.display())
}
fn validate_baseline_data(data: &serde_json::Value, path: &Path) -> Result<Baseline, String> {
    let obj = data.as_object().ok_or_else(|| format!(
        "기준 목록 파일({})의 최상위 JSON 구조는 객체({{}})여야 합니다. 백업 후 --init 으로 재생성하세요.", path.display()))?;
    let mut out = Baseline::new();
    for (key, entry) in obj {
        let e = entry.as_object().filter(|_| !key.trim().is_empty()).ok_or_else(|| format!(
            "기준 목록 파일({})에 잘못된 기기 항목이 포함되어 있습니다. 백업 후 --init 으로 재생성하세요.", path.display()))?;
        let mut ports: Vec<u16> = Vec::new();
        if let Some(ap) = e.get("allowed_ports") {
            let arr = ap.as_array().ok_or_else(|| format!(
                "기준 목록 파일({})의 '{key}' 항목 allowed_ports 형식이 잘못되었습니다.", path.display()))?;
            for p in arr {
                match p.as_u64() {
                    Some(v) if (1..=65535).contains(&v) => ports.push(v as u16),
                    _ => return Err(format!("기준 목록 파일({})의 '{key}' 항목 allowed_ports 형식이 잘못되었습니다.", path.display())),
                }
            }
        }
        ports.sort_unstable(); ports.dedup();
        let get = |f: &str| -> Result<String, String> {
            match e.get(f) {
                None | Some(serde_json::Value::Null) => Ok(String::new()),
                Some(serde_json::Value::String(s)) => Ok(s.clone()),
                _ => Err(format!("기준 목록 파일({})의 '{key}' 항목 '{f}' 필드가 문자열이 아닙니다.", path.display())),
            }
        };
        out.insert(key.clone(), BaselineEntry {
            last_ip: get("last_ip")?, hostname: get("hostname")?, allowed_ports: ports,
            first_seen: get("first_seen")?, last_seen: get("last_seen")?, note: get("note")?,
        });
    }
    Ok(out)
}
pub fn save_baseline(path: &Path, baseline: &Baseline) -> std::io::Result<()> {
    if let Some(parent) = path.parent() { std::fs::create_dir_all(parent)?; }
    let parent = path.parent().unwrap_or(Path::new("."));
    let tmp = parent.join(format!(".{}.{}.tmp", path.file_name().unwrap_or_default().to_string_lossy(), std::process::id()));
    let mut text = serde_json::to_string_pretty(baseline).unwrap();
    text.push('\n');
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(text.as_bytes())?; f.sync_all()?;
    }
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)); }
    std::fs::rename(&tmp, path)
}
fn new_entry(dev: &Device, ts: &str, note: &str) -> BaselineEntry {
    BaselineEntry { last_ip: dev.ip.clone(), hostname: dev.hostname.clone(),
        allowed_ports: dev.open_ports.clone(), first_seen: ts.into(), last_seen: ts.into(), note: note.into() }
}
pub fn build_baseline(devices: &[Device], ts: &str) -> Baseline {
    devices.iter().map(|d| (d.mac.clone(), new_entry(d, ts, if d.is_local { "현재 실행 PC" } else { "" }))).collect()
}

#[derive(Default, Debug)]
pub struct CompareResult {
    pub unauthorized: Vec<Device>,
    pub new_ports: Vec<(Device, Vec<u16>)>,
    pub high_risk: Vec<(Device, Vec<u16>)>,
    pub approved_high_risk: Vec<(Device, Vec<u16>)>,
    pub ip_changes: Vec<BTreeMap<String, String>>,
    pub offline: Vec<BTreeMap<String, String>>,
    pub approved: Vec<String>,
    pub unmatched: Vec<String>,
    pub has_alert: bool,
}
pub fn compare(devices: &[Device], baseline: &mut Baseline, ts: &str,
               approve_all: bool, approve_macs: &BTreeSet<String>, strict: bool) -> CompareResult {
    let mut r = CompareResult::default();
    let approve_set: BTreeSet<String> = approve_macs.iter().map(|m| normalize_mac(m)).collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut approved_keys: BTreeSet<String> = BTreeSet::new();
    for dev in devices {
        let key = dev.mac.clone(); seen.insert(key.clone());
        let known = baseline.contains_key(&key);
        let allowed: BTreeSet<u16> = if known { baseline[&key].allowed_ports.iter().copied().collect() } else { BTreeSet::new() };
        let approve_this = approve_all || approve_set.contains(&key);
        let risky: Vec<u16> = dev.open_ports.iter().copied().filter(|p| HIGH_RISK.contains(p)).collect();
        let alert_risky: Vec<u16> = if strict { risky.clone() } else { risky.iter().copied().filter(|p| !allowed.contains(p)).collect() };
        let info_risky: Vec<u16> = risky.iter().copied().filter(|p| !alert_risky.contains(p)).collect();
        if !alert_risky.is_empty() { r.high_risk.push((dev.clone(), alert_risky)); }
        if !info_risky.is_empty() { r.approved_high_risk.push((dev.clone(), info_risky)); }
        if !known {
            r.unauthorized.push(dev.clone());
            if approve_this {
                baseline.insert(key.clone(), new_entry(dev, ts, if approve_all { "자동 승인됨" } else { "선택 승인됨" }));
                approved_keys.insert(key);
            }
            continue;
        }
        let prev_ip = baseline[&key].last_ip.clone();
        if !prev_ip.is_empty() && prev_ip != dev.ip {
            let mut m = BTreeMap::new();
            m.insert("mac".into(), key.clone()); m.insert("old_ip".into(), prev_ip);
            m.insert("new_ip".into(), dev.ip.clone());
            m.insert("hostname".into(), if dev.hostname.is_empty() { baseline[&key].hostname.clone() } else { dev.hostname.clone() });
            m.insert("vendor".into(), if dev.vendor.is_empty() { lookup_vendor(&key) } else { dev.vendor.clone() });
            r.ip_changes.push(m);
        }
        let newly: Vec<u16> = dev.open_ports.iter().copied().filter(|p| !allowed.contains(p)).collect();
        if !newly.is_empty() {
            r.new_ports.push((dev.clone(), newly));
            if approve_this {
                let mut all: BTreeSet<u16> = allowed.clone(); all.extend(dev.open_ports.iter().copied());
                baseline.get_mut(&key).unwrap().allowed_ports = all.into_iter().collect();
                approved_keys.insert(key.clone());
            }
        } else if approve_set.contains(&key) { approved_keys.insert(key.clone()); }
        let e = baseline.get_mut(&key).unwrap();
        e.last_ip = dev.ip.clone(); e.last_seen = ts.into();
        if !dev.hostname.is_empty() { e.hostname = dev.hostname.clone(); }
    }
    for (key, entry) in baseline.iter() {
        if !seen.contains(key) {
            let mut m = BTreeMap::new();
            m.insert("mac".into(), key.clone()); m.insert("last_ip".into(), entry.last_ip.clone());
            m.insert("hostname".into(), entry.hostname.clone()); m.insert("vendor".into(), lookup_vendor(key));
            m.insert("last_seen".into(), entry.last_seen.clone()); m.insert("note".into(), entry.note.clone());
            r.offline.push(m);
        }
    }
    r.unmatched = approve_set.iter().filter(|m| !seen.contains(*m)).cloned().collect();
    r.approved = approved_keys.into_iter().collect();
    r.has_alert = !r.unauthorized.is_empty() || !r.new_ports.is_empty() || !r.high_risk.is_empty();
    r
}

// ---------- 포트 파싱 ----------
pub fn parse_ports(arg: Option<&str>) -> Result<Vec<u16>, String> {
    let Some(arg) = arg.filter(|s| !s.is_empty()) else {
        return Ok(default_ports().iter().map(|(p, _)| *p).collect());
    };
    let mut ports: BTreeSet<u16> = BTreeSet::new();
    for token in arg.split(',') {
        let token = token.trim(); if token.is_empty() { continue; }
        let cands: Vec<i64> = if let Some((a, b)) = token.split_once('-') {
            let (a, b) = (a.parse::<i64>(), b.parse::<i64>());
            match (a, b) { (Ok(a), Ok(b)) if a <= b => (a..=b).collect(),
                _ => return Err(format!("포트 '{token}' 을(를) 이해하지 못했습니다. 예: 22,80,443 또는 8000-8010")) }
        } else {
            match token.parse::<i64>() { Ok(v) => vec![v],
                Err(_) => return Err(format!("포트 '{token}' 을(를) 이해하지 못했습니다. 예: 22,80,443 또는 8000-8010")) }
        };
        for p in cands {
            if !(1..=65535).contains(&p) { return Err(format!("포트 번호 {p} 은(는) 1~65535 범위를 벗어났습니다.")); }
            ports.insert(p as u16);
            if ports.len() > MAX_PORTS { return Err(format!("포트는 한 번에 최대 {MAX_PORTS}개까지 점검할 수 있습니다.")); }
        }
    }
    if ports.is_empty() { return Err("점검할 포트가 없습니다.".into()); }
    Ok(ports.into_iter().collect())
}

// ---------- 웹훅 / HTTPS (SSRF 방지, DNS 고정) ----------
pub struct ParsedUrl { pub host: String, pub port: u16, pub path: String }
pub fn parse_https_url(url: &str) -> Result<ParsedUrl, String> {
    let cleaned = url.trim();
    let lower = cleaned.to_lowercase();
    let rest = lower.strip_prefix("https://").map(|_| &cleaned[8..])
        .ok_or("웹훅 URL은 https:// 로 시작해야 합니다.")?;
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], if rest[i..].starts_with('/') { &rest[i..] } else { "/" }),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or("");
    let (host, port) = if let Some(end) = authority.find(']') {
        let host = &authority[1..end];
        let port = if authority.len() > end + 1 {
            if !authority[end+1..].starts_with(':') { return Err("웹훅 URL은 https:// 로 시작해야 합니다.".into()); }
            authority[end+2..].parse::<u32>().ok()
        } else { Some(443) };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse::<u32>().ok())
    } else { (authority.to_string(), Some(443)) };
    if host.is_empty() { return Err("웹훅 URL은 https:// 로 시작해야 합니다.".into()); }
    // 잘못된 포트(99999 등)는 여기서 명시적으로 거부 (Python판 PR 리뷰 지적 반영)
    let port = match port { Some(p) if (1..=65535).contains(&p) => p as u16,
        _ => return Err("웹훅 URL의 포트 번호가 올바르지 않습니다.".into()) };
    let path = path.split('#').next().unwrap_or("/").to_string();
    Ok(ParsedUrl { host, port, path: if path.is_empty() { "/".into() } else { path } })
}
fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let a = u32::from(v);
            v.is_loopback() || v.is_private() || v.is_link_local() || v.is_multicast()
                || v.is_unspecified() || v.is_broadcast() || v.is_documentation()
                || in_range(a, "240.0.0.0", 4) || in_range(a, "100.64.0.0", 10)
                || in_range(a, "198.18.0.0", 15) || in_range(a, "192.0.0.0", 29)
        }
        IpAddr::V6(v) => v.is_loopback() || v.is_unspecified() || v.is_multicast()
            || (v.segments()[0] & 0xffc0) == 0xfe80 || (v.segments()[0] & 0xfe00) == 0xfc00,
    }
}
pub fn validate_webhook_url(url: &str) -> Result<String, String> {
    let cleaned = url.trim();
    let parsed = parse_https_url(cleaned)?;
    let host = parsed.host.to_lowercase();
    let host = host.trim_end_matches('.');
    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return Err("웹훅 URL에 루프백 또는 로컬 호스트는 사용할 수 없습니다.".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_disallowed_ip(ip) {
            return Err("웹훅 URL에 루프백·사설·링크로컬 등 내부 IP 주소는 사용할 수 없습니다.".into());
        }
    }
    Ok(cleaned.to_string())
}
pub fn redact_url(url: &str) -> String {
    match parse_https_url(url) { Ok(p) => format!("https://{}/...", p.host), Err(_) => "https:///...".into() }
}
/// DNS를 한 번만 해석해 전부 공인 IP인지 확인하고, 그 IP로 직접 연결합니다(재결합 TOCTOU 방지).
fn resolve_public(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_disallowed_ip(ip) { return Err("웹훅 대상이 내부·루프백 IP로 해석되어 전송을 차단했습니다.".into()); }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()
        .map_err(|e| format!("OSError: {e}"))?.collect();
    if addrs.is_empty() { return Err("OSError: DNS 해석 결과가 없습니다".into()); }
    for a in &addrs {
        if is_disallowed_ip(a.ip()) {
            return Err("웹훅 대상이 내부·루프백 IP로 해석되어 전송을 차단했습니다.".into());
        }
    }
    Ok(addrs)
}
fn https_request(url: &str, method: &str, body: Option<&[u8]>, timeout: Duration)
    -> Result<(u16, Vec<u8>), String> {
    let parsed = parse_https_url(url)?;
    let addrs = resolve_public(&parsed.host, parsed.port)?;
    let mut last_err = String::new();
    for addr in addrs {
        match https_request_to(&parsed, addr, method, body, timeout) {
            Ok(r) => return Ok(r),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}
fn https_request_to(parsed: &ParsedUrl, addr: SocketAddr, method: &str,
                    body: Option<&[u8]>, timeout: Duration) -> Result<(u16, Vec<u8>), String> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    #[allow(deprecated)] // ring provider: PQ 미지원 경고는 의도적으로 수용
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider())).with_safe_default_protocol_versions().map_err(|e| format!("OSError: {e}"))?.with_root_certificates(roots).with_no_client_auth();
    let server_name = rustls_pki_types::ServerName::try_from(parsed.host.clone())
        .map_err(|e| format!("OSError: {e}"))?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("OSError: {e}"))?;
    let mut sock = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("URLError: {e}"))?;
    sock.set_read_timeout(Some(timeout)).ok(); sock.set_write_timeout(Some(timeout)).ok();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    let host_hdr = if parsed.port == 443 { parsed.host.clone() } else { format!("{}:{}", parsed.host, parsed.port) };
    let mut req = format!("{method} {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: home-net-audit/{VERSION}\r\nConnection: close\r\n", parsed.path);
    if let Some(b) = body {
        req += &format!("Content-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n", b.len());
    }
    req += "\r\n";
    tls.write_all(req.as_bytes()).map_err(|e| format!("URLError: {e}"))?;
    if let Some(b) = body { tls.write_all(b).map_err(|e| format!("URLError: {e}"))?; }
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => { raw.extend_from_slice(&buf[..n]); if raw.len() > 1_000_000 { break; } }
            Err(_) if !raw.is_empty() => break,
            Err(e) => return Err(format!("URLError: {e}")),
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let status: u16 = text.split_whitespace().nth(1).and_then(|s| s.parse().ok())
        .ok_or("URLError: 잘못된 HTTP 응답")?;
    let body_bytes = match text.find("\r\n\r\n") {
        Some(i) => {
            let headers = text[..i].to_lowercase();
            let b = &raw[i + 4..];
            if headers.contains("transfer-encoding: chunked") { decode_chunked(b) } else { b.to_vec() }
        }
        None => Vec::new(),
    };
    Ok((status, body_bytes))
}
fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new(); let mut pos = 0;
    while pos < data.len() {
        let Some(nl) = data[pos..].iter().position(|&c| c == b'\n') else { break };
        let size_s = String::from_utf8_lossy(&data[pos..pos + nl]).trim().split(';').next().unwrap_or("").to_string();
        let Ok(size) = usize::from_str_radix(&size_s, 16) else { break };
        pos += nl + 1;
        if size == 0 { break; }
        let end = (pos + size).min(data.len());
        out.extend_from_slice(&data[pos..end]);
        pos = end + 2;
    }
    out
}
pub fn send_webhook(url: &str, message: &str) -> (bool, String) {
    let safe = match validate_webhook_url(url) {
        Ok(u) => u,
        Err(e) => return (false, e.replace(url, &redact_url(url))),
    };
    let content: String = message.chars().take(1900).collect();
    let payload = serde_json::json!({"text": message, "content": content}).to_string();
    // 리다이렉트는 따르지 않음: 3xx도 그대로 HTTP 코드로 보고 (다운그레이드/SSRF 방지)
    match https_request(&safe, "POST", Some(payload.as_bytes()), Duration::from_secs(8)) {
        Ok((status, _)) => ((200..300).contains(&status), format!("HTTP {status}")),
        Err(e) => (false, e.replace(&safe, &redact_url(&safe))),
    }
}
pub fn fetch_public_ip() -> Option<String> {
    let (status, body) = https_request("https://api.ipify.org?format=json", "GET", None, Duration::from_secs(4)).ok()?;
    if status != 200 || body.len() > MAX_PUBLIC_IP_BYTES { return None; }
    let data: serde_json::Value = serde_json::from_slice(&body).ok()?;
    let ip = data.get("ip")?.as_str()?.trim().to_string();
    if ip.is_empty() { return None; }
    ip.parse::<IpAddr>().ok()?;
    Some(ip)
}

// ---------- 스캔 ----------
pub fn detect_local_ip() -> Result<(Ipv4Addr, Network), String> {
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.connect("8.8.8.8:80").map_err(|e| e.to_string())?;
    let ip = match sock.local_addr().map_err(|e| e.to_string())?.ip() {
        IpAddr::V4(v) => v, _ => return Err("로컬 IP를 찾지 못했습니다.".into()),
    };
    if ip.is_loopback() {
        return Err("로컬 IP를 찾지 못했습니다(루프백 주소만 보임). --subnet 192.168.0.0/24 처럼 직접 지정해 주세요.".into());
    }
    Ok((ip, Network::parse(&format!("{ip}/24")).unwrap()))
}
pub fn ping_host(ip: Ipv4Addr, timeout_ms: u32) -> bool {
    let ip_s = ip.to_string();
    #[cfg(windows)]
    let cmd: Vec<String> = vec!["ping".into(), "-n".into(), "1".into(), "-w".into(), timeout_ms.to_string(), ip_s.clone()];
    #[cfg(target_os = "macos")]
    let cmd: Vec<String> = vec!["ping".into(), "-c".into(), "1".into(), "-W".into(), timeout_ms.to_string(), ip_s.clone()];
    #[cfg(not(any(windows, target_os = "macos")))]
    let cmd: Vec<String> = vec!["ping".into(), "-c".into(), "1".into(), "-W".into(),
        ((timeout_ms + 999) / 1000).max(1).to_string(), ip_s.clone()];
    let mut child = match Command::new(&cmd[0]).args(&cmd[1..])
        .stdout(Stdio::piped()).stderr(Stdio::null()).spawn() { Ok(c) => c, Err(_) => return false };
    // 타임아웃 대기
    let deadline = std::time::Instant::now() + Duration::from_secs_f64((timeout_ms as f64 / 1000.0 + 1.5).max(2.0));
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                #[cfg(windows)]
                {
                    let mut out = String::new();
                    if let Some(mut so) = child.stdout.take() { let _ = so.read_to_string(&mut out); }
                    return status.success() && out.to_lowercase().contains("ttl=");
                }
                #[cfg(not(windows))]
                return status.success();
            }
            Ok(None) => {
                if std::time::Instant::now() > deadline { let _ = child.kill(); return false; }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return false,
        }
    }
}
fn parallel_map<T: Send + 'static, R: Send + 'static>(items: Vec<T>, workers: usize,
    f: impl Fn(T) -> R + Send + Sync + 'static) -> Vec<R> {
    let f = Arc::new(f);
    let mut handles = Vec::new();
    let chunks: Vec<Vec<T>> = {
        let mut c: Vec<Vec<T>> = (0..workers.max(1)).map(|_| Vec::new()).collect();
        for (i, it) in items.into_iter().enumerate() { c[i % workers.max(1)].push(it); }
        c
    };
    for chunk in chunks {
        if chunk.is_empty() { continue; }
        let f = Arc::clone(&f);
        handles.push(std::thread::spawn(move || chunk.into_iter().map(|it| f(it)).collect::<Vec<_>>()));
    }
    handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
}
pub fn sweep_subnet(net: &Network) -> Vec<Ipv4Addr> {
    let mut active: Vec<Ipv4Addr> = parallel_map(net.hosts(), 64, |ip| (ip, ping_host(ip, 400)))
        .into_iter().filter(|(_, ok)| *ok).map(|(ip, _)| ip).collect();
    active.sort(); active
}
pub fn parse_neighbor_output(output: &str, net: &Network) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in output.lines() {
        let lowered = line.to_lowercase();
        if lowered.contains("incomplete") || lowered.contains(" failed") { continue; }
        let (Some(ip_s), Some(mac_s)) = (find_ip(line), find_mac(line)) else { continue };
        let mac = normalize_mac(&mac_s);
        if is_ignored_mac(&mac) { continue; }
        if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
            if net.contains(ip) { map.insert(ip_s, mac); }
        }
    }
    map
}
pub fn read_arp_table(net: &Network) -> HashMap<String, String> {
    let mut cmds: Vec<Vec<&str>> = vec![vec!["arp", "-a"]];
    #[cfg(target_os = "linux")]
    cmds.insert(0, vec!["ip", "neigh"]);
    for cmd in cmds {
        if let Ok(out) = Command::new(&cmd[0]).args(&cmd[1..]).output() {
            let map = parse_neighbor_output(&String::from_utf8_lossy(&out.stdout), net);
            if !map.is_empty() { return map; }
        }
    }
    HashMap::new()
}
#[cfg(unix)]
pub fn resolve_hostname(ip: Ipv4Addr) -> String {
    unsafe {
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_addr.s_addr = u32::from(ip).to_be();
        let mut host = [0u8; 1025];
        let rc = libc::getnameinfo(&sa as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            host.as_mut_ptr() as *mut libc::c_char, host.len() as libc::socklen_t,
            std::ptr::null_mut(), 0, libc::NI_NAMEREQD);
        if rc != 0 { return String::new(); }
        let end = host.iter().position(|&c| c == 0).unwrap_or(0);
        String::from_utf8_lossy(&host[..end]).to_string()
    }
}
#[cfg(not(unix))]
pub fn resolve_hostname(_ip: Ipv4Addr) -> String { String::new() }

pub fn scan_host_ports(ip: Ipv4Addr, ports: &[u16], timeout: Duration) -> Vec<u16> {
    let items: Vec<u16> = ports.to_vec();
    let mut open: Vec<u16> = parallel_map(items, 32.min(ports.len().max(1)), move |p| {
        (p, TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(ip), p), timeout).is_ok())
    }).into_iter().filter(|(_, ok)| *ok).map(|(p, _)| p).collect();
    open.sort_unstable(); open
}
pub fn collect_devices(ips: &[Ipv4Addr], arp: &HashMap<String, String>, local_ip: Option<Ipv4Addr>,
                       ports: &[u16], timeout: Duration) -> Vec<Device> {
    let ports_vec = ports.to_vec();
    let results = parallel_map(ips.to_vec(), 16, move |ip| {
        (ip, scan_host_ports(ip, &ports_vec, timeout), resolve_hostname(ip))
    });
    let by_ip: HashMap<Ipv4Addr, (Vec<u16>, String)> =
        results.into_iter().map(|(ip, p, h)| (ip, (p, h))).collect();
    ips.iter().map(|ip| {
        let mac = arp.get(&ip.to_string()).cloned()
            .unwrap_or_else(|| if Some(*ip) == local_ip { "LOCAL_HOST".into() } else { format!("UNKNOWN_MAC_{ip}") });
        let (open, host) = by_ip.get(ip).cloned().unwrap_or_default();
        Device { ip: ip.to_string(), vendor: lookup_vendor(&mac), mac, hostname: host,
                 open_ports: open, is_local: Some(*ip) == local_ip }
    }).collect()
}

// ---------- 리포트 보관 ----------
fn report_stem(name: &str) -> Option<String> {
    let stem = name.strip_suffix(".txt").or_else(|| name.strip_suffix(".json"))?;
    let rest = stem.strip_prefix("net_audit_")?;
    let b = rest.as_bytes();
    if b.len() != 15 && b.len() != 18 { return None; }
    if !b[..8].iter().all(|c| c.is_ascii_digit()) || b[8] != b'_' || !b[9..15].iter().all(|c| c.is_ascii_digit()) { return None; }
    if b.len() == 18 && (b[15] != b'_' || !b[16..].iter().all(|c| c.is_ascii_digit())) { return None; }
    Some(stem.to_string())
}
pub fn allocate_report_path(dir: &Path, file_ts: &str) -> Result<PathBuf, String> {
    let prefix = format!("net_audit_{file_ts}");
    let mut used: BTreeSet<u32> = BTreeSet::new();
    if dir.is_dir() {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(stem) = report_stem(&name) {
                if stem == prefix { used.insert(0); }
                else if let Some(suf) = stem.strip_prefix(&format!("{prefix}_")) {
                    if let Ok(n) = suf.parse() { used.insert(n); }
                }
            }
        }
    }
    if used.is_empty() { return Ok(dir.join(format!("{prefix}.txt"))); }
    let mut seq = used.iter().max().unwrap() + 1;
    if seq > 99 {
        match (0..100).find(|s| !used.contains(s)) {
            Some(f) => seq = f,
            None => return Err("같은 시각에 너무 많은 리포트가 생성되어 파일명을 할당할 수 없습니다.".into()),
        }
    }
    if seq == 0 { Ok(dir.join(format!("{prefix}.txt"))) }
    else { Ok(dir.join(format!("{prefix}_{seq:02}.txt"))) }
}
pub fn prune_old_reports(dir: &Path, keep: usize) -> Vec<PathBuf> {
    if keep < 1 || !dir.is_dir() { return Vec::new(); }
    let mut grouped: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = e.path();
        if !path.is_file() { continue; }
        if let Some(stem) = report_stem(&e.file_name().to_string_lossy()) {
            grouped.entry(stem).or_default().push(path);
        }
    }
    let mut items: Vec<(String, Vec<PathBuf>)> = grouped.into_iter().collect();
    items.sort_by_key(|(stem, paths)| {
        let mtime = paths.iter().filter_map(|p| p.metadata().ok()?.modified().ok())
            .max().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos()).unwrap_or(0);
        (stem[10..25].to_string(), mtime, stem.clone())
    });
    if items.len() <= keep { return Vec::new(); }
    let mut removed = Vec::new();
    for (_, paths) in &items[..items.len() - keep] {
        let mut sorted = paths.clone(); sorted.sort();
        for p in sorted { if std::fs::remove_file(&p).is_ok() { removed.push(p); } }
    }
    removed
}

// ---------- 리포트 ----------
fn describe_ports(ports: &[u16], fallback: &str) -> String {
    ports.iter().map(|p| format!("{p}({})", port_desc(*p).unwrap_or(fallback))).collect::<Vec<_>>().join(", ")
}
fn os_label() -> String {
    let (sys, rel) = if cfg!(windows) { ("Windows", String::new()) }
        else if cfg!(target_os = "macos") { ("Darwin", uname_r()) }
        else { ("Linux", uname_r()) };
    format!("{sys} {rel}").trim().to_string()
}
fn uname_r() -> String {
    Command::new("uname").arg("-r").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}
#[allow(clippy::too_many_arguments)]
pub fn build_report(ts: &str, local_ip: &str, net: &Network, public_ip: Option<&str>,
    baseline_path: &Path, devices: &[Device], r: &CompareResult,
    created_initial: bool, approved_all: bool, approved_macs: &BTreeSet<String>) -> String {
    let mut l: Vec<String> = vec![
        "=".repeat(68),
        format!("가정용 네트워크 보안 자동 점검 리포트 ({ts})"),
        "=".repeat(68),
        format!("- 실행 환경   : {} (로컬 IP: {local_ip})", os_label()),
        format!("- 점검 서브넷 : {net}"),
        format!("- 외부 공인 IP: {}", public_ip.unwrap_or("조회 안 함/실패")),
        format!("- 기준 파일   : {}", baseline_path.display()),
        format!("- 탐지 기기 수: 총 {}대", devices.len()),
        String::new(),
    ];
    if created_initial {
        l.push(format!("[안내] 기준 목록({})을 새로 만들었습니다. 다음 실행부터 이 목록에 없는 기기와 새로 열린 포트를 경고합니다.",
            baseline_path.file_name().unwrap_or_default().to_string_lossy()));
        l.push(String::new());
    } else if approved_all {
        l.push("[안내] --approve-all: 아래에 나온 신규 기기와 새 포트를 기준 목록에 승인해 두었습니다.".into());
        l.push(String::new());
    } else if !approved_macs.is_empty() {
        l.push(format!("[안내] --approve: 지정한 기기({})를 기준 목록에 선택 승인했습니다.",
            approved_macs.iter().cloned().collect::<Vec<_>>().join(", ")));
        if !r.unmatched.is_empty() {
            l.push(format!("[주의] --approve 지정 MAC 중 이번 점검에서 발견되지 않은 기기: {}", r.unmatched.join(", ")));
        }
        l.push(String::new());
    }
    l.push("[1] 미인가·신규 기기 탐지 결과".into());
    if r.unauthorized.is_empty() { l.push("  - 미인가 기기 없음 (정상)".into()); }
    for dev in &r.unauthorized {
        let vendor = if dev.vendor.is_empty() { lookup_vendor(&dev.mac) } else { dev.vendor.clone() };
        let vl = if vendor.is_empty() { String::new() } else { format!(" | 제조사={vendor}") };
        let hl = if dev.hostname.is_empty() { String::new() } else { format!(" ({})", dev.hostname) };
        let ports = if dev.open_ports.is_empty() { "없음".into() }
            else { dev.open_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ") };
        l.push(format!("  [경고] 미인가 기기: IP={} | MAC={}{vl}{hl} | 오픈 포트={ports}", dev.ip, dev.mac));
    }
    l.push(String::new());
    l.push("[2] 신규 오픈 포트 변화 탐지".into());
    if r.new_ports.is_empty() { l.push("  - 기준 대비 새로 열린 포트 없음 (정상)".into()); }
    for (dev, added) in &r.new_ports {
        l.push(format!("  [경고] 신규 포트 개방: IP={} (MAC={}) -> {}", dev.ip, dev.mac, describe_ports(added, "Custom")));
    }
    l.push(String::new());
    l.push("[3] 고위험 오픈 포트 현황 (Telnet/FTP/SMB/RDP/VNC 등)".into());
    if r.high_risk.is_empty() { l.push("  - 승인되지 않은 고위험 오픈 포트 없음 (정상)".into()); }
    for (dev, risky) in &r.high_risk {
        l.push(format!("  [주의] 고위험 포트 열림: IP={} (MAC={}) -> {}", dev.ip, dev.mac, describe_ports(risky, "Risk")));
    }
    for (dev, risky) in &r.approved_high_risk {
        l.push(format!("  [참고] 기준 목록에서 허용한 고위험 포트: IP={} -> {}", dev.ip, describe_ports(risky, "Risk")));
    }
    l.push(String::new());
    l.push("[4] 기준 기기 상태 변화 (IP 변경 / 오프라인 기기)".into());
    if r.ip_changes.is_empty() { l.push("  - 기준 기기 IP 변경 없음".into()); }
    for chg in &r.ip_changes {
        let vl = chg.get("vendor").filter(|v| !v.is_empty()).map(|v| format!(" | 제조사={v}")).unwrap_or_default();
        let hl = chg.get("hostname").filter(|v| !v.is_empty()).map(|v| format!(" ({v})")).unwrap_or_default();
        l.push(format!("  [정보] IP 변경: MAC={}{vl}{hl} | {} -> {}", chg["mac"], chg["old_ip"], chg["new_ip"]));
    }
    if r.offline.is_empty() { l.push("  - 오프라인 기준 기기 없음".into()); }
    for off in &r.offline {
        let vl = off.get("vendor").filter(|v| !v.is_empty()).map(|v| format!(" | 제조사={v}")).unwrap_or_default();
        let hl = off.get("hostname").filter(|v| !v.is_empty()).map(|v| format!(" ({v})")).unwrap_or_default();
        let last_seen = off.get("last_seen").filter(|v| !v.is_empty()).map(|v| v.as_str()).unwrap_or("알 수 없음");
        let last_ip = off.get("last_ip").filter(|v| !v.is_empty()).map(|v| v.as_str()).unwrap_or("없음");
        l.push(format!("  [정보] 오프라인 기준 기기: MAC={}{vl}{hl} | 마지막 IP={last_ip} | 마지막 확인={last_seen}", off["mac"]));
    }
    l.push(String::new());
    l.push("[5] 전체 탐지 기기 상세 목록".into());
    for dev in devices {
        let tag = if dev.is_local { " [현재 PC]" } else { "" };
        let vendor = if dev.vendor.is_empty() { lookup_vendor(&dev.mac) } else { dev.vendor.clone() };
        let vl = if vendor.is_empty() { String::new() } else { format!(" | 제조사={vendor}") };
        let hl = if dev.hostname.is_empty() { String::new() } else { format!(" | 호스트명={}", dev.hostname) };
        let ports = if dev.open_ports.is_empty() { "없음".into() } else {
            dev.open_ports.iter().map(|p| format!("{p}/{}", port_desc(*p).unwrap_or("TCP").split(' ').next().unwrap()))
                .collect::<Vec<_>>().join(", ")
        };
        l.push(format!("  - {:<15} | MAC={:<17}{vl}{hl}{tag} | 포트: {ports}", dev.ip, dev.mac));
    }
    l.join("\n") + "\n"
}
pub fn build_json_report(ts: &str, net: &Network, devices: &[Device], r: &CompareResult) -> serde_json::Value {
    let pairs = |items: &[(Device, Vec<u16>)]| items.iter()
        .map(|(d, p)| serde_json::json!({"ip": d.ip, "mac": d.mac, "ports": p})).collect::<Vec<_>>();
    serde_json::json!({
        "tool": "home-net-audit", "version": VERSION, "timestamp": ts, "subnet": net.to_string(),
        "devices": devices,
        "unauthorized_devices": r.unauthorized.iter().map(|d| serde_json::json!({
            "ip": d.ip, "mac": d.mac,
            "vendor": if d.vendor.is_empty() { lookup_vendor(&d.mac) } else { d.vendor.clone() }})).collect::<Vec<_>>(),
        "new_port_alerts": pairs(&r.new_ports), "high_risk_alerts": pairs(&r.high_risk),
        "approved_high_risk": pairs(&r.approved_high_risk),
        "ip_changes": r.ip_changes, "offline_devices": r.offline, "has_alert": r.has_alert,
    })
}

// ---------- CLI ----------
#[derive(Default)]
struct Args {
    subnet: Option<String>, ports: Option<String>, baseline: String, report_dir: String,
    keep_reports: Option<i64>, init: bool, approve: Vec<String>, approve_all: bool,
    strict: bool, json: bool, no_public_ip: bool, webhook_url: Option<String>,
    always_notify: bool, timeout: f64,
}
const HELP: &str = "\
usage: home-net-audit [-h] [--version] [--subnet SUBNET] [--ports PORTS]
                      [--baseline BASELINE] [--report-dir REPORT_DIR]
                      [--keep-reports N] [--init] [--approve MAC]
                      [--approve-all] [--strict] [--json] [--no-public-ip]
                      [--webhook-url WEBHOOK_URL] [--always-notify]
                      [--timeout TIMEOUT]

가정용 네트워크 미인가 기기 및 오픈 포트 자동 보안 점검 도구 (본인이 관리하는 사설 네트워크 전용)

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit
  --subnet SUBNET       점검할 사설 서브넷 CIDR (예: 192.168.0.0/24, 최대 /22). 미지정 시 자동 감지
  --ports PORTS         점검할 TCP 포트 목록(쉼표 구분, 범위 가능: 8000-8010). 미지정 시 주요 위험 포트 15개 점검
  --baseline BASELINE   기준 기기 목록 JSON 파일 경로 (기본값: known_devices.json)
  --report-dir REPORT_DIR
                        점검 리포트 저장 폴더 (기본값: audit_reports)
  --keep-reports N      저장 폴더에 최근 N회분 리포트만 남기고 오래된 리포트 삭제 (1 이상)
  --init                현재 발견된 기기와 포트 상태를 새 기준 목록(Baseline)으로 저장
  --approve MAC         지정한 MAC 주소의 기기·포트만 기준 목록에 선택 승인 (여러 번 지정 가능)
  --approve-all         신규로 발견된 모든 기기와 포트를 기존 기준 목록에 추가 승인
  --strict              기준 목록에서 허용한 고위험 포트도 매번 경고로 처리(종료 코드 2)
  --json                텍스트 리포트와 함께 같은 이름의 .json 리포트도 저장
  --no-public-ip        외부 공인 IP 조회를 생략하고 오프라인으로만 점검
  --webhook-url WEBHOOK_URL
                        이상 탐지 시 알림을 보낼 Slack/Discord 웹훅 URL (외부 공개 https만 허용)
  --always-notify       이상이 없을 때도 웹훅 알림 전송
  --timeout TIMEOUT     포트 점검 타임아웃(초, 0.1~10, 기본값: 0.5)
";
fn parse_args(argv: &[String]) -> Result<Args, (i32, String)> {
    let mut a = Args { baseline: "known_devices.json".into(), report_dir: "audit_reports".into(), timeout: 0.5, ..Default::default() };
    let mut i = 0;
    while i < argv.len() {
        let arg = &argv[i];
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = |a: &mut Args| -> Result<String, (i32, String)> {
            let _ = a;
            if let Some(v) = &inline { return Ok(v.clone()); }
            i += 1;
            argv.get(i).cloned().ok_or((2, format!("home-net-audit: error: argument {name}: expected one argument\n")))
        };
        match name.as_str() {
            "-h" | "--help" => return Err((0, HELP.into())),
            "--version" => return Err((0, format!("home-net-audit {VERSION}\n"))),
            "--subnet" => a.subnet = Some(value(&mut a)?),
            "--ports" => a.ports = Some(value(&mut a)?),
            "--baseline" => a.baseline = value(&mut a)?,
            "--report-dir" => a.report_dir = value(&mut a)?,
            "--keep-reports" => { let v = value(&mut a)?;
                a.keep_reports = Some(v.parse().map_err(|_| (2, format!("home-net-audit: error: argument --keep-reports: invalid int value: '{v}'\n")))?); }
            "--init" => a.init = true,
            "--approve" => { let v = value(&mut a)?; a.approve.push(v); }
            "--approve-all" => a.approve_all = true,
            "--strict" => a.strict = true,
            "--json" => a.json = true,
            "--no-public-ip" => a.no_public_ip = true,
            "--webhook-url" => a.webhook_url = Some(value(&mut a)?),
            "--always-notify" => a.always_notify = true,
            "--timeout" => { let v = value(&mut a)?;
                a.timeout = v.parse().map_err(|_| (2, format!("home-net-audit: error: argument --timeout: invalid float value: '{v}'\n")))?; }
            _ => return Err((2, format!("home-net-audit: error: unrecognized arguments: {arg}\n"))),
        }
        i += 1;
    }
    Ok(a)
}
fn abs_path(p: &str) -> PathBuf {
    let path = PathBuf::from(p);
    if path.is_absolute() { path } else { std::env::current_dir().unwrap_or_default().join(path) }
}
fn run(argv: &[String]) -> i32 {
    let args = match parse_args(argv) {
        Ok(a) => a,
        Err((0, msg)) => { print!("{msg}"); return 0; }
        Err((code, msg)) => { eprint!("{msg}"); return code; }
    };
    let baseline_path = abs_path(&args.baseline);
    let report_dir = abs_path(&args.report_dir);
    // 입력값과 기존 기준 파일부터 확인해서, 문제가 있으면 네트워크를 건드리기 전에 멈춥니다.
    let validated = (|| -> Result<_, String> {
        let ports = parse_ports(args.ports.as_deref())?;
        if !(0.1..=10.0).contains(&args.timeout) { return Err("--timeout 은 0.1~10초 사이여야 합니다.".into()); }
        if let Some(k) = args.keep_reports { if k < 1 { return Err("--keep-reports 는 1 이상의 정수여야 합니다.".into()); } }
        let approve_macs = parse_approve_macs(&args.approve)?;
        let webhook = match &args.webhook_url { Some(u) => Some(validate_webhook_url(u)?), None => None };
        let requested = match &args.subnet { Some(s) => { let n = Network::parse(s)?; validate_scan_network(&n)?; Some(n) } None => None };
        let loaded = if args.init { None } else { load_baseline(&baseline_path)? };
        Ok((ports, approve_macs, webhook, requested, loaded))
    })();
    let (ports, approve_macs, webhook_url, requested_net, loaded_baseline) = match validated {
        Ok(v) => v,
        Err(e) => { eprintln!("[오류] {e}"); return 1; }
    };
    let (local_ip, detected_net) = match detect_local_ip() {
        Ok((ip, net)) => (Some(ip), Some(net)),
        Err(e) => {
            if requested_net.is_none() { eprintln!("[오류] {e}"); return 1; }
            (None, None)
        }
    };
    let network = requested_net.or(detected_net).unwrap();
    if let Err(e) = validate_scan_network(&network) { eprintln!("[오류] {e}"); return 1; }
    let now = chrono::Local::now();
    let timestamp_str = now.format("%Y-%m-%d %H:%M:%S").to_string();
    let file_ts = now.format("%Y%m%d_%H%M%S").to_string();
    println!("[*] 점검 시작: {timestamp_str}");
    println!("[*] 로컬 IP: {} | 대상 서브넷: {network} | 점검 포트 수: {}개",
        local_ip.map(|i| i.to_string()).unwrap_or_else(|| "알 수 없음".into()), ports.len());
    println!("[*] 본인이 관리하는 네트워크에서만 실행하세요.");
    let public_ip = if args.no_public_ip { None } else { fetch_public_ip() };
    if let Some(p) = &public_ip { println!("[*] 외부 공인 IP: {p}"); }
    println!("[*] 1/3 내부 네트워크 활성 호스트 및 ARP 테이블 수집 중...");
    let active = sweep_subnet(&network);
    let arp_map = read_arp_table(&network);
    let mut all: BTreeSet<Ipv4Addr> = active.into_iter().collect();
    for k in arp_map.keys() { if let Ok(ip) = k.parse() { all.insert(ip); } }
    if let Some(ip) = local_ip { if network.contains(ip) { all.insert(ip); } }
    let all_ips: Vec<Ipv4Addr> = all.into_iter().collect();
    println!("[*] 2/3 발견된 기기 {}대의 오픈 포트 및 호스트명 점검 중...", all_ips.len());
    let devices = collect_devices(&all_ips, &arp_map, local_ip, &ports, Duration::from_secs_f64(args.timeout));
    println!("[*] 3/3 기준 목록과 대조 및 위험 분석 중...");
    let created_initial = args.init || loaded_baseline.is_none();
    let mut baseline = if created_initial { build_baseline(&devices, &timestamp_str) } else { loaded_baseline.unwrap() };
    let eff_approve_all = args.approve_all && !created_initial;
    let eff_approve_macs: BTreeSet<String> = if created_initial { BTreeSet::new() } else { approve_macs };
    let result = compare(&devices, &mut baseline, &timestamp_str, eff_approve_all, &eff_approve_macs, args.strict);
    if let Err(e) = save_baseline(&baseline_path, &baseline) {
        eprintln!("[오류] 기준 목록 저장 실패: {e}"); return 1;
    }
    let report_text = build_report(&timestamp_str,
        &local_ip.map(|i| i.to_string()).unwrap_or_default(), &network, public_ip.as_deref(),
        &baseline_path, &devices, &result, created_initial, eff_approve_all, &eff_approve_macs);
    if let Err(e) = std::fs::create_dir_all(&report_dir) { eprintln!("[오류] {e}"); return 1; }
    let report_file = match allocate_report_path(&report_dir, &file_ts) {
        Ok(p) => p, Err(e) => { eprintln!("[오류] {e}"); return 1; }
    };
    if let Err(e) = std::fs::write(&report_file, &report_text) { eprintln!("[오류] {e}"); return 1; }
    if args.json {
        let json_text = serde_json::to_string_pretty(&build_json_report(&timestamp_str, &network, &devices, &result)).unwrap();
        let _ = std::fs::write(report_file.with_extension("json"), json_text);
    }
    if let Some(k) = args.keep_reports { prune_old_reports(&report_dir, k as usize); }
    println!();
    println!("{report_text}");
    println!("[*] 리포트 저장 완료: {}", report_file.display());
    let approved_set: HashSet<String> = result.approved.iter().cloned().collect();
    let has_alert = if eff_approve_all {
        args.strict && !result.high_risk.is_empty()
    } else if !eff_approve_macs.is_empty() {
        let rem_unauth = result.unauthorized.iter().any(|d| !approved_set.contains(&d.mac));
        let rem_new = result.new_ports.iter().any(|(d, _)| !approved_set.contains(&d.mac));
        let rem_high = if args.strict { !result.high_risk.is_empty() }
            else { result.high_risk.iter().any(|(d, _)| !approved_set.contains(&d.mac)) };
        rem_unauth || rem_new || rem_high
    } else { result.has_alert };
    if let Some(url) = &webhook_url {
        if has_alert || args.always_notify {
            let title = if has_alert { "보안 경고 발견" } else { "정기 점검 정상" };
            let summary = format!("[{title}] 가정용 네트워크 점검 ({timestamp_str})\n- 대상: {network} (총 {}대)\n- 미인가 기기: {}대\n- 신규 오픈 포트 기기: {}대\n- 고위험 포트 기기: {}대\n- IP 변경 기기: {}대 | 오프라인 기준 기기: {}대\n- 상세 리포트: {}",
                devices.len(), result.unauthorized.len(), result.new_ports.len(), result.high_risk.len(),
                result.ip_changes.len(), result.offline.len(),
                report_file.file_name().unwrap_or_default().to_string_lossy());
            let (ok, detail) = send_webhook(url, &summary);
            println!("[*] 웹훅 알림 전송 {} ({detail})", if ok { "성공" } else { "실패" });
        }
    }
    if has_alert { 2 } else { 0 }
}
fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&argv));
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dev(ip: &str, mac: &str, ports: &[u16]) -> Device {
        Device { ip: ip.into(), mac: mac.into(), vendor: lookup_vendor(mac), hostname: String::new(),
                 open_ports: ports.to_vec(), is_local: mac == "LOCAL_HOST" }
    }
    #[test] fn ports_parse() {
        assert_eq!(parse_ports(None).unwrap().len(), 15);
        assert_eq!(parse_ports(Some("443, 22,8000-8002,22")).unwrap(), vec![22, 443, 8000, 8001, 8002]);
        for bad in ["abc", "0", "70000", "10-5", ",", "1-5000"] { assert!(parse_ports(Some(bad)).is_err(), "{bad}"); }
    }
    #[test] fn scan_scope() {
        for ok in ["192.168.0.0/24", "10.0.0.0/22", "172.16.5.0/24", "169.254.1.0/24"] {
            assert!(validate_scan_network(&Network::parse(ok).unwrap()).is_ok(), "{ok}");
        }
        for bad in ["8.8.8.0/24", "1.1.1.1/32", "127.0.0.0/24", "224.0.0.0/24", "0.0.0.0/32", "10.0.0.0/21", "100.64.0.0/24"] {
            assert!(validate_scan_network(&Network::parse(bad).unwrap()).is_err(), "{bad}");
        }
    }
    #[test] fn neighbor_and_oui() {
        let net = Network::parse("192.168.0.0/24").unwrap();
        let out = "192.168.0.1 dev wlan0 lladdr a4:2b:b0:11:22:33 REACHABLE\n192.168.0.7 dev wlan0  FAILED\n192.168.0.9 dev wlan0 INCOMPLETE\n10.0.0.5 dev eth1 lladdr 00:11:22:33:44:55 STALE\n";
        assert_eq!(parse_neighbor_output(out, &net).get("192.168.0.1").unwrap(), "A4:2B:B0:11:22:33");
        let win = "Interface: 192.168.0.10 --- 0x7\n  192.168.0.1           a4-2b-b0-11-22-33     dynamic\n  192.168.0.255         ff-ff-ff-ff-ff-ff     static\n";
        assert_eq!(parse_neighbor_output(win, &net).len(), 1);
        let macos = "? (192.168.0.20) at 0:1b:63:a:b:c on en0 ifscope [ethernet]\n";
        assert_eq!(parse_neighbor_output(macos, &net).get("192.168.0.20").unwrap(), "00:1B:63:0A:0B:0C");
        let bad = "192.168.0.30 fe80::12:34:56:78:9a:bc REACHABLE\n192.168.0.31 aa:bb:cc:dd:ee:ff:11 REACHABLE\n192.168.0.32 1122:33:44:55:66:77 REACHABLE\n192.168.0.33 aa:bb-cc:dd:ee:ff REACHABLE\n";
        assert!(parse_neighbor_output(bad, &net).is_empty());
        for m in ["FF:FF:FF:FF:FF:FF", "01:00:5E:00:00:16", "33:33:00:00:00:01"] { assert!(is_ignored_mac(m)); }
        assert_eq!(lookup_vendor("A4:2B:B0:11:22:33"), "TP-Link");
        assert_eq!(lookup_vendor("02:AA:BB:CC:DD:EE"), "랜덤/사설 MAC");
        assert_eq!(lookup_vendor("LOCAL_HOST"), "");
    }
    #[test] fn baseline_compare() {
        let ts = "2026-12-16 09:00:00";
        let mk = || build_baseline(&[dev("192.168.0.1", "A4:2B:B0:AA:AA:01", &[80, 445]),
                                     dev("192.168.0.10", "LOCAL_HOST", &[])], ts);
        let mut b = mk();
        let r = compare(&[dev("192.168.0.1", "A4:2B:B0:AA:AA:01", &[80, 445]),
                          dev("192.168.0.10", "LOCAL_HOST", &[])], &mut b, ts, false, &BTreeSet::new(), false);
        assert!(!r.has_alert); assert_eq!(r.approved_high_risk[0].1, vec![445]);
        let mut b = mk();
        let r = compare(&[dev("192.168.0.2", "A4:2B:B0:AA:AA:01", &[80, 445, 23]),
                          dev("192.168.0.50", "B8:27:EB:BB:BB:02", &[5900])], &mut b, ts, false, &BTreeSet::new(), false);
        assert_eq!(r.unauthorized.len(), 1); assert_eq!(r.new_ports[0].1, vec![23]);
        assert_eq!(r.ip_changes.len(), 1); assert_eq!(r.offline[0]["mac"], "LOCAL_HOST");
        let mut b = mk();
        let approve: BTreeSet<String> = ["b8-27-eb-bb-bb-02".to_string(), "00:12:47:99:99:99".to_string()].into_iter().collect();
        let r = compare(&[dev("192.168.0.50", "B8:27:EB:BB:BB:02", &[22]),
                          dev("192.168.0.51", "00:11:32:CC:CC:03", &[5000])], &mut b, ts, false, &approve, false);
        assert!(b.contains_key("B8:27:EB:BB:BB:02")); assert!(!b.contains_key("00:11:32:CC:CC:03"));
        assert_eq!(r.unmatched, vec!["00:12:47:99:99:99"]);
    }
    #[test] fn baseline_io() {
        let dir = std::env::temp_dir().join(format!("hna-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known.json");
        assert!(load_baseline(&path).unwrap().is_none());
        for raw in ["{broken", "[1,2]", "{\"AA:BB:CC:DD:EE:FF\": \"bad\"}",
                    "{\"AA:BB:CC:DD:EE:FF\": {\"allowed_ports\": [\"80\"]}}",
                    "{\"AA:BB:CC:DD:EE:FF\": {\"allowed_ports\": [true]}}",
                    "{\"AA:BB:CC:DD:EE:FF\": {\"last_ip\": 123}}"] {
            std::fs::write(&path, raw).unwrap();
            assert!(load_baseline(&path).is_err(), "{raw}");
        }
        let sample = build_baseline(&[dev("192.168.0.1", "A4:2B:B0:AA:AA:01", &[80])], "2026-12-16 09:00:00");
        save_baseline(&path, &sample).unwrap();
        assert_eq!(load_baseline(&path).unwrap().unwrap(), sample);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[test] fn webhook_validation() {
        assert!(validate_webhook_url(" https://hooks.slack.com/services/x ").is_ok());
        for bad in ["http://hooks.slack.com/x", "file:///etc/passwd", "https://", "ftp://a/b",
                    "https://localhost/hook", "https://sub.localhost/hook", "https://printer.local/hook",
                    "https://127.0.0.1/hook", "https://[::1]/hook", "https://192.168.0.1/hook",
                    "https://10.0.0.1/hook", "https://172.16.0.1/hook", "https://169.254.169.254/latest",
                    "https://[fe80::1]/hook", "https://hooks.slack.com:99999/x", "https://100.64.0.1/hook"] {
            assert!(validate_webhook_url(bad).is_err(), "{bad}");
        }
        assert_eq!(redact_url("https://discord.com/api/webhooks/123/SECRET"), "https://discord.com/...");
        // 사설 IP로 해석되는 호스트는 전송 차단, 토큰 미노출
        let (ok, detail) = send_webhook("https://127.0.0.1/SECRET", "hello");
        assert!(!ok); assert!(!detail.contains("SECRET"));
    }
    #[test] fn report_retention() {
        let dir = std::env::temp_dir().join(format!("hna-rep-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for i in 1..=3 {
            let p = allocate_report_path(&dir, "20261217_090000").unwrap();
            std::fs::write(&p, format!("run{i}")).unwrap();
            prune_old_reports(&dir, 1);
        }
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap().flatten()
            .map(|e| e.file_name().to_string_lossy().to_string()).collect();
        assert_eq!(names, vec!["net_audit_20261217_090000_02.txt"]);
        std::fs::remove_dir_all(&dir).ok();
    }
    #[test] fn approve_mac_validation() {
        assert!(parse_approve_macs(&["not-a-mac".into()]).is_err());
        assert!(parse_approve_macs(&["FF:FF:FF:FF:FF:FF".into()]).is_err());
        assert_eq!(parse_approve_macs(&["aa-bb-cc-dd-ee-ff".into()]).unwrap().iter().next().unwrap(), "AA:BB:CC:DD:EE:FF");
    }
}
