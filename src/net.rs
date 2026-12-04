use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use regex::bytes::RegexBuilder;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::ServerName;
use x509_parser::prelude::parse_x509_certificate;

pub const GATE_HOSTS: &[&str] = &[
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
];
pub const AUTH_HOST: &str = "oauth2.googleapis.com";

#[derive(Clone, Debug)]
pub struct CfTrace {
    pub ip: String,
    pub loc: String,
    pub colo: String,
}

#[derive(Clone, Debug)]
pub struct DnsEntry {
    pub host: &'static str,
    pub ips: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug)]
pub struct HostCheck {
    pub host: &'static str,
    pub ip: Option<Ipv4Addr>,
    pub cert: Option<String>,
    pub cert_ok: bool,
    pub warning: Option<String>,
    pub hint: Option<String>,
}

#[derive(Clone, Debug)]
pub struct VerifyReport {
    pub hosts: Vec<HostCheck>,
    pub cf4: Option<CfTrace>,
    pub cf6: Option<CfTrace>,
    pub google_country: Option<String>,
    pub geo_warnings: Vec<String>,
    pub probe_result: Option<Result<String, String>>,
    pub probe_ok: bool,
    pub ok: bool,
    pub elapsed: Duration,
}

pub fn all_hosts() -> Vec<&'static str> {
    GATE_HOSTS.iter().copied().chain(std::iter::once(AUTH_HOST)).collect()
}

pub fn resolve_v4(host: &str) -> Vec<Ipv4Addr> {
    let Ok(addrs) = (host, 443u16).to_socket_addrs() else {
        return Vec::new();
    };
    let mut ips = Vec::new();
    for addr in addrs {
        if let IpAddr::V4(v4) = addr.ip() {
            if !ips.contains(&v4) {
                ips.push(v4);
            }
        }
    }
    ips
}

pub fn resolve_v6(host: &str) -> Vec<Ipv6Addr> {
    let Ok(addrs) = (host, 443u16).to_socket_addrs() else {
        return Vec::new();
    };
    let mut ips = Vec::new();
    for addr in addrs {
        if let IpAddr::V6(v6) = addr.ip() {
            if !ips.contains(&v6) {
                ips.push(v6);
            }
        }
    }
    ips
}

pub fn check_dns_all() -> Vec<DnsEntry> {
    let hosts = all_hosts();
    thread::scope(|s| {
        let handles: Vec<_> = hosts
            .iter()
            .map(|&h| s.spawn(move || DnsEntry { host: h, ips: resolve_v4(h) }))
            .collect();
        handles
            .into_iter()
            .zip(hosts)
            .map(|(handle, h)| handle.join().unwrap_or(DnsEntry { host: h, ips: Vec::new() }))
            .collect()
    })
}

pub fn is_direct_google_ip(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    matches!((a, b), (172, 217) | (142, 250) | (142, 251) | (216, 58))
}

pub fn is_blocked_country(c: &str) -> bool {
    matches!(c.trim().to_uppercase().as_str(), "RU" | "BY" | "RUSSIA" | "BELARUS")
}

fn tls_config() -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(ClientConfig::builder().with_root_certificates(roots).with_no_client_auth())
}

fn connect_tls_ip(
    host: &str,
    ip: IpAddr,
    timeout_s: u64,
    cfg: Arc<ClientConfig>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    let addr = SocketAddr::new(ip, 443);
    let mut tcp =
        TcpStream::connect_timeout(&addr, Duration::from_secs(timeout_s)).map_err(|e| format!("TCP: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let sni = ServerName::try_from(host.to_string()).map_err(|e| format!("SNI: {e}"))?;
    let mut conn = ClientConnection::new(cfg, sni).map_err(|e| format!("TLS init: {e}"))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).map_err(|e| format!("TLS handshake: {e}"))?;
    }
    Ok(StreamOwned::new(conn, tcp))
}

fn connect_tls(
    host: &str,
    ip: Ipv4Addr,
    cfg: Arc<ClientConfig>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
    connect_tls_ip(host, IpAddr::V4(ip), 8, cfg)
}

fn https_get(
    host: &str,
    ip: IpAddr,
    path: &str,
    extra_headers: &str,
    cfg: Arc<ClientConfig>,
) -> Result<String, String> {
    let mut stream = connect_tls_ip(host, ip, 5, cfg)?;
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36\r\n\
         Accept-Language: en-US,en;q=0.9\r\n\
         Accept-Encoding: identity\r\n\
         {extra_headers}\
         Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
    stream.flush().map_err(|e| format!("flush: {e}"))?;
    let mut buf = Vec::new();
    if let Err(e) = stream.read_to_end(&mut buf) {
        if buf.is_empty() {
            return Err(format!("read: {e}"));
        }
    }
    let raw = String::from_utf8_lossy(&buf);
    Ok(raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_else(|| raw.into_owned()))
}

fn cf_trace(ipv6: bool, cfg: Arc<ClientConfig>) -> Option<CfTrace> {
    let ip: IpAddr = if ipv6 {
        IpAddr::V6(*resolve_v6("www.cloudflare.com").first()?)
    } else {
        IpAddr::V4(*resolve_v4("www.cloudflare.com").first()?)
    };
    let body = https_get("www.cloudflare.com", ip, "/cdn-cgi/trace", "", cfg).ok()?;
    let (mut out_ip, mut loc, mut colo) = (String::new(), String::new(), String::new());
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "ip" => out_ip = v.trim().to_string(),
                "loc" => loc = v.trim().to_string(),
                "colo" => colo = v.trim().to_string(),
                _ => {}
            }
        }
    }
    if out_ip.is_empty() { None } else { Some(CfTrace { ip: out_ip, loc, colo }) }
}

fn google_geo_country(cfg: Arc<ClientConfig>) -> Option<String> {
    if let Some(&ip) = resolve_v4("policies.google.com").first() {
        if let Ok(html) = https_get("policies.google.com", IpAddr::V4(ip), "/terms?hl=en", "", cfg.clone()) {
            let re = RegexBuilder::new(r"Country version:</a>\s*([^<\n]+)")
                .unicode(false)
                .build()
                .ok()?;
            if let Some(caps) = re.captures(html.as_bytes()) {
                let s = String::from_utf8_lossy(caps.get(1)?.as_bytes()).trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    if let Some(&ip) = resolve_v4("www.youtube.com").first() {
        if let Ok(html) = https_get("www.youtube.com", IpAddr::V4(ip), "/?hl=en", "Cookie: SOCS=CAI\r\n", cfg) {
            let re = RegexBuilder::new(r#""countryCode":"([A-Z]{2})""#).unicode(false).build().ok()?;
            if let Some(caps) = re.captures(html.as_bytes()) {
                return Some(String::from_utf8_lossy(caps.get(1)?.as_bytes()).into_owned());
            }
        }
    }
    None
}

fn cert_info(host: &str, ip: Ipv4Addr, cfg: Arc<ClientConfig>) -> String {
    match connect_tls(host, ip, cfg) {
        Err(e) => format!("ошибка TLS: {e}"),
        Ok(stream) => {
            let Some(certs) = stream.conn.peer_certificates() else {
                return "ошибка TLS: нет сертификата".into();
            };
            let Some(leaf) = certs.first() else {
                return "ошибка TLS: пустая цепочка".into();
            };
            match parse_x509_certificate(leaf.as_ref()) {
                Ok((_, x509)) => format!("{} / {}", x509.issuer(), x509.subject()),
                Err(e) => format!("ошибка X509: {e}"),
            }
        }
    }
}

fn probe_gate(host: &str, ip: Ipv4Addr, cfg: Arc<ClientConfig>) -> Result<String, String> {
    let mut stream = connect_tls(host, ip, cfg)?;
    let body = r#"{"metadata":{"pluginType":"ANTIGRAVITY","ideType":"IDE"}}"#;
    let req = format!(
        "POST /v1internal:loadCodeAssist HTTP/1.1\r\n\
         Host: {host}\r\n\
         Authorization: Bearer probe\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| format!("write: {e}"))?;
    stream.flush().map_err(|e| format!("flush: {e}"))?;
    let mut buf = Vec::new();
    if let Err(e) = stream.read_to_end(&mut buf) {
        if buf.is_empty() {
            return Err(format!("read: {e}"));
        }
    }
    let raw = String::from_utf8_lossy(&buf);
    Ok(raw.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_else(|| raw.into_owned()))
}

pub fn run_verify() -> VerifyReport {
    let started = Instant::now();
    let cfg = tls_config();
    let hosts = all_hosts();

    struct RawHost {
        host: &'static str,
        ip: Option<Ipv4Addr>,
        cert: Option<String>,
        probe: Option<Result<String, String>>,
    }

    let (raw_hosts, cf4, cf6, google_country) = thread::scope(|s| {
        let host_handles: Vec<_> = hosts
            .iter()
            .map(|&h| {
                let cfg_h = cfg.clone();
                s.spawn(move || {
                    let ip = resolve_v4(h).into_iter().next();
                    let Some(ip_addr) = ip else {
                        return RawHost { host: h, ip: None, cert: None, probe: None };
                    };
                    if ip_addr.is_loopback() {
                        return RawHost { host: h, ip: Some(ip_addr), cert: None, probe: None };
                    }
                    if h == "daily-cloudcode-pa.googleapis.com" {
                        let (cert, probe) = thread::scope(|inner| {
                            let c_cfg = cfg_h.clone();
                            let p_cfg = cfg_h.clone();
                            let c_h = inner.spawn(move || cert_info(h, ip_addr, c_cfg));
                            let p_h = inner.spawn(move || probe_gate(h, ip_addr, p_cfg));
                            (
                                c_h.join().unwrap_or_else(|_| "ошибка потока TLS".into()),
                                p_h.join().unwrap_or_else(|_| Err("ошибка потока probe".into())),
                            )
                        });
                        RawHost { host: h, ip: Some(ip_addr), cert: Some(cert), probe: Some(probe) }
                    } else {
                        let cert = cert_info(h, ip_addr, cfg_h);
                        RawHost { host: h, ip: Some(ip_addr), cert: Some(cert), probe: None }
                    }
                })
            })
            .collect();

        let cf4_cfg = cfg.clone();
        let cf6_cfg = cfg.clone();
        let geo_cfg = cfg.clone();
        let cf4_h = s.spawn(move || cf_trace(false, cf4_cfg));
        let cf6_h = s.spawn(move || cf_trace(true, cf6_cfg));
        let geo_h = s.spawn(move || google_geo_country(geo_cfg));

        let raw: Vec<RawHost> = host_handles
            .into_iter()
            .zip(hosts.iter().copied())
            .map(|(handle, h)| {
                handle.join().unwrap_or(RawHost { host: h, ip: None, cert: None, probe: None })
            })
            .collect();
        let cf4 = cf4_h.join().ok().flatten();
        let cf6 = cf6_h.join().ok().flatten();
        let geo = geo_h.join().ok().flatten();
        (raw, cf4, cf6, geo)
    });

    let mut ok = true;
    let mut daily_ip: Option<Ipv4Addr> = None;
    let mut probe_result: Option<Result<String, String>> = None;
    let mut host_checks = Vec::with_capacity(raw_hosts.len());

    for raw in raw_hosts {
        if raw.host == "daily-cloudcode-pa.googleapis.com" {
            daily_ip = raw.ip;
            probe_result = raw.probe;
        }
        let Some(ip) = raw.ip else {
            ok = false;
            host_checks.push(HostCheck {
                host: raw.host,
                ip: None,
                cert: None,
                cert_ok: false,
                warning: Some("НЕ РАЗРЕШАЕТСЯ".into()),
                hint: None,
            });
            continue;
        };
        if ip.is_loopback() {
            ok = false;
            host_checks.push(HostCheck {
                host: raw.host,
                ip: Some(ip),
                cert: None,
                cert_ok: false,
                warning: Some("локальный редирект (остатки AG Unlocker / NRPT / hosts)".into()),
                hint: None,
            });
            continue;
        }
        let info = raw.cert.unwrap_or_else(|| "ошибка TLS: нет данных".into());
        let cert_ok = info.contains("Google");
        let (warning, hint) = if cert_ok {
            (None, None)
        } else {
            ok = false;
            let lower = info.to_lowercase();
            let h = if lower.contains("10060") || lower.contains("timed out") || lower.contains("timeout") {
                Some("таймаут TLS handshake — проверьте TUN/MTU (в Happ: Sing-box вместо Xray TUN) или DPI/корп. VPN".into())
            } else {
                None
            };
            (Some("сертификат не Google".into()), h)
        };
        host_checks.push(HostCheck {
            host: raw.host,
            ip: Some(ip),
            cert: Some(info),
            cert_ok,
            warning,
            hint,
        });
    }

    let loc4 = cf4.as_ref().map(|c| c.loc.as_str()).unwrap_or("");
    let loc6 = cf6.as_ref().map(|c| c.loc.as_str()).unwrap_or("");
    let mut geo_warnings = Vec::new();
    if let Some(ip) = daily_ip {
        if is_direct_google_ip(ip) && is_blocked_country(loc4) {
            geo_warnings.push(format!("нет ни VPN, ни DNS-подмены — трафик идёт напрямую из {loc4}"));
            ok = false;
        }
    }
    if !loc4.is_empty() && !is_blocked_country(loc4) && is_blocked_country(loc6) {
        geo_warnings.push(format!("утечка IPv6 мимо VPN ({loc6})"));
        ok = false;
    }
    if let Some(gc) = &google_country {
        if is_blocked_country(gc) && !loc4.is_empty() && !is_blocked_country(loc4) {
            geo_warnings.push(format!(
                "Google считает ваш VPN-сервер российским ({gc}) — смените сервер/локацию или используйте DNS-подмену"
            ));
            ok = false;
        }
    }

    let probe_ok = match &probe_result {
        Some(Ok(resp)) => {
            let good = resp.contains("UNAUTHENTICATED") || resp.contains("\"code\": 401");
            if !good {
                ok = false;
            }
            good
        }
        Some(Err(_)) => {
            ok = false;
            false
        }
        None => false,
    };

    VerifyReport {
        hosts: host_checks,
        cf4,
        cf6,
        google_country,
        geo_warnings,
        probe_result,
        probe_ok,
        ok,
        elapsed: started.elapsed(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_network_classification_helpers() {
        assert!(is_direct_google_ip(Ipv4Addr::new(142, 250, 74, 10)));
        assert!(is_direct_google_ip(Ipv4Addr::new(172, 217, 16, 14)));
        assert!(!is_direct_google_ip(Ipv4Addr::new(1, 1, 1, 1)));

        assert!(is_blocked_country("RU"));
        assert!(is_blocked_country("  russia "));
        assert!(is_blocked_country("by"));
        assert!(!is_blocked_country("NL"));
        assert!(!is_blocked_country("US"));
    }
}
