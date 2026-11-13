use anyhow::{anyhow, Result};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::sleep;

const CONTROL_ADDR: &str = "127.0.0.1:9051";

pub struct TorDaemon {
    #[allow(dead_code)]
    child: tokio::process::Child,
    runtime_dir: String,
    #[allow(dead_code)]
    torrc_path: String,
    log_path: String,
    #[allow(dead_code)]
    data_dir: String,
    tor_uid: u32,
}

impl Drop for TorDaemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.runtime_dir);
    }
}

/// Detects if a system Tor user (debian-tor, tor, or _tor) exists to run Tor with dropped privileges.
pub fn detect_tor_user() -> Option<(String, u32)> {
    for username in ["debian-tor", "tor", "_tor"] {
        if let Ok(output) = std::process::Command::new("id").args(["-u", username]).output() {
            if output.status.success() {
                if let Ok(s) = std::str::from_utf8(&output.stdout) {
                    if let Ok(uid) = s.trim().parse::<u32>() {
                        return Some((username.to_string(), uid));
                    }
                }
            }
        }
    }
    None
}

impl TorDaemon {
    pub fn tor_uid(&self) -> u32 {
        self.tor_uid
    }

    /// Write embedded torrc, kill stale tor on our ports, spawn a fresh tor.
    pub async fn start() -> Result<Self> {
        let pid = std::process::id();
        let runtime_dir = format!("/tmp/ghost_router_{}", pid);
        let torrc_path = format!("{}/torrc", runtime_dir);
        let log_path = format!("{}/tor.log", runtime_dir);
        let data_dir = format!("{}/data", runtime_dir);

        // Detect if system Tor user exists
        let (tor_user_opt, tor_uid) = match detect_tor_user() {
            Some((name, uid)) => (Some(name), uid),
            None => (None, 0),
        };

        let user_line = if let Some(ref name) = tor_user_opt {
            format!("User {}\n", name)
        } else {
            String::new()
        };

        // Stop competing system tor daemon if active so it releases port 9050
        let _ = tokio::process::Command::new("systemctl")
            .args(["stop", "tor"])
            .output()
            .await;

        // Auto-detect GeoIP database paths if installed
        let mut geoip_lines = String::new();
        for (v4, v6) in [
            ("/usr/share/tor/geoip", "/usr/share/tor/geoip6"),
            ("/var/lib/tor/geoip", "/var/lib/tor/geoip6"),
        ] {
            if std::path::Path::new(v4).exists() {
                geoip_lines.push_str(&format!("GeoIPFile {}\n", v4));
            }
            if std::path::Path::new(v6).exists() {
                geoip_lines.push_str(&format!("GeoIPv6File {}\n", v6));
            }
            if !geoip_lines.is_empty() {
                break;
            }
        }

        // Format custom torrc with high-performance parameters tuned for streaming,
        // low latency, leak protection, and stream isolation per destination.
        let torrc_content = format!(
            "{}\
             SocksPort 127.0.0.1:9050 IsolateDestAddr\n\
             ControlPort 127.0.0.1:9051\n\
             CookieAuthentication 0\n\
             DataDirectory {}\n\
             Log notice stdout\n\
             TransPort 127.0.0.1:9040 IsolateDestAddr\n\
             DNSPort 127.0.0.1:5354\n\
             AutomapHostsOnResolve 1\n\
             AutomapHostsSuffixes .exit,.onion\n\
             ClientOnly 1\n\
             UseMicrodescriptors 1\n\
             KeepalivePeriod 60\n\
             NumEntryGuards 3\n\
             MaxCircuitDirtiness 180\n\
             LearnCircuitBuildTimeout 1\n\
             {}",
            user_line, data_dir, geoip_lines
        );

        // Clean up any stale directory from previous run with same PID
        let _ = tokio::fs::remove_dir_all(&runtime_dir).await;

        // Create runtime_dir with 0755 so Tor user can traverse it
        tokio::fs::create_dir_all(&runtime_dir).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o755));
        }

        // Create secure data dir with 0700 permissions owned by Tor user
        tokio::fs::create_dir_all(&data_dir).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700));
            if let Some(ref user) = tor_user_opt {
                let _ = std::process::Command::new("chown")
                    .args(["-R", user, &data_dir])
                    .status();
            }
        }

        // Write torrc with 0644 so Tor user can read it
        tokio::fs::write(&torrc_path, &torrc_content).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&torrc_path, std::fs::Permissions::from_mode(0o644));
        }

        // Create and open log file inside the runtime directory (avoiding /tmp sticky-bit fs.protected_regular EACCES)
        let log = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o666));
            if let Some(ref user) = tor_user_opt {
                let _ = std::process::Command::new("chown")
                    .args([user, &log_path])
                    .status();
            }
        }

        // Kill any stale process that owns our ports (9050, 9051, 9040 tcp, 5354 udp)
        if crate::deps::binary_exists("fuser") {
            for port in [9050_u16, 9051, 9040] {
                let _ = tokio::process::Command::new("fuser")
                    .args(["-k", &format!("{}/tcp", port)])
                    .stderr(std::process::Stdio::null())
                    .output()
                    .await;
            }
            let _ = tokio::process::Command::new("fuser")
                .args(["-k", "5354/udp"])
                .stderr(std::process::Stdio::null())
                .output()
                .await;
        }
        sleep(Duration::from_millis(700)).await;

        // Spawn tor (stdout + stderr → log file; killed automatically on drop)
        let mut child = tokio::process::Command::new("tor")
            .arg("-f")
            .arg(&torrc_path)
            .stdout(log.try_clone()?)
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| anyhow!("Failed to spawn tor: {}", e))?;

        // Give Tor 600ms to parse config and initialize, verify it didn't exit prematurely
        sleep(Duration::from_millis(600)).await;
        if let Ok(Some(status)) = child.try_wait() {
            let log_text = tokio::fs::read_to_string(&log_path).await.unwrap_or_default();
            let err_details = log_text.lines()
                .filter(|l| l.contains("[err]") || l.contains("[warn]"))
                .collect::<Vec<_>>()
                .join("\n");
            return Err(anyhow!("Tor daemon failed to start (exit code {}):\n{}", status, err_details));
        }

        Ok(Self {
            child,
            runtime_dir,
            torrc_path,
            log_path,
            data_dir,
            tor_uid,
        })
    }

    pub async fn bootstrap_pct(&self) -> u32 {
        tokio::fs::read_to_string(&self.log_path)
            .await
            .map(|s| parse_bootstrap_pct(&s))
            .unwrap_or(0)
    }
}

pub fn parse_bootstrap_pct(log: &str) -> u32 {
    log.lines()
        .filter_map(|line| {
            let pos = line.find("Bootstrapped ")?;
            let after = &line[pos + 13..];
            let end = after.find('%')?;
            after[..end].trim().parse::<u32>().ok()
        })
        .max()
        .unwrap_or(0)
}

pub struct TorCtrl {
    writer: tokio::io::WriteHalf<TcpStream>,
    reader: BufReader<tokio::io::ReadHalf<TcpStream>>,
}

impl TorCtrl {
    pub async fn connect() -> Result<Self> {
        let stream = TcpStream::connect(CONTROL_ADDR)
            .await
            .map_err(|e| anyhow!("Control port ({}): {}", CONTROL_ADDR, e))?;
        let (r, w) = tokio::io::split(stream);
        Ok(Self { writer: w, reader: BufReader::new(r) })
    }

    pub async fn send(&mut self, cmd: &str) -> Result<()> {
        self.writer.write_all(cmd.as_bytes()).await?;
        self.writer.flush().await?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<Vec<String>> {
        let mut lines = Vec::<String>::new();
        let mut in_data_block = false;

        loop {
            let mut raw = String::new();
            if self.reader.read_line(&mut raw).await? == 0 {
                return Err(anyhow!("Connection closed by Tor"));
            }
            let line = raw
                .trim_end_matches(['\r', '\n'])
                .to_string();
            if line.is_empty() {
                continue;
            }

            let b = line.as_bytes();

            if in_data_block {
                if line == "." {
                    in_data_block = false;
                } else {
                    lines.push(line);
                }
                continue;
            }

            let is_code = b.len() >= 4
                && b[0].is_ascii_digit()
                && b[1].is_ascii_digit()
                && b[2].is_ascii_digit()
                && matches!(b[3], b' ' | b'-' | b'+');

            if !is_code {
                continue;
            }

            let code = &line[..3];
            let sep  = b[3];
            let body = &line[4..];

            if code.starts_with('4') || code.starts_with('5') {
                return Err(anyhow!("Tor {}: {}", code, body));
            }

            match sep {
                b'+' => { in_data_block = true; }
                b'-' => { lines.push(body.to_string()); }
                _ => {
                    if body != "OK" {
                        lines.push(body.to_string());
                    }
                    break;
                }
            }
        }

        Ok(lines)
    }

    pub async fn authenticate(&mut self) -> Result<()> {
        self.send("AUTHENTICATE \"\"\r\n").await?;
        self.recv().await.map(|_| ()).map_err(|e| anyhow!("Auth failed: {}", e))
    }

    pub async fn new_identity(&mut self) -> Result<()> {
        self.send("SIGNAL NEWNYM\r\n").await?;
        self.recv().await.map(|_| ())
    }

    pub async fn exit_relay(&mut self) -> String {
        if self.send("GETINFO circuit-status\r\n").await.is_err() {
            return "Control error".to_string();
        }
        let rows = match self.recv().await {
            Ok(r) => r,
            Err(_) => return "Parse error".to_string(),
        };

        for row in rows.iter().rev() {
            let cols: Vec<&str> = row.splitn(4, ' ').collect();
            if cols.len() >= 3 && cols[1] == "BUILT" {
                if let Some(exit) = cols[2].split(',').next_back() {
                    let node = exit.trim_start_matches('$');
                    return if let Some(t) = node.find(['~', '=']) {
                        let nick = &node[t + 1..];
                        let fp   = &node[..t];
                        format!("{} [{}…]", nick, &fp[..fp.len().min(8)])
                    } else {
                        format!("[{}…]", &node[..node.len().min(8)])
                    };
                }
            }
        }

        "Building…".to_string()
    }

    pub async fn ip_country(&mut self, ip: &str) -> String {
        if ip.starts_with("10.") || ip.starts_with("192.168.") || ip == "Unreachable" || ip.is_empty() {
            return String::new();
        }
        let cmd = format!("GETINFO ip-to-country/{}\r\n", ip);
        if self.send(&cmd).await.is_err() {
            return String::new();
        }
        match self.recv().await {
            Ok(lines) => {
                for line in &lines {
                    if let Some(eq) = line.rfind('=') {
                        let code = line[eq + 1..].trim();
                        if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) {
                            return code.to_uppercase();
                        }
                    }
                }
                String::new()
            }
            Err(_) => String::new(),
        }
    }
}

pub fn country_flag(code: &str) -> String {
    let clean = code.trim().to_uppercase();
    if clean.is_empty() {
        return "🌐".to_string();
    }

    // 1. Try country-emoji library
    if let Some(flag) = country_emoji::flag(&clean) {
        return flag;
    }

    // 2. Comprehensive hardcoded mapping for major Tor exit countries
    let hardcoded = match clean.as_str() {
        "US" => Some("🇺🇸"),
        "DE" => Some("🇩🇪"),
        "FR" => Some("🇫🇷"),
        "SE" => Some("🇸🇪"),
        "NL" => Some("🇳🇱"),
        "CH" => Some("🇨🇭"),
        "GB" | "UK" => Some("🇬🇧"),
        "CA" => Some("🇨🇦"),
        "FI" => Some("🇫🇮"),
        "AT" => Some("🇦🇹"),
        "RO" => Some("🇷🇴"),
        "IS" => Some("🇮🇸"),
        "NO" => Some("🇳🇴"),
        "DK" => Some("🇩🇰"),
        "ES" => Some("🇪🇸"),
        "IT" => Some("🇮🇹"),
        "PL" => Some("🇵🇱"),
        "CZ" => Some("🇨🇿"),
        "RU" => Some("🇷🇺"),
        "UA" => Some("🇺🇦"),
        "JP" => Some("🇯🇵"),
        "AU" => Some("🇦🇺"),
        "SG" => Some("🇸🇬"),
        "IN" => Some("🇮🇳"),
        "BR" => Some("🇧🇷"),
        "BE" => Some("🇧🇪"),
        "IE" => Some("🇮🇪"),
        "PT" => Some("🇵🇹"),
        "GR" => Some("🇬🇷"),
        "NZ" => Some("🇳🇿"),
        "MX" => Some("🇲🇽"),
        "ZA" => Some("🇿🇦"),
        _ => None,
    };

    if let Some(flag) = hardcoded {
        return flag.to_string();
    }

    // 3. Fallback: Unicode Regional Indicator Symbols
    let b = clean.as_bytes();
    if b.len() == 2 && b[0].is_ascii_uppercase() && b[1].is_ascii_uppercase() {
        let a = char::from_u32(0x1F1E6 + (b[0] - b'A') as u32).unwrap_or('?');
        let c = char::from_u32(0x1F1E6 + (b[1] - b'A') as u32).unwrap_or('?');
        format!("{}{}", a, c)
    } else {
        "🌐".to_string()
    }
}

pub fn country_name(code: &str) -> String {
    let clean = code.trim().to_uppercase();
    if clean.is_empty() {
        return String::new();
    }

    // 1. Try country-emoji library
    if let Some(name) = country_emoji::name(&clean) {
        return name.to_string();
    }

    // 2. Comprehensive hardcoded mapping
    match clean.as_str() {
        "US" => "United States",
        "DE" => "Germany",
        "FR" => "France",
        "SE" => "Sweden",
        "NL" => "Netherlands",
        "CH" => "Switzerland",
        "GB" | "UK" => "United Kingdom",
        "CA" => "Canada",
        "FI" => "Finland",
        "AT" => "Austria",
        "RO" => "Romania",
        "IS" => "Iceland",
        "NO" => "Norway",
        "DK" => "Denmark",
        "ES" => "Spain",
        "IT" => "Italy",
        "PL" => "Poland",
        "CZ" => "Czechia",
        "RU" => "Russia",
        "UA" => "Ukraine",
        "JP" => "Japan",
        "AU" => "Australia",
        "SG" => "Singapore",
        "IN" => "India",
        "BR" => "Brazil",
        "BE" => "Belgium",
        "IE" => "Ireland",
        "PT" => "Portugal",
        "GR" => "Greece",
        "NZ" => "New Zealand",
        "MX" => "Mexico",
        "ZA" => "South Africa",
        _ => "",
    }.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_country_flags() {
        assert_eq!(country_flag("US"), "🇺🇸");
        assert_eq!(country_flag("FR"), "🇫🇷");
        assert_eq!(country_flag("SE"), "🇸🇪");
        assert_eq!(country_flag("de"), "🇩🇪");
        assert_eq!(country_flag("IN"), "🇮🇳");
        assert_eq!(country_flag(""), "🌐");
    }

    #[test]
    fn test_country_names() {
        assert_eq!(country_name("FR"), "France");
        assert_eq!(country_name("SE"), "Sweden");
        assert_eq!(country_name("DE"), "Germany");
        assert_eq!(country_name("US"), "United States");
    }

    #[test]
    fn test_bootstrap_parsing() {
        let log = "Bootstrapped 5% (conn): Connecting to a relay\nBootstrapped 100% (done): Done\n";
        assert_eq!(parse_bootstrap_pct(log), 100);

        let log2 = "Bootstrapped 45% (conn_done): Connected to relay\n";
        assert_eq!(parse_bootstrap_pct(log2), 45);

        let empty = "Random log without bootstrap\n";
        assert_eq!(parse_bootstrap_pct(empty), 0);
    }

    #[test]
    fn test_runtime_dir_permissions() {
        let test_dir = format!("/tmp/ghost_router_test_{}", std::process::id());
        let _ = std::fs::remove_dir_all(&test_dir);
        std::fs::create_dir_all(&test_dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&test_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let log_file = format!("{}/test.log", test_dir);
        let log = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_file);
        assert!(log.is_ok());

        let _ = std::fs::remove_dir_all(&test_dir);
    }
}
