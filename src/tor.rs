use anyhow::{anyhow, Result};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::sleep;

const CONTROL_ADDR: &str = "127.0.0.1:9051";

pub struct TorDaemon {
    #[allow(dead_code)]
    child: tokio::process::Child,
    torrc_path: String,
    log_path: String,
    data_dir: String,
}

impl Drop for TorDaemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.torrc_path);
        let _ = std::fs::remove_file(&self.log_path);
        let _ = std::fs::remove_dir_all(&self.data_dir);
    }
}

impl TorDaemon {
    /// Write embedded torrc, kill stale tor on our ports, spawn a fresh tor.
    pub async fn start() -> Result<Self> {
        let pid = std::process::id();
        let torrc_path = format!("/tmp/ghost_router_{}.torrc", pid);
        let log_path = format!("/tmp/ghost_router_{}.log", pid);
        let data_dir = format!("/tmp/ghost_router_data_{}", pid);

        // Format custom torrc with PID-specific data directory
        let torrc_content = format!(
            "SocksPort 9050\n\
             ControlPort 9051\n\
             CookieAuthentication 0\n\
             DataDirectory {}\n\
             Log notice stdout\n\
             TransPort 9040\n\
             DNSPort 5353\n\
             MaxCircuitDirtiness 10\n\
             NewCircuitPeriod 3\n\
             CircuitBuildTimeout 10\n\
             LearnCircuitBuildTimeout 0\n",
            data_dir
        );

        // Write embedded torrc and clear old log
        tokio::fs::create_dir_all(&data_dir).await.ok();
        tokio::fs::write(&torrc_path, torrc_content).await?;
        tokio::fs::write(&log_path, b"").await.ok();

        // Kill any process that owns our ports
        for port in [9050_u16, 9051] {
            let _ = tokio::process::Command::new("fuser")
                .args(["-k", &format!("{}/tcp", port)])
                .stderr(std::process::Stdio::null())
                .output()
                .await;
        }
        sleep(Duration::from_millis(700)).await;

        // Spawn tor (stdout + stderr → log file; killed automatically on drop)
        let log = std::fs::File::create(&log_path)?;
        let child = tokio::process::Command::new("tor")
            .arg("-f")
            .arg(&torrc_path)
            .stdout(log.try_clone()?)
            .stderr(log)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| anyhow!("Failed to spawn tor: {}", e))?;

        Ok(Self {
            child,
            torrc_path,
            log_path,
            data_dir,
        })
    }

    pub async fn bootstrap_pct(&self) -> u32 {
        tokio::fs::read_to_string(&self.log_path)
            .await
            .map(|s| parse_bootstrap_pct(&s))
            .unwrap_or(0)
    }
    
    pub fn get_log_path(&self) -> &str {
        &self.log_path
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
                    return if let Some(t) = node.find('~') {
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
    let code = code.trim().to_uppercase();
    let b = code.as_bytes();
    if b.len() != 2 || !b[0].is_ascii_uppercase() || !b[1].is_ascii_uppercase() {
        return "🌐".to_string();
    }
    let a = char::from_u32(0x1F1E6 + (b[0] - b'A') as u32).unwrap_or('?');
    let c = char::from_u32(0x1F1E6 + (b[1] - b'A') as u32).unwrap_or('?');
    format!("{}{}", a, c)
}
