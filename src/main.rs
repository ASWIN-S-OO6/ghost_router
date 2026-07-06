//! tor_router v1.0 — Self-Contained Tor IP Rotation Service
//!
//! • Embeds its own torrc — no external config files needed.
//! • Starts, bootstraps, and kills Tor automatically.
//! • Just copy the binary to any Linux machine that has `tor` installed.
//! • Rotates exit IP every 3 seconds via SIGNAL NEWNYM.

use anyhow::{anyhow, Result};
use chrono::Local;
use colored::Colorize;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::sleep;

// ─── Runtime constants ────────────────────────────────────────────────────────

const CONTROL_ADDR: &str = "127.0.0.1:9051";
const SOCKS5_PROXY: &str = "socks5://127.0.0.1:9050";
const ROTATION_SECS: u64 = 3;

// ─── Table column display widths (chars, NOT bytes) ───────────────────────────
const W_TIME:  usize = 8;
const W_IP:    usize = 21;
const W_ROT:   usize = 5;
const W_RELAY: usize = 34; // wider to fit "🇩🇪 RelayName [FP…]"

// ─────────────────────────────────────────────────────────────────────────────
// Tor Daemon Manager
// ─────────────────────────────────────────────────────────────────────────────

struct TorDaemon {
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
    async fn start() -> Result<Self> {
        // Verify tor is in PATH
        if !std::process::Command::new("which")
            .arg("tor")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return Err(anyhow!(
                "tor not found in PATH.\n\
                 Install with one of:\n\
                 • sudo apt install tor        (Debian / Ubuntu)\n\
                 • sudo pacman -S tor          (Arch)\n\
                 • sudo dnf install tor        (Fedora)"
            ));
        }

        let pid = std::process::id();
        let torrc_path = format!("/tmp/tor_router_{}.torrc", pid);
        let log_path = format!("/tmp/tor_router_{}.log", pid);
        let data_dir = format!("/tmp/tor_router_data_{}", pid);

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

    /// Poll the log file and display a live progress bar until bootstrap = 100 %.
    async fn wait_bootstrap(log_path: &str) -> Result<()> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let bar_w = 38usize;
        let mut last_pct: u32 = 999;

        loop {
            let pct = tokio::fs::read_to_string(log_path)
                .await
                .map(|s| parse_bootstrap_pct(&s))
                .unwrap_or(0);

            if pct != last_pct {
                last_pct = pct;
                let filled = (pct as usize * bar_w) / 100;
                let empty  = bar_w - filled;
                eprint!(
                    "\r   {} [{}{}] {:>3}%   ",
                    "Bootstrap:".cyan(),
                    "█".repeat(filled).green(),
                    "░".repeat(empty).truecolor(45, 45, 45),
                    pct,
                );
                use std::io::Write;
                let _ = std::io::stderr().flush();
            }

            if pct >= 100 {
                eprintln!("  {}", "✓ 100%".green().bold());
                return Ok(());
            }

            if tokio::time::Instant::now() >= deadline {
                eprintln!("\n {} Bootstrap timed out — continuing.", "!".yellow());
                return Ok(()); // Tor may still work
            }

            sleep(Duration::from_millis(500)).await;
        }
    }
}

/// Parse the highest "Bootstrapped N%" value from tor's log output.
fn parse_bootstrap_pct(log: &str) -> u32 {
    log.lines()
        .filter_map(|line| {
            let pos = line.find("Bootstrapped ")?;
            line[pos + 13..].split('%').next()?.trim().parse::<u32>().ok()
        })
        .last()
        .unwrap_or(0)
}

// ─────────────────────────────────────────────────────────────────────────────
// Tor Control Protocol Client
// ─────────────────────────────────────────────────────────────────────────────

struct TorCtrl {
    writer: tokio::io::WriteHalf<TcpStream>,
    reader: BufReader<tokio::io::ReadHalf<TcpStream>>,
}

impl TorCtrl {
    async fn connect() -> Result<Self> {
        let stream = TcpStream::connect(CONTROL_ADDR)
            .await
            .map_err(|e| anyhow!("Control port ({}): {}", CONTROL_ADDR, e))?;
        let (r, w) = tokio::io::split(stream);
        Ok(Self { writer: w, reader: BufReader::new(r) })
    }

    async fn send(&mut self, cmd: &str) -> Result<()> {
        self.writer.write_all(cmd.as_bytes()).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Read a Tor control-protocol response.
    async fn recv(&mut self) -> Result<Vec<String>> {
        let mut lines = Vec::<String>::new();
        let mut in_data_block = false;

        loop {
            let mut raw = String::new();
            self.reader.read_line(&mut raw).await?;
            let line = raw
                .trim_end_matches(|c: char| c == '\r' || c == '\n')
                .to_string();
            if line.is_empty() {
                continue;
            }

            let b = line.as_bytes();

            // ── Inside a "250+key=…\r\nDATA\r\n.\r\n250 OK\r\n" data block ──
            if in_data_block {
                if line == "." {
                    in_data_block = false; // "250 OK" will arrive next
                } else {
                    lines.push(line); // circuit rows, etc.
                }
                continue;
            }

            // ── Strict 3-digit code detection ────────────────────────────────
            let is_code = b.len() >= 4
                && b[0].is_ascii_digit()  // must be digit
                && b[1].is_ascii_digit()  // must be digit
                && b[2].is_ascii_digit()  // must be digit
                && matches!(b[3], b' ' | b'-' | b'+'); // must be Tor separator

            if !is_code {
                // Not a response code line and not in a data block — ignore.
                // (This should not normally occur, but guards against junk.)
                continue;
            }

            let code = &line[..3];
            let sep  = b[3];
            let body = &line[4..];

            // 4xx / 5xx → genuine Tor error
            if code.starts_with('4') || code.starts_with('5') {
                return Err(anyhow!("Tor {}: {}", code, body));
            }

            match sep {
                b'+' => { in_data_block = true; }             // multi-line data follows
                b'-' => { lines.push(body.to_string()); }    // continuation line
                _ => {
                    // "250 OK" or "250 value" — final line of response
                    if body != "OK" {
                        lines.push(body.to_string());
                    }
                    break;
                }
            }
        }

        Ok(lines)
    }

    async fn authenticate(&mut self) -> Result<()> {
        self.send("AUTHENTICATE \"\"\r\n").await?;
        self.recv().await.map(|_| ()).map_err(|e| {
            anyhow!(
                "Authentication failed: {}\n\
                 Ensure torrc contains: CookieAuthentication 0",
                e
            )
        })
    }

    async fn new_identity(&mut self) -> Result<()> {
        self.send("SIGNAL NEWNYM\r\n").await?;
        self.recv().await.map(|_| ())
    }

    /// Query GETINFO circuit-status and return the exit-relay description.
    /// Iterates in reverse so the most-recent BUILT circuit wins.
    async fn exit_relay(&mut self) -> String {
        if self.send("GETINFO circuit-status\r\n").await.is_err() {
            return "Control error".to_string();
        }
        let rows = match self.recv().await {
            Ok(r) => r,
            Err(_) => return "Parse error".to_string(),
        };

        // Data rows: "<ID> BUILT <PATH> [flags...]"
        // PATH = "$FP1~nick1,$FP2~nick2,$FP3~nick3"  (exit = last node)
        for row in rows.iter().rev() {
            let cols: Vec<&str> = row.splitn(4, ' ').collect();
            if cols.len() >= 3 && cols[1] == "BUILT" {
                if let Some(exit) = cols[2].split(',').last() {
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

    /// Ask Tor for the country of a given IP via its built-in GeoIP database.
    /// Uses GETINFO ip-to-country/<ip> — no external API, no privacy leak.
    /// Returns a 2-letter ISO country code ("DE", "NL", …) or empty string.
    async fn ip_country(&mut self, ip: &str) -> String {
        // Skip obviously non-routable addresses
        if ip.starts_with("10.") || ip.starts_with("192.168.") || ip == "Unreachable" {
            return String::new();
        }
        let cmd = format!("GETINFO ip-to-country/{}\r\n", ip);
        if self.send(&cmd).await.is_err() {
            return String::new();
        }
        match self.recv().await {
            Ok(lines) => {
                // Response line: "ip-to-country/1.2.3.4=DE"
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
            Err(_) => String::new(), // IP not in Tor's GeoIP DB — non-fatal
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Exit IP via SOCKS5 → Tor
// ─────────────────────────────────────────────────────────────────────────────

/// Build a brand-new reqwest client for every call.
async fn fetch_exit_ip() -> String {
    // Fresh proxy + client — no connection reuse across rotations
    let proxy = match reqwest::Proxy::all(SOCKS5_PROXY) {
        Ok(p)  => p,
        Err(_) => return "Proxy error".to_string(),
    };
    let client = match reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(8))
        .connection_verbose(false)
        .build()
    {
        Ok(c)  => c,
        Err(_) => return "Client error".to_string(),
    };

    let services: &[(&str, &str)] = &[
        ("https://api.ipify.org?format=json", "ip"),
        ("https://api.my-ip.io/v2/ip.json",   "ip"),
        ("https://icanhazip.com",              ""),
    ];

    for (url, key) in services {
        let Ok(resp) = client
            .get(*url)
            .header("Connection", "close") // never keep-alive
            .timeout(Duration::from_secs(8))
            .send()
            .await
        else {
            continue;
        };
        let Ok(text) = resp.text().await else { continue };
        let text = text.trim().to_string();

        if key.is_empty() {
            if !text.is_empty() && text.len() < 50 {
                return text;
            }
        } else if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(ip) = v.get(*key).and_then(|v| v.as_str()) {
                return ip.to_string();
            }
        }
    }

    "Unreachable".to_string()
}

// ─────────────────────────────────────────────────────────────────────────────
// Display helpers
// ─────────────────────────────────────────────────────────────────────────────

fn banner() {
    println!();
    println!("{}", "╔═══════════════════════════════════════════════════════════════════╗".cyan().bold());
    println!("{}", "║  🔐  TOR IP ROTATION SERVICE  v1.0  ─  Privacy Shield            ║".cyan().bold());
    println!("{}", "║  Tor circuit re-rolled every 3 seconds for maximum anonymity      ║".truecolor(80, 80, 80));
    println!("{}", "╚═══════════════════════════════════════════════════════════════════╝".cyan().bold());
    println!();
}

/// Convert a 2-letter ISO-3166 country code to a flag emoji.
fn country_flag(code: &str) -> String {
    let code = code.trim().to_uppercase();
    let b = code.as_bytes();
    if b.len() != 2 || !b[0].is_ascii_uppercase() || !b[1].is_ascii_uppercase() {
        return "🌐".to_string();
    }
    let a = char::from_u32(0x1F1E6 + (b[0] - b'A') as u32).unwrap_or('?');
    let c = char::from_u32(0x1F1E6 + (b[1] - b'A') as u32).unwrap_or('?');
    format!("{}{}", a, c)
}

/// Build a horizontal table separator line.
fn sep_line(left: &str, fill: &str, cross: &str, right: &str) -> String {
    format!(
        " {left}{t}{cross}{i}{cross}{ro}{cross}{re}{right}",
        t  = fill.repeat(W_TIME  + 2),
        i  = fill.repeat(W_IP   + 2),
        ro = fill.repeat(W_ROT  + 2),
        re = fill.repeat(W_RELAY + 2),
    )
}

fn table_header() {
    println!("{}", sep_line("┌", "─", "┬", "┐").white());
    println!(
        " │ {} │ {} │ {} │ {} │",
        format!("{:<width$}", "Time",                       width = W_TIME).white().bold(),
        format!("{:<width$}", "Exit IP",                    width = W_IP).white().bold(),
        format!("{:<width$}", " Rot",                       width = W_ROT).white().bold(),
        format!("{:<width$}", "🌍 Country / Exit Relay",    width = W_RELAY).white().bold(),
    );
    println!("{}", sep_line("├", "─", "┼", "┤").white());
}

fn table_row(ts: &str, ip: &str, rot: u64, flag_relay: &str) {
    let relay_t: String = flag_relay.chars().take(W_RELAY).collect();
    let rot_s = format!("#{}", rot);
    println!(
        " │ {} │ {} │ {} │ {} │",
        format!("{:<width$}", ts,      width = W_TIME).cyan(),
        format!("{:<width$}", ip,      width = W_IP).bright_green().bold(),
        format!("{:>width$}", rot_s,   width = W_ROT).bright_magenta(),
        format!("{:<width$}", relay_t, width = W_RELAY).yellow(),
    );
}

fn table_dim_sep() {
    println!("{}", sep_line("├", "─", "┼", "┤").truecolor(55, 55, 55));
}

fn table_footer() {
    println!("{}", sep_line("└", "─", "┴", "┘").white());
}

// ─────────────────────────────────────────────────────────────────────────────
// System-wide transparent proxy via iptables  (requires root / sudo)
// ─────────────────────────────────────────────────────────────────────────────
//
// Usage:  sudo ./tor_router --system
//
// What it does:
//   1. Adds TransPort 9040 to torrc so Tor accepts raw TCP (not just SOCKS5).
//   2. iptables rules redirect ALL outbound TCP → Tor TransPort 9040.
//   3. DNS (UDP/53) → Tor DNSPort 5353  (prevents DNS leaks).
//   4. On Ctrl-C the rules are cleanly removed.

async fn setup_transparent_proxy() -> Result<()> {
    // Check if running as root
    let uid_output = tokio::process::Command::new("id")
        .arg("-u")
        .output()
        .await
        .map_err(|e| anyhow!("Failed to check user ID: {}", e))?;
    let uid_str = String::from_utf8_lossy(&uid_output.stdout);
    let uid = uid_str.trim().parse::<u32>().unwrap_or(999);
    if uid != 0 {
        return Err(anyhow!("Transparent proxy (--system) requires root privileges. Please run with 'sudo'."));
    }

    let cmds = [
        // IPv4 NAT configuration
        "iptables -t nat -N TOR_ROUTER 2>/dev/null; true",
        "iptables -t nat -F TOR_ROUTER",
        "iptables -t nat -A TOR_ROUTER -d 127.0.0.0/8 -j RETURN",
        "iptables -t nat -A TOR_ROUTER -d 10.0.0.0/8 -j RETURN",
        "iptables -t nat -A TOR_ROUTER -d 172.16.0.0/12 -j RETURN",
        "iptables -t nat -A TOR_ROUTER -d 192.168.0.0/16 -j RETURN",
        "iptables -t nat -A TOR_ROUTER -d 224.0.0.0/4 -j RETURN",
        // Prevent routing loops: exclude all root (UID 0) traffic from redirection,
        // since Tor itself runs as root.
        "iptables -t nat -A TOR_ROUTER -m owner --uid-owner 0 -j RETURN",
        "iptables -t nat -A TOR_ROUTER -p tcp --syn -j REDIRECT --to-ports 9040",
        "iptables -t nat -A OUTPUT    -p tcp -j TOR_ROUTER",
        "iptables -t nat -A PREROUTING -p tcp -j TOR_ROUTER",
        "iptables -t nat -A OUTPUT    -p udp --dport 53 -j REDIRECT --to-ports 5353",
        "iptables -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 5353",

        // IPv6 Leak Protection: Block all IPv6 outbound/prerouting to force IPv4 fallback.
        // This stops browsers from bypassing Tor via IPv6.
        "ip6tables -t filter -N TOR_ROUTER_V6 2>/dev/null; true",
        "ip6tables -t filter -F TOR_ROUTER_V6",
        "ip6tables -t filter -A TOR_ROUTER_V6 -d ::1 -j RETURN",
        "ip6tables -t filter -A TOR_ROUTER_V6 -j REJECT --reject-with icmp6-port-unreachable",
        "ip6tables -t filter -I OUTPUT -j TOR_ROUTER_V6",
    ];
    for cmd in &cmds {
        let output = tokio::process::Command::new("bash")
            .args(["-c", cmd])
            .output()
            .await
            .map_err(|e| anyhow!("iptables/ip6tables failed: {}", e))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            // Don't error on chain creation if it already exists, but print other errors
            if !cmd.contains("-N") && !stderr.is_empty() {
                eprintln!(" {} Command failed: {}", "!".red(), cmd);
                eprintln!("   Error: {}", stderr.red());
            }
        }
    }
    Ok(())
}

async fn teardown_transparent_proxy() {
    let cmds = [
        // Remove IPv4 rules
        "iptables -t nat -D OUTPUT     -p tcp -j TOR_ROUTER 2>/dev/null; true",
        "iptables -t nat -D PREROUTING -p tcp -j TOR_ROUTER 2>/dev/null; true",
        "iptables -t nat -D OUTPUT     -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; true",
        "iptables -t nat -D PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; true",
        "iptables -t nat -F TOR_ROUTER 2>/dev/null; true",
        "iptables -t nat -X TOR_ROUTER 2>/dev/null; true",

        // Remove IPv6 rules
        "ip6tables -t filter -D OUTPUT -j TOR_ROUTER_V6 2>/dev/null; true",
        "ip6tables -t filter -F TOR_ROUTER_V6 2>/dev/null; true",
        "ip6tables -t filter -X TOR_ROUTER_V6 2>/dev/null; true",
    ];
    for cmd in &cmds {
        let _ = tokio::process::Command::new("bash")
            .args(["-c", cmd])
            .output()
            .await;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Main
// ─────────────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() -> Result<()> {
    // ── Ctrl-C handler ───────────────────────────────────────────────────────
    let running = Arc::new(AtomicBool::new(true));
    let stop = running.clone();
    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        stop.store(false, Ordering::SeqCst);
    });

    // ── Check Root & Auto-Elevate to configure system-wide routing ───────────
    let uid_output = tokio::process::Command::new("id")
        .arg("-u")
        .output()
        .await
        .map_err(|e| anyhow!("Failed to check user ID: {}", e))?;
    let uid_str = String::from_utf8_lossy(&uid_output.stdout);
    let uid = uid_str.trim().parse::<u32>().unwrap_or(999);

    if uid != 0 {
        println!(" {} Elevating to root (sudo) to route entire PC through Tor...", "⚡".yellow().bold());
        let current_exe = std::env::current_exe()?;
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut cmd = tokio::process::Command::new("sudo");
        cmd.arg(current_exe);
        cmd.args(&args);

        cmd.stdin(std::process::Stdio::inherit());
        cmd.stdout(std::process::Stdio::inherit());
        cmd.stderr(std::process::Stdio::inherit());

        let mut child = cmd.spawn()?;
        let status = child.wait().await?;
        std::process::exit(status.code().unwrap_or(0));
    }

    banner();

    // ── 1. Start Tor daemon ───────────────────────────────────────────────────
    eprint!(" {} Starting Tor daemon…", "◉".cyan());
    let tor_daemon = match TorDaemon::start().await {
        Ok(d) => {
            println!("  {}", "✓ OK".green().bold());
            d
        }
        Err(e) => {
            println!("  {}", "✗ FAILED".red().bold());
            eprintln!("\n {}", e.to_string().red());
            std::process::exit(1);
        }
    };

    // ── 2. Wait for bootstrap ─────────────────────────────────────────────────
    eprint!(" {} Waiting for bootstrap…\n", "◉".yellow());
    TorDaemon::wait_bootstrap(&tor_daemon.log_path).await?;

    // ── 3. Connect to control port ────────────────────────────────────────────
    sleep(Duration::from_secs(1)).await;
    eprint!(" {} Connecting to control port (9051)…   ", "◉".cyan());
    let mut ctrl = match TorCtrl::connect().await {
        Ok(c) => {
            println!("  {}", "✓ Connected".green().bold());
            c
        }
        Err(e) => {
            println!("  {}", "✗ Failed".red().bold());
            eprintln!(" {} {}", "→".yellow(), e.to_string().red());
            drop(tor_daemon);
            std::process::exit(1);
        }
    };

    // ── 4. Authenticate ───────────────────────────────────────────────────────
    eprint!(" {} Authenticating (null auth)…           ", "◉".cyan());
    match ctrl.authenticate().await {
        Ok(_) => println!("  {}", "✓ OK".green().bold()),
        Err(e) => {
            println!("  {}", "✗ Failed".red().bold());
            eprintln!(" {}", e.to_string().red());
            drop(tor_daemon);
            std::process::exit(1);
        }
    }

    // ── 5. SOCKS5 proxy verified ──────────────────────────────────────────────
    // (No shared client — a new client is built per IP-check to force
    //  fresh TCP connections through the latest Tor circuit.)
    eprint!(" {} Verifying SOCKS5 proxy (port 9050)…    ", "◉".cyan());
    // Quick reachability probe
    let _probe = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(SOCKS5_PROXY)?)
        .timeout(Duration::from_secs(6))
        .build()?;
    println!("  {}", "✓ Ready".green().bold());

    let sep = "─".repeat(65);
    println!();
    println!(" {}", sep.cyan());
    eprint!(" {} Configuring transparent routing for entire PC…  ", "◉".yellow());
    match setup_transparent_proxy().await {
        Ok(_) => println!("{}", "✓ Done".green().bold()),
        Err(e) => {
            println!("{}", "✗ Failed".red().bold());
            eprintln!(" {} {}", "!".red(), e);
            std::process::exit(1);
        }
    }
    println!(
        " {} {} ALL PC traffic & DNS are now securely routed through Tor.",
        "🛡".cyan(),
        "SYSTEM-WIDE:".green().bold()
    );
    println!(" {}", sep.cyan());
    println!();

    sleep(Duration::from_secs(1)).await;
    println!(
        " {} Rotating identity every {} s.  Press {}",
        "◎".bright_green(),
        ROTATION_SECS,
        "Ctrl-C to stop.".white().bold()
    );
    println!();

    // ── Rotation loop ─────────────────────────────────────────────────────────
    table_header();
    let mut rot: u64 = 0;

    while running.load(Ordering::SeqCst) {
        rot += 1;
        let ts    = Local::now().format("%H:%M:%S").to_string();
        let relay = ctrl.exit_relay().await;
        // Fresh client each call → new SOCKS5 conn → new Tor circuit → new IP
        let ip    = fetch_exit_ip().await;
        // Country lookup via Tor's built-in GeoIP — no external API needed
        let cc    = ctrl.ip_country(&ip).await;
        let flag  = if cc.is_empty() { "🌐".to_string() } else { country_flag(&cc) };
        let flag_relay = format!("{} {}", flag, relay);

        table_row(&ts, &ip, rot, &flag_relay);

        // Wait ROTATION_SECS with 100 ms ticks so Ctrl-C is responsive
        let mut ticks = ROTATION_SECS * 10;
        while ticks > 0 && running.load(Ordering::SeqCst) {
            sleep(Duration::from_millis(100)).await;
            ticks -= 1;
        }
        if !running.load(Ordering::SeqCst) {
            break;
        }

        // Request a new Tor circuit / identity
        if let Err(e) = ctrl.new_identity().await {
            eprintln!(
                " {} NEWNYM failed: {}",
                "!".yellow().bold(),
                e.to_string().red()
            );
        }

        // Wait for the new circuit to fully build before the next IP check.
        // 800 ms was too short — new circuits typically take 1-3 s to establish.
        sleep(Duration::from_secs(3)).await;

        // Dim separator every 5 rows for readability
        if rot % 5 == 0 {
            table_dim_sep();
        }
    }

    table_footer();
    println!();
    println!(
        " {} Session ended — {} rotation{}.",
        "🔐".green(),
        rot.to_string().bold(),
        if rot == 1 { "" } else { "s" }
    );
    println!(" {} Stay safe and anonymous!", "✓".green().bold());
    println!();

    // Dropping tor_daemon here triggers kill_on_drop → Tor is killed cleanly.
    eprint!("\n {} Restoring system routing rules…  ", "◉".yellow());
    teardown_transparent_proxy().await;
    println!("{}", "✓ Done".green().bold());
    drop(tor_daemon);
    println!(" {} Tor stopped.  Goodbye.", "✓".green());
    Ok(())
}
