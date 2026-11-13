use anyhow::{anyhow, Result};
use chrono::Local;
use crossterm::{
    event::{self, Event, KeyCode},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use serde::Deserialize;
use std::{
    io,
    time::Duration,
};
use tokio::sync::mpsc;
use tokio::time::sleep;

mod deps;
mod proxy;
mod tor;
mod tui;

use tor::{TorCtrl, TorDaemon};
use tui::{AppState, Hop};

const SOCKS5_PROXY: &str = "socks5://127.0.0.1:9050";
const DEFAULT_ROTATION_SECS: u64 = 180; // 3 minutes default: fresh circuits to bypass blocked nodes while keeping AI streams stable

#[derive(Deserialize, Default, Debug)]
struct TorCheckResponse {
    #[serde(rename = "IP")]
    ip: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
struct IpWhoIsResponse {
    ip: Option<String>,
    country_code: Option<String>,
    country: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
}

#[derive(Deserialize, Default, Debug)]
struct IpInfoResponse {
    ip: Option<String>,
    country: Option<String>,
    loc: Option<String>,
}

#[derive(Clone, Debug)]
struct ExitInfo {
    ip: String,
    country_code: String,
    country_name: String,
    lat: f64,
    lon: f64,
}

/// Fetches active exit IP and geolocation securely over HTTPS through Tor's SOCKS5 proxy.
async fn fetch_exit_info() -> ExitInfo {
    let proxy = match reqwest::Proxy::all(SOCKS5_PROXY) {
        Ok(p) => p,
        Err(_) => {
            return ExitInfo {
                ip: "Proxy error".to_string(),
                country_code: String::new(),
                country_name: String::new(),
                lat: 0.0,
                lon: 0.0,
            };
        }
    };

    let client = match reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(12))
        .build()
    {
        Ok(c) => c,
        Err(_) => {
            return ExitInfo {
                ip: "Client error".to_string(),
                country_code: String::new(),
                country_name: String::new(),
                lat: 0.0,
                lon: 0.0,
            };
        }
    };

    // 1. Try secure HTTPS lookup via ipwho.is through Tor
    if let Ok(resp) = client.get("https://ipwho.is/").send().await {
        if let Ok(parsed) = resp.json::<IpWhoIsResponse>().await {
            if let Some(ip) = parsed.ip {
                return ExitInfo {
                    ip,
                    country_code: parsed.country_code.unwrap_or_default(),
                    country_name: parsed.country.unwrap_or_default(),
                    lat: parsed.latitude.unwrap_or(0.0),
                    lon: parsed.longitude.unwrap_or(0.0),
                };
            }
        }
    }

    // 2. Fallback: official Tor Project check API over HTTPS
    if let Ok(resp) = client.get("https://check.torproject.org/api/ip").send().await {
        if let Ok(parsed) = resp.json::<TorCheckResponse>().await {
            if let Some(ip) = parsed.ip {
                return ExitInfo {
                    ip,
                    country_code: String::new(),
                    country_name: String::new(),
                    lat: 0.0,
                    lon: 0.0,
                };
            }
        }
    }

    // 3. Fallback: ipinfo.io
    if let Ok(resp) = client.get("https://ipinfo.io/json").send().await {
        if let Ok(parsed) = resp.json::<IpInfoResponse>().await {
            if let Some(ip) = parsed.ip {
                let (lat, lon) = parsed.loc.as_deref().map(|loc| {
                    let mut parts = loc.split(',');
                    let la = parts.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
                    let lo = parts.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
                    (la, lo)
                }).unwrap_or((0.0, 0.0));

                return ExitInfo {
                    ip,
                    country_code: parsed.country.unwrap_or_default(),
                    country_name: String::new(),
                    lat,
                    lon,
                };
            }
        }
    }

    ExitInfo {
        ip: "Unreachable".to_string(),
        country_code: String::new(),
        country_name: String::new(),
        lat: 0.0,
        lon: 0.0,
    }
}

async fn fetch_full_hop(ctrl: &mut TorCtrl) -> Hop {
    let info = fetch_exit_info().await;
    let mut cc = info.country_code;
    if cc.is_empty() {
        cc = ctrl.ip_country(&info.ip).await;
    }
    let flag = tor::country_flag(&cc);
    let mut c_name = info.country_name;
    if c_name.is_empty() {
        c_name = tor::country_name(&cc);
    }
    let relay = ctrl.exit_relay().await;

    Hop {
        time: Local::now().format("%H:%M:%S").to_string(),
        exit_ip: info.ip,
        country_code: cc,
        country_flag: flag,
        country_name: c_name,
        relay_info: relay,
        lat: info.lat,
        lon: info.lon,
    }
}

/// Commands sent from TUI to the background worker
enum WorkerCmd {
    ForceRotate,
    SetInterval(u64),
    TogglePause(bool),
}

/// Events sent from the background worker to the TUI
enum WorkerEvent {
    Status(String),
    NewHop(Hop),
}

/// RAII guard to guarantee proxy rules and terminal state are restored on exit.
struct EmergencyCleanup;
impl Drop for EmergencyCleanup {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
        proxy::teardown_sync();
    }
}

fn handle_bypass_command(args: &[String]) -> Result<()> {
    if args.len() < 3 {
        eprintln!("Usage: ghost_router bypass <command> [args...]");
        eprintln!("Runs a command using the 'ghost-bypass' group to bypass Tor transparent proxy.");
        eprintln!("Example: ghost_router bypass curl https://ifconfig.me");
        std::process::exit(1);
    }

    let cmd_name = &args[2];
    let cmd_args = &args[3..];

    // Ensure ghost-bypass group exists
    let bypass_gid = match proxy::get_bypass_group_gid() {
        Some(gid) => gid,
        None => {
            let uid = unsafe { libc::getuid() };
            if uid != 0 {
                // Elevate via sudo to create group
                let current_exe = std::env::current_exe()?;
                let mut elevate = std::process::Command::new("sudo");
                elevate.arg(current_exe);
                elevate.args(&args[1..]);
                elevate.stdin(std::process::Stdio::inherit());
                elevate.stdout(std::process::Stdio::inherit());
                elevate.stderr(std::process::Stdio::inherit());
                let status = elevate.status()?;
                std::process::exit(status.code().unwrap_or(0));
            }
            proxy::get_or_create_bypass_group().ok_or_else(|| anyhow!("Failed to create ghost-bypass group"))?
        }
    };

    let mut cmd = std::process::Command::new(cmd_name);
    cmd.args(cmd_args);
    cmd.stdin(std::process::Stdio::inherit());
    cmd.stdout(std::process::Stdio::inherit());
    cmd.stderr(std::process::Stdio::inherit());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.gid(bypass_gid);

        // If running as root via sudo, drop back to real user UID so app runs with normal user privileges
        if let Ok(sudo_uid_str) = std::env::var("SUDO_UID") {
            if let Ok(sudo_uid) = sudo_uid_str.parse::<u32>() {
                if sudo_uid != 0 {
                    cmd.uid(sudo_uid);
                }
            }
        }
    }

    let status = cmd.status().map_err(|e| anyhow!("Failed to execute '{}': {}", cmd_name, e))?;
    std::process::exit(status.code().unwrap_or(0));
}

fn print_help() {
    println!("Ghost Router - System-Wide Transparent Tor Proxy");
    println!();
    println!("USAGE:");
    println!("  sudo ghost_router [OPTIONS]");
    println!("  ghost_router bypass <COMMAND> [ARGS...]");
    println!();
    println!("COMMANDS:");
    println!("  bypass <cmd> [args...]   Run a command bypassing Tor (split-tunneling for blocked AI endpoints)");
    println!();
    println!("OPTIONS:");
    println!("  -i, --interval <SECS>    Tor identity rotation interval in seconds (default: 180)");
    println!("  -h, --help               Print this help information");
    println!();
    println!("HOTKEYS (in TUI):");
    println!("  q                        Quit safely and restore original network routing");
    println!("  r                        Force an immediate Tor identity rotation (NEWNYM)");
    println!("  p or Space               Pause or Resume auto-rotation (preserves active circuit)");
    println!("  + or ]                   Increase rotation interval by 30 seconds");
    println!("  - or [                   Decrease rotation interval by 30 seconds (min 30s)");
    println!("  Up / Down                Scroll through hop history table");
    println!();
    println!("SPLIT-TUNNELING:");
    println!("  1. Command wrapper:      ghost_router bypass <command...>");
    println!("  2. Group assignment:     sg ghost-bypass \"<command>\"");
    println!("  3. Custom IP/CIDR file:  /etc/ghost_router/bypass.conf or ~/.config/ghost_router/bypass.conf");
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();

    // ── Handle CLI commands ──────────────────────────────────────────────────
    if args.len() > 1 {
        match args[1].as_str() {
            "bypass" => return handle_bypass_command(&args),
            "-h" | "--help" | "help" => {
                print_help();
                return Ok(());
            }
            _ => {}
        }
    }

    // Parse initial rotation interval
    let mut initial_interval = DEFAULT_ROTATION_SECS;
    for i in 1..args.len() {
        if (args[i] == "-i" || args[i] == "--interval") && i + 1 < args.len() {
            if let Ok(v) = args[i + 1].parse::<u64>() {
                initial_interval = v.max(30);
            }
        }
    }

    // ── Check Root & Auto-Elevate FIRST ───────────────────────────────────────
    let uid_output = tokio::process::Command::new("id")
        .arg("-u")
        .output()
        .await
        .map_err(|e| anyhow!("Failed to check user ID: {}", e))?;
    let uid_str = String::from_utf8_lossy(&uid_output.stdout);
    let uid = uid_str.trim().parse::<u32>().unwrap_or(999);

    if uid != 0 {
        println!("Elevating to root (sudo) to configure kernel-level transparent proxy...");
        let current_exe = std::env::current_exe()?;
        let forward_args: Vec<String> = std::env::args().skip(1).collect();
        let mut cmd = tokio::process::Command::new("sudo");
        cmd.arg(current_exe);
        cmd.args(&forward_args);
        cmd.stdin(std::process::Stdio::inherit());
        cmd.stdout(std::process::Stdio::inherit());
        cmd.stderr(std::process::Stdio::inherit());

        let mut child = cmd.spawn()?;
        let status = child.wait().await?;
        std::process::exit(status.code().unwrap_or(0));
    }

    // ── Check Dependencies ───────────────────────────────────────────────────
    deps::check_and_install_dependencies().await?;

    // ── Install Global Panic Hook to Prevent Broken Network on Crash ──────────
    let default_panic = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, crossterm::cursor::Show);
        proxy::teardown_sync();
        default_panic(panic_info);
    }));

    // ── Start Tor Daemon ─────────────────────────────────────────────────────
    println!("Starting dedicated Tor daemon instance...");
    let tor_daemon = TorDaemon::start().await?;
    let tor_uid = tor_daemon.tor_uid();

    // ── Wait for Tor circuit bootstrap before touching system routing ─────────
    use std::io::Write;
    print!("Bootstrapping Tor circuit: 0%...");
    io::stdout().flush().ok();
    let bootstrap_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while tokio::time::Instant::now() < bootstrap_deadline {
        let pct = tor_daemon.bootstrap_pct().await;
        print!("\rBootstrapping Tor circuit: {}%...", pct);
        io::stdout().flush().ok();
        if pct >= 100 {
            break;
        }
        sleep(Duration::from_millis(300)).await;
    }
    println!("\nTor circuits ready!");

    // ── Transparent Proxy Setup ──────────────────────────────────────────────
    println!("Activating kernel transparent routing (Tor UID: {})...", tor_uid);
    proxy::setup_transparent_proxy(tor_uid).await?;

    // Arm the cleanup guard: if main exits for ANY reason, teardown will run
    let _cleanup_guard = EmergencyCleanup;

    // ── Setup Channels for Decoupled TUI & Background Worker ──────────────────
    let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCmd>(16);
    let (event_tx, mut event_rx) = mpsc::channel::<WorkerEvent>(16);

    // Spawn background worker for Tor control and rotation
    tokio::spawn(run_tor_worker(tor_daemon, initial_interval, cmd_rx, event_tx.clone()));

    // ── Setup Unix Signal Listeners (SIGINT, SIGTERM, SIGHUP) ─────────────────
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

    // ── TUI Setup ────────────────────────────────────────────────────────────
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, crossterm::cursor::Hide)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = AppState::new(initial_interval);

    tokio::select! {
        res = run_app(&mut terminal, &mut app, cmd_tx, &mut event_rx) => {
            if let Err(err) = res {
                eprintln!("Error: {}", err);
            }
        }
        _ = tokio::signal::ctrl_c() => {
            // Handled gracefully by EmergencyCleanup
        }
        _ = sigterm.recv() => {
            // Handled gracefully by EmergencyCleanup
        }
        _ = sighup.recv() => {
            // Handled gracefully by EmergencyCleanup
        }
    }

    // Explicit clean teardown
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen, crossterm::cursor::Show)?;
    proxy::teardown_transparent_proxy().await;

    println!("Ghost Router stopped cleanly. System networking restored.");
    Ok(())
}

/// Background worker task that handles bootstrap monitoring, Tor control connection,
/// and scheduled/forced IP rotations without freezing the TUI or disrupting streaming sessions.
async fn run_tor_worker(
    tor_daemon: TorDaemon,
    initial_interval: u64,
    mut cmd_rx: mpsc::Receiver<WorkerCmd>,
    event_tx: mpsc::Sender<WorkerEvent>,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let pct = tor_daemon.bootstrap_pct().await;
        if pct >= 100 {
            break;
        }
        let _ = event_tx.send(WorkerEvent::Status(format!("Bootstrapping Tor ({}%)...", pct))).await;

        if tokio::time::Instant::now() >= deadline {
            let _ = event_tx.send(WorkerEvent::Status("Bootstrap timed out, continuing...".to_string())).await;
            break;
        }
        sleep(Duration::from_millis(500)).await;
    }

    let _ = event_tx.send(WorkerEvent::Status("Connecting to Control Port...".to_string())).await;
    sleep(Duration::from_secs(1)).await;

    let mut ctrl = match TorCtrl::connect().await {
        Ok(c) => c,
        Err(e) => {
            let _ = event_tx.send(WorkerEvent::Status(format!("Control port error: {}", e))).await;
            return;
        }
    };

    if let Err(e) = ctrl.authenticate().await {
        let _ = event_tx.send(WorkerEvent::Status(format!("Control auth error: {}", e))).await;
        return;
    }

    let _ = event_tx.send(WorkerEvent::Status("Fetching initial exit node...".to_string())).await;
    let initial_hop = fetch_full_hop(&mut ctrl).await;
    let _ = event_tx.send(WorkerEvent::NewHop(initial_hop)).await;
    let _ = event_tx.send(WorkerEvent::Status("Active (Transparent Proxy)".to_string())).await;

    let mut current_interval = initial_interval;
    let mut is_paused = false;
    let mut interval = tokio::time::interval(Duration::from_secs(current_interval));
    interval.reset(); // Don't trigger rotation immediately on start

    loop {
        tokio::select! {
            _ = interval.tick() => {
                if is_paused {
                    continue;
                }
                let _ = event_tx.send(WorkerEvent::Status("Rotating IP (Auto)...".to_string())).await;
                if ctrl.new_identity().await.is_ok() {
                    sleep(Duration::from_secs(4)).await; // wait for circuit establishment
                    let hop = fetch_full_hop(&mut ctrl).await;
                    let _ = event_tx.send(WorkerEvent::NewHop(hop)).await;
                }
                let _ = event_tx.send(WorkerEvent::Status("Active (Transparent Proxy)".to_string())).await;
            }
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    WorkerCmd::ForceRotate => {
                        let _ = event_tx.send(WorkerEvent::Status("Rotating IP (Forced)...".to_string())).await;
                        let _ = ctrl.new_identity().await;
                        sleep(Duration::from_secs(4)).await; // wait for circuit establishment
                        let hop = fetch_full_hop(&mut ctrl).await;
                        let _ = event_tx.send(WorkerEvent::NewHop(hop)).await;
                        let _ = event_tx.send(WorkerEvent::Status("Active (Transparent Proxy)".to_string())).await;
                        interval.reset();
                    }
                    WorkerCmd::SetInterval(secs) => {
                        current_interval = secs;
                        interval = tokio::time::interval(Duration::from_secs(current_interval));
                        interval.reset();
                    }
                    WorkerCmd::TogglePause(paused) => {
                        is_paused = paused;
                    }
                }
            }
        }
    }
}

/// Pure presentation event loop: draws UI smoothly and captures key events instantly.
async fn run_app(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut AppState,
    cmd_tx: mpsc::Sender<WorkerCmd>,
    event_rx: &mut mpsc::Receiver<WorkerEvent>,
) -> Result<()> {
    let tick_rate = Duration::from_millis(200);
    let mut last_tick = std::time::Instant::now();

    loop {
        // Drain worker events
        while let Ok(event) = event_rx.try_recv() {
            match event {
                WorkerEvent::Status(msg) => {
                    app.status_msg = msg;
                }
                WorkerEvent::NewHop(hop) => {
                    app.add_hop(hop);
                    if !app.is_paused {
                        app.next_rotation = std::time::Instant::now() + Duration::from_secs(app.rotation_interval_secs);
                    }
                }
            }
        }

        terminal.draw(|f| tui::draw_ui(f, app))?;

        let timeout = tick_rate
            .checked_sub(last_tick.elapsed())
            .unwrap_or_else(|| Duration::from_secs(0));

        if crossterm::event::poll(timeout)? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Char('q') => break,
                    KeyCode::Down => app.next(),
                    KeyCode::Up => app.previous(),
                    KeyCode::Char('r') => {
                        app.status_msg = "Rotating IP (Forced)...".to_string();
                        let _ = cmd_tx.send(WorkerCmd::ForceRotate).await;
                        if !app.is_paused {
                            app.next_rotation = std::time::Instant::now() + Duration::from_secs(app.rotation_interval_secs);
                        }
                    }
                    KeyCode::Char('p') | KeyCode::Char(' ') => {
                        let paused = app.toggle_pause();
                        let _ = cmd_tx.send(WorkerCmd::TogglePause(paused)).await;
                        app.status_msg = if paused {
                            "Rotation PAUSED".to_string()
                        } else {
                            "Active (Transparent Proxy)".to_string()
                        };
                    }
                    KeyCode::Char('+') | KeyCode::Char('=') | KeyCode::Char(']') => {
                        app.increase_interval(30);
                        let _ = cmd_tx.send(WorkerCmd::SetInterval(app.rotation_interval_secs)).await;
                    }
                    KeyCode::Char('-') | KeyCode::Char('[') => {
                        app.decrease_interval(30);
                        let _ = cmd_tx.send(WorkerCmd::SetInterval(app.rotation_interval_secs)).await;
                    }
                    _ => {}
                }
            }
        }

        if last_tick.elapsed() >= tick_rate {
            last_tick = std::time::Instant::now();
        }
    }

    Ok(())
}
