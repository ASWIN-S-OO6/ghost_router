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
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::time::sleep;

mod deps;
mod proxy;
mod tor;
mod tui;

use tor::{TorCtrl, TorDaemon};
use tui::{AppState, Hop};

const SOCKS5_PROXY: &str = "socks5://127.0.0.1:9050";
const ROTATION_SECS: u64 = 3;

#[derive(Deserialize)]
struct IpApiRes {
    lat: f64,
    lon: f64,
}

async fn fetch_exit_info() -> (String, f64, f64) {
    let proxy = match reqwest::Proxy::all(SOCKS5_PROXY) {
        Ok(p) => p,
        Err(_) => return ("Proxy error".to_string(), 0.0, 0.0),
    };
    let client = match reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(8))
        .connection_verbose(false)
        .build()
    {
        Ok(c) => c,
        Err(_) => return ("Client error".to_string(), 0.0, 0.0),
    };

    let Ok(resp) = client
        .get("http://ip-api.com/json/")
        .header("Connection", "close")
        .send()
        .await
    else {
        return ("Unreachable".to_string(), 0.0, 0.0);
    };

    let Ok(text) = resp.text().await else {
        return ("Unreachable".to_string(), 0.0, 0.0);
    };

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
        if let Some(ip) = val.get("query").and_then(|v| v.as_str()) {
            let lat = val.get("lat").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let lon = val.get("lon").and_then(|v| v.as_f64()).unwrap_or(0.0);
            return (ip.to_string(), lat, lon);
        }
    }

    ("Unreachable".to_string(), 0.0, 0.0)
}

#[tokio::main]
async fn main() -> Result<()> {
    // ── Check Dependencies ───────────────────────────────────────────────────
    deps::check_and_install_dependencies().await?;

    // ── Check Root & Auto-Elevate ────────────────────────────────────────────
    let uid_output = tokio::process::Command::new("id")
        .arg("-u")
        .output()
        .await
        .map_err(|e| anyhow!("Failed to check user ID: {}", e))?;
    let uid_str = String::from_utf8_lossy(&uid_output.stdout);
    let uid = uid_str.trim().parse::<u32>().unwrap_or(999);

    if uid != 0 {
        println!("Elevating to root (sudo) to route entire PC through Tor...");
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

    // ── Transparent Proxy Setup ──────────────────────────────────────────────
    proxy::setup_transparent_proxy().await?;

    let running = Arc::new(AtomicBool::new(true));
    let stop = running.clone();

    // ── TUI Setup ────────────────────────────────────────────────────────────
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = AppState::new(ROTATION_SECS);

    let res = run_app(&mut terminal, &mut app, stop).await;

    // ── Teardown ─────────────────────────────────────────────────────────────
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    proxy::teardown_transparent_proxy().await;

    if let Err(err) = res {
        println!("Error: {}", err);
    }

    Ok(())
}

async fn run_app(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut AppState,
    running: Arc<AtomicBool>,
) -> Result<()> {
    app.status_msg = "Starting Tor daemon...".to_string();
    terminal.draw(|f| tui::draw_ui(f, app))?;

    let tor_daemon = TorDaemon::start().await?;

    app.status_msg = "Bootstrapping Tor...".to_string();
    
    // Wait for bootstrap with UI updates
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let pct = tor_daemon.bootstrap_pct().await;
        if pct >= 100 {
            break;
        }
        
        app.status_msg = format!("Bootstrapping Tor ({}%)...", pct);
        
        if tokio::time::Instant::now() >= deadline {
            app.status_msg = "Bootstrap timed out, continuing...".to_string();
            break;
        }
        
        // Handle events during bootstrap
        if crossterm::event::poll(Duration::from_millis(500))? {
            if let Event::Key(key) = event::read()? {
                if key.code == KeyCode::Char('q') {
                    return Ok(());
                }
            }
        }
        terminal.draw(|f| tui::draw_ui(f, app))?;
    }

    app.status_msg = "Connecting to Control Port...".to_string();
    terminal.draw(|f| tui::draw_ui(f, app))?;
    sleep(Duration::from_secs(1)).await;

    let mut ctrl = TorCtrl::connect().await?;
    ctrl.authenticate().await?;

    app.status_msg = "Fetching initial IP...".to_string();
    terminal.draw(|f| tui::draw_ui(f, app))?;
    
    let (ip, lat, lon) = fetch_exit_info().await;
    let cc = ctrl.ip_country(&ip).await;
    let flag = tor::country_flag(&cc);
    let relay = ctrl.exit_relay().await;
    
    app.history.push(Hop {
        time: Local::now().format("%H:%M:%S").to_string(),
        exit_ip: ip,
        country_code: cc,
        country_flag: flag,
        relay_info: relay,
        lat,
        lon,
    });
    
    if let Some(i) = app.history.len().checked_sub(1) {
        app.table_state.select(Some(i));
    }

    app.status_msg = "Active (Transparent Proxy)".to_string();

    let tick_rate = Duration::from_millis(250);
    let mut last_tick = std::time::Instant::now();

    while running.load(Ordering::SeqCst) {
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
                        // Force rotate
                        app.status_msg = "Rotating IP (Forced)...".to_string();
                        ctrl.new_identity().await?;
                        sleep(Duration::from_secs(3)).await; // wait for circuit
                        let (ip, lat, lon) = fetch_exit_info().await;
                        let cc = ctrl.ip_country(&ip).await;
                        let flag = tor::country_flag(&cc);
                        let relay = ctrl.exit_relay().await;
                        
                        app.history.push(Hop {
                            time: Local::now().format("%H:%M:%S").to_string(),
                            exit_ip: ip,
                            country_code: cc,
                            country_flag: flag,
                            relay_info: relay,
                            lat,
                            lon,
                        });
                        
                        if let Some(i) = app.history.len().checked_sub(1) {
                            app.table_state.select(Some(i));
                        }
                        
                        app.status_msg = "Active (Transparent Proxy)".to_string();
                        app.next_rotation = std::time::Instant::now() + Duration::from_secs(app.rotation_interval_secs);
                    }
                    _ => {}
                }
            }
        }

        if last_tick.elapsed() >= tick_rate {
            last_tick = std::time::Instant::now();
        }

        // Auto rotate
        if std::time::Instant::now() >= app.next_rotation {
            app.status_msg = "Rotating IP (Auto)...".to_string();
            terminal.draw(|f| tui::draw_ui(f, app))?;
            
            if ctrl.new_identity().await.is_ok() {
                sleep(Duration::from_secs(3)).await;
                let (ip, lat, lon) = fetch_exit_info().await;
                let cc = ctrl.ip_country(&ip).await;
                let flag = tor::country_flag(&cc);
                let relay = ctrl.exit_relay().await;
                
                app.history.push(Hop {
                    time: Local::now().format("%H:%M:%S").to_string(),
                    exit_ip: ip,
                    country_code: cc,
                    country_flag: flag,
                    relay_info: relay,
                    lat,
                    lon,
                });
                
                if let Some(i) = app.history.len().checked_sub(1) {
                    app.table_state.select(Some(i));
                }
            }
            
            app.status_msg = "Active (Transparent Proxy)".to_string();
            app.next_rotation = std::time::Instant::now() + Duration::from_secs(app.rotation_interval_secs);
        }
    }

    Ok(())
}
