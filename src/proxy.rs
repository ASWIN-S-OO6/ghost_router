use anyhow::{anyhow, Result};
use colored::Colorize;

pub async fn setup_transparent_proxy() -> Result<()> {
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
        "iptables -t nat -N GHOST_ROUTER 2>/dev/null; true",
        "iptables -t nat -F GHOST_ROUTER",
        "iptables -t nat -A GHOST_ROUTER -d 127.0.0.0/8 -j RETURN",
        "iptables -t nat -A GHOST_ROUTER -d 10.0.0.0/8 -j RETURN",
        "iptables -t nat -A GHOST_ROUTER -d 172.16.0.0/12 -j RETURN",
        "iptables -t nat -A GHOST_ROUTER -d 192.168.0.0/16 -j RETURN",
        "iptables -t nat -A GHOST_ROUTER -d 224.0.0.0/4 -j RETURN",
        // Prevent routing loops: exclude all root (UID 0) traffic from redirection,
        // since Tor itself runs as root.
        "iptables -t nat -A GHOST_ROUTER -p tcp --syn -j REDIRECT --to-ports 9040",
        "iptables -t nat -A OUTPUT    -p tcp -m owner ! --uid-owner 0 -j GHOST_ROUTER",
        "iptables -t nat -A PREROUTING -p tcp -j GHOST_ROUTER",
        "iptables -t nat -A OUTPUT    -p udp --dport 53 -j REDIRECT --to-ports 5353",
        "iptables -t nat -A PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 5353",

        // UDP Leak Protection: Drop all other UDP traffic (like QUIC/HTTP3) for non-root users,
        // forcing browsers to fallback to TCP, which gets securely routed through Tor.
        "iptables -t filter -A OUTPUT -p udp -m owner ! --uid-owner 0 --dport ! 53 -j REJECT",

        // IPv6 Leak Protection: Block all IPv6 outbound/prerouting to force IPv4 fallback.
        // This stops browsers from bypassing Tor via IPv6.
        "ip6tables -t filter -N GHOST_ROUTER_V6 2>/dev/null; true",
        "ip6tables -t filter -F GHOST_ROUTER_V6",
        "ip6tables -t filter -A GHOST_ROUTER_V6 -d ::1 -j RETURN",
        "ip6tables -t filter -A GHOST_ROUTER_V6 -j REJECT --reject-with icmp6-port-unreachable",
        "ip6tables -t filter -I OUTPUT -j GHOST_ROUTER_V6",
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

pub async fn teardown_transparent_proxy() {
    let cmds = [
        // Remove IPv4 rules
        "iptables -t nat -D OUTPUT     -p tcp -m owner ! --uid-owner 0 -j GHOST_ROUTER 2>/dev/null; true",
        "iptables -t nat -D PREROUTING -p tcp -j GHOST_ROUTER 2>/dev/null; true",
        "iptables -t nat -D OUTPUT     -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; true",
        "iptables -t nat -D PREROUTING -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null; true",
        "iptables -t filter -D OUTPUT  -p udp -m owner ! --uid-owner 0 --dport ! 53 -j REJECT 2>/dev/null; true",
        "iptables -t nat -F GHOST_ROUTER 2>/dev/null; true",
        "iptables -t nat -X GHOST_ROUTER 2>/dev/null; true",

        // Remove IPv6 rules
        "ip6tables -t filter -D OUTPUT -j GHOST_ROUTER_V6 2>/dev/null; true",
        "ip6tables -t filter -F GHOST_ROUTER_V6 2>/dev/null; true",
        "ip6tables -t filter -X GHOST_ROUTER_V6 2>/dev/null; true",
    ];
    for cmd in &cmds {
        let _ = tokio::process::Command::new("bash")
            .args(["-c", cmd])
            .output()
            .await;
    }
}
