use anyhow::{anyhow, Result};
use std::path::PathBuf;
use std::process::Command;

pub const GHOST_BYPASS_GROUP: &str = "ghost-bypass";

/// Checks if the ghost-bypass group exists and returns its GID.
pub fn get_bypass_group_gid() -> Option<u32> {
    if let Ok(output) = Command::new("getent").args(["group", GHOST_BYPASS_GROUP]).output() {
        if output.status.success() {
            if let Ok(s) = std::str::from_utf8(&output.stdout) {
                let parts: Vec<&str> = s.trim().split(':').collect();
                if parts.len() >= 3 {
                    if let Ok(gid) = parts[2].parse::<u32>() {
                        return Some(gid);
                    }
                }
            }
        }
    }
    None
}

/// Retrieves or creates the ghost-bypass group for split-tunneling.
/// If running via sudo, automatically enrolls SUDO_USER into the group.
pub fn get_or_create_bypass_group() -> Option<u32> {
    if let Some(gid) = get_bypass_group_gid() {
        return Some(gid);
    }

    // Attempt group creation (requires root)
    let _ = Command::new("groupadd").args(["-r", GHOST_BYPASS_GROUP]).output();
    if let Some(gid) = get_bypass_group_gid() {
        if let Ok(sudo_user) = std::env::var("SUDO_USER") {
            if !sudo_user.is_empty() && sudo_user != "root" {
                let _ = Command::new("usermod").args(["-aG", GHOST_BYPASS_GROUP, &sudo_user]).output();
            }
        }
        return Some(gid);
    }
    None
}

/// Reads custom bypass IP addresses and CIDR subnets from user and system configuration.
/// Checked paths:
/// 1. /etc/ghost_router/bypass.conf
/// 2. ~/.config/ghost_router/bypass.conf
pub fn load_custom_bypass_subnets() -> Vec<String> {
    let mut subnets = Vec::new();
    let mut paths = vec![PathBuf::from("/etc/ghost_router/bypass.conf")];

    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        if !sudo_user.is_empty() {
            paths.push(PathBuf::from(format!("/home/{}/.config/ghost_router/bypass.conf", sudo_user)));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        paths.push(PathBuf::from(format!("{}/.config/ghost_router/bypass.conf", home)));
    }

    for p in paths {
        if let Ok(content) = std::fs::read_to_string(&p) {
            for line in content.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    subnets.push(trimmed.to_string());
                }
            }
        }
    }
    subnets.sort();
    subnets.dedup();
    subnets
}

/// Executes an iptables or ip6tables command directly without spawning a subshell.
fn run_iptables_cmd(binary: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(binary)
        .args(args)
        .output()
        .map_err(|e| anyhow!("Failed to execute {} {:?}: {}", binary, args, e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(anyhow!("{} {:?} failed: {}", binary, args, stderr));
    }
    Ok(())
}

/// Deletes an iptables rule repeatedly until it no longer exists (handles duplicates from crashes).
fn delete_rule_until_gone(binary: &str, table: &str, chain: &str, rule: &[&str]) {
    loop {
        let mut full_args = vec!["-t", table, "-D", chain];
        full_args.extend_from_slice(rule);

        let status = Command::new(binary)
            .args(&full_args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();

        match status {
            Ok(s) if s.success() => continue,
            _ => break,
        }
    }
}

/// Configures transparent kernel-level routing through Tor with split-tunneling support.
/// All standard system TCP, DNS, and leak protection rules apply system-wide for anonymity,
/// while allowing explicit exemptions for:
/// 1. The Tor daemon itself (UID match, prevents loops)
/// 2. Split-tunneling bypass group ('ghost-bypass', for AI agents / apps requiring direct line)
/// 3. Local subnets and custom CIDRs in bypass.conf
pub async fn setup_transparent_proxy(tor_uid: u32) -> Result<()> {
    tokio::task::spawn_blocking(move || setup_transparent_proxy_sync(tor_uid)).await?
}

fn setup_transparent_proxy_sync(tor_uid: u32) -> Result<()> {
    // Verify root privileges
    let uid = unsafe { libc::getuid() };
    if uid != 0 {
        return Err(anyhow!(
            "Transparent proxy configuration requires root privileges. Please run with 'sudo'."
        ));
    }

    // Always clean up existing rules first to guarantee a clean slate
    teardown_sync();

    let uid_str = tor_uid.to_string();
    let bypass_gid_opt = get_or_create_bypass_group();

    // ── 1. Create custom chain in NAT table ───────────────────────────────────
    let _ = Command::new("iptables").args(["-t", "nat", "-N", "GHOST_ROUTER"]).output();
    let _ = Command::new("iptables").args(["-t", "nat", "-F", "GHOST_ROUTER"]).output();

    // ── 2. Exclude Loopback & Non-Routable / Local IP Subnets ──────────────────
    let bypass_subnets = [
        "127.0.0.0/8",     // Loopback
        "10.0.0.0/8",      // Private Class A
        "172.16.0.0/12",    // Private Class B
        "192.168.0.0/16",   // Private Class C
        "169.254.0.0/16",   // Link-Local (DHCP / APIPA)
        "100.64.0.0/10",    // Carrier-Grade NAT (CGNAT, Tailscale, VPNs)
        "224.0.0.0/4",      // Multicast
        "240.0.0.0/4",      // Reserved
    ];

    for subnet in &bypass_subnets {
        run_iptables_cmd("iptables", &["-t", "nat", "-A", "GHOST_ROUTER", "-d", subnet, "-j", "RETURN"])?;
    }

    // Also exclude any custom bypass subnets/IPs specified by the user in bypass.conf
    let custom_subnets = load_custom_bypass_subnets();
    for custom in &custom_subnets {
        let _ = run_iptables_cmd("iptables", &["-t", "nat", "-A", "GHOST_ROUTER", "-d", custom, "-j", "RETURN"]);
    }

    // ── 3. Redirect Outbound TCP to Tor's TransPort (9040) ────────────────────
    run_iptables_cmd("iptables", &[
        "-t", "nat", "-A", "GHOST_ROUTER", "-p", "tcp", "--syn", "-j", "REDIRECT", "--to-ports", "9040"
    ])?;

    // ── 4. NAT OUTPUT Rules: Route Entire PC Traffic Except Tor & Bypass ──────
    // Tor daemon itself must bypass redirection to reach directory servers & relays
    run_iptables_cmd("iptables", &[
        "-t", "nat", "-A", "OUTPUT", "-m", "owner", "--uid-owner", &uid_str, "-j", "RETURN"
    ])?;

    // Split-tunneling bypass group (processes launched with 'ghost-bypass' group bypass Tor)
    if let Some(gid) = bypass_gid_opt {
        let gid_str = gid.to_string();
        run_iptables_cmd("iptables", &[
            "-t", "nat", "-A", "OUTPUT", "-m", "owner", "--gid-owner", &gid_str, "-j", "RETURN"
        ])?;
    }

    // All other system TCP traffic (UID 0 and normal users) jumps to GHOST_ROUTER
    run_iptables_cmd("iptables", &[
        "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "-j", "GHOST_ROUTER"
    ])?;
    let _ = run_iptables_cmd("iptables", &[
        "-t", "nat", "-A", "PREROUTING", "-p", "tcp", "-j", "GHOST_ROUTER"
    ]);

    // DNS Redirection: Redirect outbound UDP 53 to Tor's DNSPort (5354)
    run_iptables_cmd("iptables", &[
        "-t", "nat", "-A", "OUTPUT", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "5354"
    ])?;
    let _ = run_iptables_cmd("iptables", &[
        "-t", "nat", "-A", "PREROUTING", "-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "5354"
    ]);

    // ── 5. Leak Protection & MTU Clamping (Filter Table) ──────────────────────
    let _ = Command::new("iptables").args(["-t", "filter", "-N", "GHOST_LEAK_GUARD"]).output();
    let _ = Command::new("iptables").args(["-t", "filter", "-F", "GHOST_LEAK_GUARD"]).output();

    // Allow established and related connections so ongoing TCP streams and ACKs don't get severed
    let _ = run_iptables_cmd("iptables", &[
        "-t", "filter", "-A", "GHOST_LEAK_GUARD", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"
    ]);
    let _ = run_iptables_cmd("iptables", &[
        "-t", "filter", "-A", "GHOST_LEAK_GUARD", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"
    ]);

    // Tor daemon itself is allowed outbound
    run_iptables_cmd("iptables", &[
        "-t", "filter", "-A", "GHOST_LEAK_GUARD", "-m", "owner", "--uid-owner", &uid_str, "-j", "ACCEPT"
    ])?;

    // Split-tunneling bypass group is allowed outbound directly
    if let Some(gid) = bypass_gid_opt {
        let gid_str = gid.to_string();
        run_iptables_cmd("iptables", &[
            "-t", "filter", "-A", "GHOST_LEAK_GUARD", "-m", "owner", "--gid-owner", &gid_str, "-j", "ACCEPT"
        ])?;
    }

    // Allow custom bypass subnets in filter
    for custom in &custom_subnets {
        let _ = run_iptables_cmd("iptables", &["-t", "filter", "-A", "GHOST_LEAK_GUARD", "-d", custom, "-j", "ACCEPT"]);
    }

    // Allow loopback interface communication
    run_iptables_cmd("iptables", &[
        "-t", "filter", "-A", "GHOST_LEAK_GUARD", "-o", "lo", "-j", "ACCEPT"
    ])?;

    // Allow DHCP queries (essential for keeping Wi-Fi/Ethernet IP leases valid)
    run_iptables_cmd("iptables", &[
        "-t", "filter", "-A", "GHOST_LEAK_GUARD", "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT"
    ])?;

    // Allow local subnet communication (LAN, local printers, local AI servers)
    for subnet in &bypass_subnets {
        let _ = run_iptables_cmd("iptables", &["-t", "filter", "-A", "GHOST_LEAK_GUARD", "-d", subnet, "-j", "ACCEPT"]);
    }

    // Allow DNS queries to reach Tor's DNSPort (5354) on loopback
    run_iptables_cmd("iptables", &[
        "-t", "filter", "-A", "GHOST_LEAK_GUARD", "-d", "127.0.0.1", "-p", "udp", "--dport", "5354", "-j", "ACCEPT"
    ])?;

    // Block non-DNS UDP (prevents QUIC/HTTP3, WebRTC, and unrouted UDP from leaking outside Tor)
    run_iptables_cmd("iptables", &[
        "-t", "filter", "-A", "GHOST_LEAK_GUARD", "-p", "udp", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"
    ])?;

    // Block ICMP (prevents ping from exposing real public IP & routes)
    run_iptables_cmd("iptables", &[
        "-t", "filter", "-A", "GHOST_LEAK_GUARD", "-p", "icmp", "-j", "REJECT", "--reject-with", "icmp-net-unreachable"
    ])?;

    // TCP MSS Clamping in mangle table to prevent MTU packet drop stalls on transparent proxy
    let _ = run_iptables_cmd("iptables", &[
        "-t", "mangle", "-A", "POSTROUTING", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"
    ]);

    // Airtight Tor Killswitch: Reject any remaining unredirected traffic attempting to exit to external networks
    run_iptables_cmd("iptables", &[
        "-t", "filter", "-A", "GHOST_LEAK_GUARD", "-j", "REJECT", "--reject-with", "icmp-port-unreachable"
    ])?;

    // Attach leak guard to OUTPUT chain
    run_iptables_cmd("iptables", &[
        "-t", "filter", "-I", "OUTPUT", "-j", "GHOST_LEAK_GUARD"
    ])?;

    // ── 6. IPv6 Leak Protection ──────────────────────────────────────────────
    let _ = Command::new("ip6tables").args(["-t", "filter", "-N", "GHOST_ROUTER_V6"]).output();
    let _ = Command::new("ip6tables").args(["-t", "filter", "-F", "GHOST_ROUTER_V6"]).output();
    run_iptables_cmd("ip6tables", &["-t", "filter", "-A", "GHOST_ROUTER_V6", "-o", "lo", "-j", "ACCEPT"])?;
    run_iptables_cmd("ip6tables", &["-t", "filter", "-A", "GHOST_ROUTER_V6", "-d", "::1", "-j", "ACCEPT"])?;
    run_iptables_cmd("ip6tables", &[
        "-t", "filter", "-A", "GHOST_ROUTER_V6", "-j", "REJECT", "--reject-with", "icmp6-port-unreachable"
    ])?;
    run_iptables_cmd("ip6tables", &["-t", "filter", "-I", "OUTPUT", "-j", "GHOST_ROUTER_V6"])?;

    Ok(())
}

/// Synchronous teardown used by drop guards, signal traps, and panic handlers.
/// Completely cleans up all applied iptables and ip6tables rules.
pub fn teardown_sync() {
    // ── 1. Clean up IPv4 Filter Leak Guard ────────────────────────────────────
    delete_rule_until_gone("iptables", "filter", "OUTPUT", &["-j", "GHOST_LEAK_GUARD"]);
    let _ = Command::new("iptables").args(["-t", "filter", "-F", "GHOST_LEAK_GUARD"]).output();
    let _ = Command::new("iptables").args(["-t", "filter", "-X", "GHOST_LEAK_GUARD"]).output();

    // Clean up legacy filter rules if any were left by earlier versions
    delete_rule_until_gone(
        "iptables",
        "filter",
        "OUTPUT",
        &["-p", "udp", "-m", "owner", "!", "--uid-owner", "0", "--dport", "!", "53", "-j", "REJECT"],
    );

    // ── 2. Clean up IPv4 NAT Table ────────────────────────────────────────────
    delete_rule_until_gone("iptables", "nat", "OUTPUT", &["-p", "tcp", "-j", "GHOST_ROUTER"]);
    delete_rule_until_gone(
        "iptables",
        "nat",
        "OUTPUT",
        &["-p", "tcp", "-m", "owner", "!", "--uid-owner", "0", "-j", "GHOST_ROUTER"],
    );
    delete_rule_until_gone("iptables", "nat", "PREROUTING", &["-p", "tcp", "-j", "GHOST_ROUTER"]);

    delete_rule_until_gone("iptables", "nat", "OUTPUT", &["-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "5354"]);
    delete_rule_until_gone("iptables", "nat", "OUTPUT", &["-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "5353"]);
    delete_rule_until_gone("iptables", "nat", "PREROUTING", &["-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "5354"]);
    delete_rule_until_gone("iptables", "nat", "PREROUTING", &["-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", "5353"]);

    // Clean up any Tor UID exemptions in NAT OUTPUT
    for uid in [0, 43, 129, 65534] {
        let u = uid.to_string();
        delete_rule_until_gone("iptables", "nat", "OUTPUT", &["-m", "owner", "--uid-owner", &u, "-j", "RETURN"]);
    }

    // Clean up any ghost-bypass GID exemptions
    if let Some(gid) = get_bypass_group_gid() {
        let g = gid.to_string();
        delete_rule_until_gone("iptables", "nat", "OUTPUT", &["-m", "owner", "--gid-owner", &g, "-j", "RETURN"]);
    }

    let _ = Command::new("iptables").args(["-t", "nat", "-F", "GHOST_ROUTER"]).output();
    let _ = Command::new("iptables").args(["-t", "nat", "-X", "GHOST_ROUTER"]).output();

    // ── 3. Clean up IPv6 Filter Rules ─────────────────────────────────────────
    delete_rule_until_gone("ip6tables", "filter", "OUTPUT", &["-j", "GHOST_ROUTER_V6"]);
    let _ = Command::new("ip6tables").args(["-t", "filter", "-F", "GHOST_ROUTER_V6"]).output();
    let _ = Command::new("ip6tables").args(["-t", "filter", "-X", "GHOST_ROUTER_V6"]).output();

    // ── 4. Clean up IPv4 Mangle Table ─────────────────────────────────────────
    delete_rule_until_gone(
        "iptables",
        "mangle",
        "POSTROUTING",
        &["-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
    );
}

pub async fn teardown_transparent_proxy() {
    tokio::task::spawn_blocking(teardown_sync).await.ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bypass_subnets_parser() {
        let subnets = load_custom_bypass_subnets();
        // Should return a sorted deduplicated list without crashing
        assert!(subnets.iter().all(|s| !s.is_empty()));
    }
}
