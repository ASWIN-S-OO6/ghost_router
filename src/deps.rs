use anyhow::{anyhow, Result};
use colored::Colorize;
use std::process::Command;

/// Checks if a command exists in the system PATH.
fn command_exists(cmd: &str) -> bool {
    Command::new("which")
        .arg(cmd)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Detects the OS distribution from /etc/os-release and returns the package manager install command.
fn get_install_command() -> Result<(&'static str, Vec<&'static str>)> {
    let os_release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let os_release = os_release.to_lowercase();

    if os_release.contains("ubuntu") || os_release.contains("debian") || os_release.contains("linuxmint") || os_release.contains("pop") {
        Ok(("apt-get", vec!["install", "-y"]))
    } else if os_release.contains("fedora") || os_release.contains("rhel") || os_release.contains("centos") || os_release.contains("rocky") || os_release.contains("alma") {
        Ok(("dnf", vec!["install", "-y"]))
    } else if os_release.contains("arch") || os_release.contains("manjaro") || os_release.contains("endeavouros") || os_release.contains("garuda") {
        Ok(("pacman", vec!["-S", "--noconfirm"]))
    } else if os_release.contains("opensuse") || os_release.contains("suse") {
        Ok(("zypper", vec!["install", "-y"]))
    } else if os_release.contains("alpine") {
        Ok(("apk", vec!["add"]))
    } else if os_release.contains("void") {
        Ok(("xbps-install", vec!["-y"]))
    } else if os_release.contains("gentoo") {
        Ok(("emerge", vec!["-av"]))
    } else {
        Err(anyhow!("Unsupported Linux distribution. Please install dependencies manually."))
    }
}

/// Checks and installs required dependencies (tor, iptables)
pub async fn check_and_install_dependencies() -> Result<()> {
    let mut missing_deps = Vec::new();

    if !command_exists("tor") {
        missing_deps.push("tor");
    }
    if !command_exists("iptables") {
        missing_deps.push("iptables");
    }
    
    // Most distributions bundle ip6tables with iptables, or it's a symlink.
    // Let's just check iptables for the package installation.

    if missing_deps.is_empty() {
        return Ok(());
    }

    println!(" {} Missing dependencies: {}", "📦".yellow(), missing_deps.join(", ").red().bold());
    println!(" {} Attempting automatic installation...", "⚙️".cyan());

    let (pm_cmd, pm_args) = get_install_command()?;

    let mut cmd = tokio::process::Command::new(pm_cmd);
    for arg in pm_args {
        cmd.arg(arg);
    }
    
    for dep in missing_deps {
        // Arch uses `iptables-nft` or `iptables` package, `tor` is `tor`
        cmd.arg(dep);
    }

    cmd.stdin(std::process::Stdio::inherit());
    cmd.stdout(std::process::Stdio::inherit());
    cmd.stderr(std::process::Stdio::inherit());

    let status = cmd.status().await?;

    if status.success() {
        println!(" {} Dependencies installed successfully!", "✓".green());
        Ok(())
    } else {
        Err(anyhow!("Failed to install dependencies. Please install them manually."))
    }
}
