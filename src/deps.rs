use anyhow::{anyhow, Result};
use colored::Colorize;
use std::io::{self, Write};
use std::path::Path;

/// Checks if a binary exists in common system directories or in PATH.
pub fn binary_exists(bin: &str) -> bool {
    let standard_dirs = [
        "/usr/sbin",
        "/sbin",
        "/usr/bin",
        "/bin",
        "/usr/local/sbin",
        "/usr/local/bin",
    ];

    for dir in &standard_dirs {
        if Path::new(dir).join(bin).exists() {
            return true;
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join(bin).exists() {
                return true;
            }
        }
    }

    if let Ok(output) = std::process::Command::new("sh")
        .args(["-c", &format!("command -v {} 2>/dev/null", bin)])
        .output()
    {
        if output.status.success() && !output.stdout.is_empty() {
            return true;
        }
    }

    false
}

/// Detects the OS distribution from /etc/os-release and returns the package install instructions.
fn get_install_command(missing_deps: &[&str]) -> Result<(String, Vec<String>)> {
    let os_release = std::fs::read_to_string("/etc/os-release").unwrap_or_default().to_lowercase();

    let mut packages: Vec<&str> = missing_deps
        .iter()
        .map(|d| match *d {
            "ip6tables" => "iptables",
            "fuser" => "psmisc",
            _ => *d,
        })
        .collect();
    packages.dedup();

    if os_release.contains("ubuntu") || os_release.contains("debian") || os_release.contains("linuxmint") || os_release.contains("pop") || os_release.contains("zorin") {
        let mut args = vec!["install".to_string(), "-y".to_string()];
        args.extend(packages.iter().map(|p| p.to_string()));
        Ok(("apt-get".to_string(), args))
    } else if os_release.contains("fedora") || os_release.contains("rhel") || os_release.contains("centos") || os_release.contains("rocky") || os_release.contains("alma") {
        let mut args = vec!["install".to_string(), "-y".to_string()];
        args.extend(packages.iter().map(|p| p.to_string()));
        Ok(("dnf".to_string(), args))
    } else if os_release.contains("arch") || os_release.contains("manjaro") || os_release.contains("endeavouros") || os_release.contains("garuda") {
        let mut args = vec!["-S".to_string(), "--noconfirm".to_string()];
        args.extend(packages.iter().map(|p| p.to_string()));
        Ok(("pacman".to_string(), args))
    } else if os_release.contains("opensuse") || os_release.contains("suse") {
        let mut args = vec!["install".to_string(), "-y".to_string()];
        args.extend(packages.iter().map(|p| p.to_string()));
        Ok(("zypper".to_string(), args))
    } else if os_release.contains("alpine") {
        let mut args = vec!["add".to_string()];
        args.extend(packages.iter().map(|p| p.to_string()));
        Ok(("apk".to_string(), args))
    } else if os_release.contains("void") {
        let mut args = vec!["-y".to_string()];
        args.extend(packages.iter().map(|p| p.to_string()));
        Ok(("xbps-install".to_string(), args))
    } else if os_release.contains("gentoo") {
        let mut args = vec!["-av".to_string()];
        args.extend(packages.iter().map(|p| p.to_string()));
        Ok(("emerge".to_string(), args))
    } else {
        Err(anyhow!("Unsupported Linux distribution. Please install {:?} manually.", packages))
    }
}

/// Verifies required dependencies (tor, iptables, ip6tables) exist on the host.
pub async fn check_and_install_dependencies() -> Result<()> {
    let mut missing_deps = Vec::new();

    if !binary_exists("tor") {
        missing_deps.push("tor");
    }
    if !binary_exists("iptables") {
        missing_deps.push("iptables");
    }
    if !binary_exists("ip6tables") {
        missing_deps.push("ip6tables");
    }

    if missing_deps.is_empty() {
        return Ok(());
    }

    println!(" {} Missing required dependencies: {}", "📦".yellow(), missing_deps.join(", ").red().bold());

    let (pm_cmd, pm_args) = match get_install_command(&missing_deps) {
        Ok(cmd) => cmd,
        Err(e) => return Err(e),
    };

    let full_cmd = format!("sudo {} {}", pm_cmd, pm_args.join(" "));
    println!(" {} To install them, run:\n    {}", "👉".cyan(), full_cmd.green().bold());

    // Prompt user before executing package manager
    print!("\n {} Would you like Ghost Router to run this installation command now? [y/N]: ", "❓".cyan());
    io::stdout().flush().ok();

    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_ok() && (input.trim().eq_ignore_ascii_case("y") || input.trim().eq_ignore_ascii_case("yes")) {
        println!(" {} Running package manager...", "⚙️".cyan());
        let mut cmd = tokio::process::Command::new(&pm_cmd);
        cmd.args(&pm_args);
        cmd.stdin(std::process::Stdio::inherit());
        cmd.stdout(std::process::Stdio::inherit());
        cmd.stderr(std::process::Stdio::inherit());

        let status = cmd.status().await?;
        if status.success() {
            println!(" {} Dependencies installed successfully!\n", "✓".green());
            return Ok(());
        }
    }

    Err(anyhow!("Missing dependencies. Please install them and restart Ghost Router:\n  {}", full_cmd))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_binary_exists() {
        assert!(binary_exists("sh"));
        assert!(!binary_exists("non_existent_binary_ghost_router_12345"));
    }
}
