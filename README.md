# Ghost Router

A system-wide transparent Tor proxy for Linux, featuring a terminal user interface (TUI) and automated kernel-level network routing.

## Overview

Ghost Router manages a dedicated Tor daemon process and automatically configures the host operating system's network stack to route outbound TCP traffic and DNS queries through the Tor network. It utilizes `iptables` NAT rules for transparent proxying, ensuring that all applications on the system route their traffic securely without requiring individual proxy configurations or application-level hooking (such as `LD_PRELOAD`).

## Key Features

*   **Kernel-Level Transparent Proxying:** Intercepts outbound TCP traffic at the network layer and redirects it to Tor's `TransPort`.
*   **DNS Leak Prevention:** Captures outbound DNS queries (UDP port 53) and redirects them to Tor's built-in `DNSPort`.
*   **Terminal User Interface (TUI):** A dashboard built with `ratatui` that monitors the Tor bootstrap process, logs routing history, and plots the geographical location of the active Tor exit node on an interactive map.
*   **Automated Identity Rotation:** Interacts with the Tor Control Protocol to request a new circuit identity automatically at configurable intervals, or manually via a hotkey.
*   **Dependency Management:** Automatically detects the host OS distribution (Debian, Arch, Fedora, etc.) and utilizes the native package manager to install required dependencies (`tor`, `iptables`) if they are missing.

## Architecture

Unlike tools like `proxychains` that intercept networking calls in user-space, Ghost Router alters the host routing table. 
*   **Performance:** Kernel-level NAT redirection minimizes context switching overhead.
*   **Compatibility:** Transparently routes statically compiled binaries (e.g., Go, Rust) and applications that implement their own networking stacks, which commonly bypass `LD_PRELOAD` tools.

## Prerequisites

*   Linux operating system.
*   Root privileges (required to modify `iptables` rules).
*   `cargo` (if building from source).

## Usage

Compile and run the application with root privileges:

```bash
cargo build --release
sudo ./target/release/ghost_router
```

### Keybindings

*   `r`: Force an immediate Tor identity rotation.
*   `q`: Safely terminate the application and flush all applied `iptables` rules, restoring standard network routing.

## License

MIT License
