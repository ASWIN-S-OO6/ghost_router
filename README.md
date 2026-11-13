# Ghost Router

A system-wide transparent Tor proxy for Linux, featuring a terminal user interface (TUI), automated kernel-level network routing, and AI-agent stream optimization.

## Overview

Ghost Router manages a dedicated Tor daemon process and automatically configures the host operating system's network stack to route outbound TCP traffic and DNS queries through the Tor network. It utilizes `iptables` NAT rules and packet filtering for transparent proxying, ensuring that all applications on the system route their traffic securely without requiring individual proxy configurations or application-level hooking (such as `LD_PRELOAD`).

## Key Features

*   **Kernel-Level Transparent Proxying:** Intercepts outbound TCP traffic at the network layer and redirects it to Tor's `TransPort` (`127.0.0.1:9040`).
*   **DNS Leak Prevention:** Captures outbound DNS queries (UDP port 53) and redirects them to Tor's built-in `DNSPort` (`127.0.0.1:5354`).
*   **AI Agent & Streaming Optimization:**
    *   **Optimistic Data:** Shaves off 1 full RTT latency per connection by initiating data alongside the Tor stream open cell.
    *   **Stable Circuit Management:** `MaxCircuitDirtiness` tuned to 10 minutes (600s) instead of destructive sub-minute circuit tearing, keeping long-lived LLM token streams (OpenAI, Gemini, Claude, local models) smooth and uninterrupted.
    *   **Adaptive Relay Selection:** Dynamic circuit build latency estimation (`LearnCircuitBuildTimeout 1`) discards slow or congested Tor nodes automatically.
    *   **TCP MSS Clamping:** Enforces `--clamp-mss-to-pmtu` to prevent MTU packet drop blackholes and connection hangs.
    *   **Built-in DNS Caching & Keepalive:** Eliminates redundant DNS lookups and keeps idle connections warm.
*   **Split-Tunneling & Selective Bypass:**
    *   **Bypass Subcommand:** Run specific applications or AI agents directly outside Tor (`ghost_router bypass <cmd>`), giving full speed and avoiding Cloudflare/CAPTCHA blocks while 100% of the rest of the OS remains anonymous.
    *   **Group Exemption:** Processes running with the `ghost-bypass` group bypass Tor transparent proxying automatically.
    *   **Custom IP/CIDR Whitelist:** Exclude specific local or remote subnets via `/etc/ghost_router/bypass.conf` or `~/.config/ghost_router/bypass.conf`.
*   **Interactive Terminal User Interface (TUI):** A dashboard built with `ratatui` that monitors the Tor bootstrap process, logs routing history, plots the geographical location of the active Tor exit node on an interactive map, and displays live countdowns.
*   **Configurable & Pausable Rotation:**
    *   Pause/resume auto-rotation with `p` / `Space` to maintain an active, high-performing circuit during sensitive tasks.
    *   Adjust rotation frequency on the fly with `+` and `-`.
    *   Force instant circuit rebuild with `r`.
*   **Dependency Management:** Automatically detects the host OS distribution (Debian, Arch, EndeavourOS, Fedora, etc.) and installs required dependencies (`tor`, `iptables`) if missing.

## Architecture

Unlike tools like `proxychains` that intercept networking calls in user-space, Ghost Router alters the host routing table. 
*   **Performance:** Kernel-level NAT redirection minimizes context switching overhead.
*   **Compatibility:** Transparently routes statically compiled binaries (e.g., Go, Rust) and applications that implement their own networking stacks, which commonly bypass `LD_PRELOAD` tools.

## Prerequisites

*   Linux operating system.
*   Root privileges (required to modify `iptables` rules).
*   `cargo` (if building from source).

## Usage

### 1. Start Transparent Proxy (System-Wide)

Compile and run the application:

```bash
cargo build --release
sudo ./target/release/ghost_router
```

Or set a custom initial rotation interval (in seconds):

```bash
sudo ./target/release/ghost_router --interval 600
```

### 2. Split-Tunneling (Bypass Tor for Specific Apps)

If a specific cloud AI agent or web service enforces strict Cloudflare/anti-Tor exit node blocks, run it with the `bypass` command:

```bash
ghost_router bypass agy
# or
ghost_router bypass curl https://ifconfig.me
```

The rest of your operating system remains completely routed and encrypted through Tor!

Alternatively, add any custom IP addresses or CIDR subnets to `~/.config/ghost_router/bypass.conf` or `/etc/ghost_router/bypass.conf`:
```text
# Local AI servers or direct endpoints
192.168.1.50
10.0.0.0/8
```

### Keybindings (TUI)

*   `q`: Safely terminate the application and flush all applied `iptables` rules, restoring standard network routing.
*   `r`: Force an immediate Tor identity rotation (`SIGNAL NEWNYM`).
*   `p` or `Space`: Pause / Resume automated IP rotation (ideal for keeping a fast circuit during code generation).
*   `+` or `]`: Increase rotation interval by 30 seconds.
*   `-` or `[`: Decrease rotation interval by 30 seconds (minimum 30s).
*   `Up` / `Down`: Scroll through the hop history table.

## License

MIT License
