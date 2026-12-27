# Changelog

All notable releases of **Nezia Helper** are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/).

## [1.1.1] - 2026-12-27

### Changed

- **Port `443` + Auto Port-Aligned CPS `I1` Support (Nezia `v1.10.0` Parity):**
  - Allowed `UDP 443` alongside `1024–65535` in `sshops.BuildRemoteCommand` (`--port 443`) and the desktop UI (`f-awg-port`).
  - Changed the default CPS `I1` selector (`f-awg-i1`) to `auto` (`UDP 443` → RFC 9000 1200–1248 B QUIC Initial; random `30000–60000` → DTLS 1.2), avoiding non-443 QUIC DPI anomalies out of the box.

## [1.1.0] - 2026-12-26

### Added

- **Full Post-Probe Installation Matrix (Matching Nezia WebUI):**
  - Replaced the hidden `<details>` Nezia Lite checkbox with an explicit, probe-filtered installation matrix offering **Full Server (Panel + VPN)** vs **Agent-Only** (connect to an external Control Plane with URL & `NEZIA_AGENT_TOKEN`), plain-language server role cards (`Standalone`, `Foreign Exit`, `Smart Entry`, `L4 Bridge / Relay` with clear RU↔NL setup guidance), and available VPN modes (`Nezia Lite Docker Safe-Merge`, `Host AWG Safe-Merge`, `Userspace amneziawg-go` with zero reboot, and `Native Kernel DKMS`).
  - Added turnkey AmneziaWG 3.1+ controls for fresh servers: conflict-free random UDP port (`30000–60000`) with a `🎲` reroll button, RFC CPS `I1` preset selector (`QUIC v1`, `DTLS 1.2`, `DNS`, `STUN`, `None`), and baseline D-47 host hardening toggle.
- **Docker vs Host VPN Separation & Kernel Headers Detection:**
  - `Probe` now splits `detected_docker_vpns` (`CTRS`) and `detected_host_vpns` (`HAWG`), checks `kernel_headers_available` + `candidate_kernel`, recommends `userspace` automatically when headers for the running kernel are missing, and requires explicit user confirmation before upgrading the kernel and rebooting for DKMS.
- **Explicit Safe-Merge / Nezia Lite Day-1 Guidance & Admin `vpn://` Copy:**
  - Step 3 (*Ready*) now displays a clear numbered VPN-first notice for `Nezia Lite` / `Host Safe-Merge`, clean completion screens for `Agent-Only` and kernel-upgrade reboot flows, and a 1-click **Copy Admin `vpn://` Key** button when fresh AWG 3.1+ is provisioned.

### Changed

- **Zero GitHub Client Links:** replaced all remaining `github.com` VPN client links in `index.html` with verified App Store, Google Play, and official Amnezia mirror (`storage.googleapis.com/amnezia/amnezia.org`) links.

## [1.0.3] - 2026-12-26

### Fixed

- **Custom Loopback Port Detection (`/etc/nezia/serve.env`) & Re-Bootstrap Tunnel:** `Probe` now inspects `NEZIA_LOOPBACK_ADDR` in `/etc/nezia/serve.env` before falling back to `systemctl cat nezia` and `8443`, and `runInstallJob` forwards the detected panel port instead of hardcoding `8443`.
- **Non-Root Legacy AWG False Positive:** `Probe` now checks `[ -r "$f" ]` before grepping `/etc/amnezia/amneziawg/*.conf` (and also detects `/etc/wireguard/*.conf`), preventing non-root SSH users from seeing a false legacy AWG `< 3.1` warning.
- **Persistent SSH Keepalive on Local Tunnel:** `StartTunnel` now sends `keepalive@openssh.com` probes every `25s` so idle Day-1 setup browser sessions are not dropped by NAT/ISP timeouts.
- **Update Stage Detection & Throttled Link Timeout:** `DetectUpdateStage` now recognizes `Upgraded /usr/local/bin/nezia...`, and `runUpdateJob` timeout is increased from `5m` to `8m` to match Nezia `v1.6.2` OTA downloads on slow links.
- **SSE Disconnect Handling & Retry UX:** added `EventSource.onerror` recovery, reset `btn-open-public` visibility between handoffs, clarified fresh-VDS install duration (`1–3 min`), and surfaced a clear prompt to re-enter wiped credentials when returning from a failed run.

## [1.0.2] - 2026-12-25

### Added

- **Live Install/Update Status Bar & Open Server Console:** added an animated progress shimmer, live current-command status pill with elapsed `MM:SS` timer, open-by-default compact server output log with line counter, curl/package-install stage detection, and a one-click **← Back to server settings** recovery button on failure.

## [1.0.1] - 2026-12-25

### Fixed

- **Minimal VDS SSH Bootstrap (Missing `curl`):** replaced `curl ... | [sudo] bash` in `BuildRemoteCommand` with a POSIX `set -eu` bootstrap script that automatically installs `curl` + `ca-certificates` (`apt-get`/`dnf`/`apk`, with `sudo env DEBIAN_FRONTEND=noninteractive` when `UseSudo=true`), downloads `install.sh` into a temporary file via `mktemp`, and runs it fail-fast so missing `curl` can no longer exit silently with status `0`.

## [1.0.0] - 2026-12-20

### Added

- Minimalist RU/EN Light/Dark portable desktop companion UI (`Obsidian & Gold`) for **Nezia** under `AGPL-3.0-only`.
- Read-only TOFU SSH Probe capturing SHA-256 host key fingerprint, OS, kernel, RAM, Docker, existing AmneziaVPN/AWG/Xray containers, legacy AWG `< 3.1` DPI risks, and already installed Nezia instances.
- One-click **Install Nezia** (Standalone or `Nezia Lite Safe-Merge`), **Open Panel (SSH Tunnel)**, and verified **Update Nezia** (`nezia update`) flows with RAM-only credential wiping.
- Portable Windows GUI executable (`-H=windowsgui`, embedded 256px gold shield icon, `asInvoker` no-UAC manifest, idle auto-shutdown) plus macOS & Linux static builds with Cosign `.bundle`, Syft SPDX SBOM, and GitHub SLSA Build Provenance attestations.
