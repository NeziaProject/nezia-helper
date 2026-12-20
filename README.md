# Nezia Helper

**English** · [Русский](README.ru.md)

[![Release](https://img.shields.io/github/v/release/NeziaProject/nezia-helper?style=flat-square&color=d99b00&label=release)](https://github.com/NeziaProject/nezia-helper/releases)
[![CI Status](https://img.shields.io/github/actions/workflow/status/NeziaProject/nezia-helper/ci.yml?style=flat-square&color=10b981&label=ci)](https://github.com/NeziaProject/nezia-helper/actions/workflows/ci.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-c2410c?style=flat-square)](LICENSE)

Minimalist, portable, zero-persistence desktop companion for **[Nezia](https://github.com/NeziaProject/nezia)** (`AmneziaWG 3.1+ Mode A` & `Xray Reality`).

No installation, no administrator rights (no UAC), no VPN drivers, and zero telemetry. Download a single executable, connect directly to your VDS over pinned SSH, and close when done.

## What It Does

1. **Inspects your VDS safely (read-only TOFU Probe):** captures the SHA-256 SSH host key fingerprint, detects OS, kernel, RAM, existing `AmneziaVPN` / `AWG` / `Xray` containers, legacy AWG `< 3.1` risks, and any already installed Nezia instance.
2. **Installs or adopts with one click:**
   - **Clean VDS:** installs **Nezia Standalone** (single static Go binary + SQLite WAL, ~20 MB RAM).
   - **Existing AmneziaVPN / AWG:** automatically enables **Nezia Lite (`Safe-Merge`)** without interrupting active VPN tunnels.
3. **Updates & connects to existing Nezia servers:**
   - **Open Panel (SSH Tunnel):** opens an encrypted temporary local tunnel (`127.0.0.1`) straight to your Nezia admin panel — ideal for Zero-Exposure servers with no public web port.
   - **Update Nezia:** runs verified SHA-256 OTA updates (`nezia update`) with live progress streaming.
4. **Wipes RAM on exit:** SSH passwords and private keys live strictly in RAM, are zeroed immediately after the SSH handshake, and vanish when you click **Finish & Wipe RAM** (or close the browser tab).

## Quick Start

1. Download the binary for your OS from [GitHub Releases](https://github.com/NeziaProject/nezia-helper/releases):
   - **Windows:** `nezia-helper_<ver>_windows_amd64.exe` (portable GUI app, no console window, no ZIP needed)
   - **macOS:** `nezia-helper_<ver>_darwin_arm64.tar.gz` (Apple Silicon) or `darwin_amd64.tar.gz`
   - **Linux:** `nezia-helper_<ver>_linux_amd64.tar.gz` or `linux_arm64.tar.gz`
2. Double-click `nezia-helper` — your default browser opens the minimalist **RU / EN** companion UI on `127.0.0.1`.
3. Enter your VDS IP and SSH credentials → click **Check Server** → choose **Install Nezia**, **Open Panel (SSH Tunnel)**, or **Update Nezia**.

> **Note on Windows SmartScreen / macOS Gatekeeper:** Because Nezia Helper is a community open-source tool without a paid EV code-signing certificate, Windows SmartScreen may display an "Unknown publisher" warning on first run (*More info → Run anyway*). Every release ships with `checksums.txt`, keyless Cosign `.bundle` signatures, Syft SPDX SBOMs, and GitHub SLSA build provenance attestations (`gh attestation verify`).

## Build from Source

```bash
go test -race ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/nezia-helper ./cmd/nezia-helper
./bin/nezia-helper
```

## License

Licensed under the [GNU AGPL-3.0-only](LICENSE).
