# Changelog

All notable releases of **Nezia Helper** are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/).

## [1.0.1] - 2026-12-25

### Fixed

- **Minimal VDS SSH Bootstrap (Missing `curl`):** replaced `curl ... | [sudo] bash` in `BuildRemoteCommand` with a POSIX `set -eu` bootstrap script that automatically installs `curl` + `ca-certificates` (`apt-get`/`dnf`/`apk`, with `sudo env DEBIAN_FRONTEND=noninteractive` when `UseSudo=true`), downloads `install.sh` into a temporary file via `mktemp`, and runs it fail-fast so missing `curl` can no longer exit silently with status `0`.

## [1.0.0] - 2026-12-20

### Added

- Minimalist RU/EN Light/Dark portable desktop companion UI (`Obsidian & Gold`) for **Nezia** under `AGPL-3.0-only`.
- Read-only TOFU SSH Probe capturing SHA-256 host key fingerprint, OS, kernel, RAM, Docker, existing AmneziaVPN/AWG/Xray containers, legacy AWG `< 3.1` DPI risks, and already installed Nezia instances.
- One-click **Install Nezia** (Standalone or `Nezia Lite Safe-Merge`), **Open Panel (SSH Tunnel)**, and verified **Update Nezia** (`nezia update`) flows with RAM-only credential wiping.
- Portable Windows GUI executable (`-H=windowsgui`, embedded 256px gold shield icon, `asInvoker` no-UAC manifest, idle auto-shutdown) plus macOS & Linux static builds with Cosign `.bundle`, Syft SPDX SBOM, and GitHub SLSA Build Provenance attestations.
