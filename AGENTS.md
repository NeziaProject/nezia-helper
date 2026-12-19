# nezia-helper — Project Charter

> Local constraints supplement the global AI Charter.
> Architectural contract: `NeziaProject/nezia/docs/adr/0009-vds-onboarding-and-day1-access.md`.

## Overview

| Key | Value |
|-----|-------|
| **Domain** | One-shot local VDS installer for Nezia (zero terminal, zero VPN drivers) |
| **Stack** | Go 1.27, `golang.org/x/crypto/ssh`, embedded local Web UI |
| **Targets** | `windows/amd64`, `darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64` (`CGO_ENABLED=0`) |
| **Architecture** | `cmd/nezia-helper/` + `internal/{sshops,webui}/` |
| **License** | **AGPL-3.0-only** |

## Hard Constraints

- **Zero-Persistence (ADR-0006/0009):** SSH passwords and private keys live strictly in RAM for the single bootstrap session, are wiped immediately after `ssh.Dial`, and are NEVER written to disk or sent anywhere except the user's own VDS.
- **No VPN Drivers:** `nezia-helper` is NOT a VPN client; it installs Nezia (AmneziaWG 3.1+ Mode A), opens an ephemeral SSH tunnel to the local setup panel (`127.0.0.1:8443`), and guides the user to standard apps (`DefaultVPN`, `AmneziaVPN`, `AmneziaWG`).
- **Loopback-Only UI:** Local HTTP server binds strictly to `127.0.0.1:<ephemeral>`, enforces a per-run random token (`X-Installer-Token`), and validates the `Host` header against DNS rebinding.
- **Strict Input Validation:** All remote flags (`--lite`, `--domain`, `--endpoint`, `--node-name`) are whitelist-validated before touching SSH; raw user strings never enter shell commands.
- **Logging:** `slog` logfmt (`slog.NewTextHandler`) only — never log passwords, private keys, or setup tokens.
