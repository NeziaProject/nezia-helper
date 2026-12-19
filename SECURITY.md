# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately via [GitHub Security Advisories](https://github.com/NeziaProject/nezia-helper/security/advisories/new).

Do **not** open a public GitHub issue for security bugs. We aim to acknowledge reports within 48 hours and provide a remediation timeline shortly after triage.

## Security Model

- **Zero-Persistence:** SSH passwords, private keys, and passphrases live strictly in RAM and are wiped immediately after the SSH handshake.
- **Loopback-Only UI:** The embedded HTTP server binds strictly to `127.0.0.1:<ephemeral>`, enforces a per-run 256-bit token (`X-Installer-Token`), and validates the `Host` header against DNS rebinding.
- **TOFU Pinning:** Every mutating SSH operation requires the exact SHA-256 host key fingerprint captured during the initial Probe step.
- **Supply Chain:** Official releases are built in GitHub Actions with `CGO_ENABLED=0`, SHA-256 `checksums.txt`, keyless Cosign `.bundle` signatures, Syft SPDX SBOMs, and GitHub SLSA provenance attestations.
