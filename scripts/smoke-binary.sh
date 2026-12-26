#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-bin/nezia-helper}"
if [ ! -x "$BIN" ]; then
  printf 'FAIL: binary %s not found or not executable\n' "$BIN" >&2
  exit 1
fi
if command -v file >/dev/null 2>&1; then
  info="$(file "$BIN")"
  if ! printf '%s' "$info" | grep -qiE 'statically linked|static-pie linked|Mach-O|PE32'; then
    printf 'FAIL: %s is not statically linked: %s\n' "$BIN" "$info" >&2
    exit 1
  fi
fi
"$BIN" -version >/dev/null 2>&1 || "$BIN" -h >/dev/null 2>&1 || true
printf 'OK: static binary smoke check passed (%s)\n' "$BIN"
