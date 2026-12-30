#!/usr/bin/env bash
set -u

echo "=== netcap-mcp Environment Check ==="
echo "OS      : $(grep -m1 '^PRETTY_NAME=' /etc/os-release | cut -d= -f2- | tr -d '"')"
echo "User    : ${USER:-unknown}"
echo "Session : ${XDG_SESSION_TYPE:-unknown}"
echo "Desktop : ${XDG_CURRENT_DESKTOP:-unknown}"
echo "DISPLAY : ${DISPLAY:-<empty>}"

echo
echo "--- Wireshark Group ---"
if id -nG "${USER:-}" | tr ' ' '\n' | grep -qx 'wireshark'; then
  echo "[OK] User berada di grup 'wireshark'"
else
  echo "[WARN] User belum berada di grup 'wireshark' (live capture mungkin butuh sudo)"
fi

echo
echo "--- Required Binaries ---"
for tool in python3 git uv wireshark tshark dumpcap capinfos wmctrl xwininfo import xprop; do
  path="$(command -v "$tool" 2>/dev/null || true)"
  if [[ -n "$path" ]]; then
    echo "[OK] $tool -> $path"
  else
    echo "[MISSING] $tool"
  fi
done

echo
echo "--- dumpcap -D ---"
if command -v dumpcap >/dev/null 2>&1; then
  dumpcap -D || echo "[WARN] dumpcap -D gagal dijalankan"
else
  echo "[SKIP] dumpcap belum terpasang"
fi