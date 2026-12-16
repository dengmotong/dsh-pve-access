#!/usr/bin/env bash
# Launch the Chromium that carries the BrowserSkill extension and wait for it
# to register with the bsk daemon.
#
# Override any path via env:
#   BSK_CHROME   chrome binary
#   BSK_EXT      unpacked MV3 extension directory
#   BSK_PROFILE  browser profile (keeps the PVE login cookie between runs)
#   BSK_SIZE     window size, default 1600,1000
set -euo pipefail

CHROME=${BSK_CHROME:-/root/codepath/test/.browser/puppeteer/chrome/linux-157.0.8103.78/chrome-linux64/chrome}
EXT=${BSK_EXT:-/opt/browserskill/apps/extension/dist/chrome-mv3}
PROFILE=${BSK_PROFILE:-/opt/bsk-profile}
SIZE=${BSK_SIZE:-1600,1000}

command -v bsk >/dev/null || { echo "bsk not on PATH" >&2; exit 1; }
[[ -x $CHROME ]] || { echo "chrome not found: $CHROME" >&2; exit 1; }
[[ -f $EXT/manifest.json ]] || { echo "extension not built: $EXT" >&2; exit 1; }

# Reuse an existing instance if one is already serving the debug port.
if curl -sf http://127.0.0.1:9222/json/version >/dev/null 2>&1; then
  echo "browser already running on :9222"
else
  mkdir -p "$PROFILE"
  nohup "$CHROME" \
    --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage \
    --ignore-certificate-errors \
    --window-size="$SIZE" \
    --user-data-dir="$PROFILE" \
    --load-extension="$EXT" --disable-extensions-except="$EXT" \
    --remote-debugging-port=9222 \
    about:blank >/opt/chrome.log 2>&1 &
  echo "chrome started (log: /opt/chrome.log)"
fi

# The extension retries its WebSocket; give it a moment to register.
for _ in $(seq 1 20); do
  if bsk browsers 2>/dev/null | grep -q chrome; then
    bsk browsers
    exit 0
  fi
  sleep 1
done

echo "extension did not register with the daemon; check /opt/chrome.log and 'bsk logs'" >&2
exit 1
