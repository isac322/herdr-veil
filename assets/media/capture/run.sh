#!/usr/bin/env bash
set -euo pipefail

# Reproducible real-GUI demo capture for herdr-veil (Linux Xvfb + lavapipe + herdr-app + herdr-core).
# Usage:
#   ./assets/media/capture/run.sh [OUTPUT_DIR]
# Env:
#   HERDR_VEIL_LINUX_BIN  Optional prebuilt Linux aarch64/x86_64 herdr-veil binary.
#   QA_IMAGE              Docker image with herdr-app, herdr-core, Xvfb, openbox, xdotool, scrot.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
OUT_DIR="${1:-$REPO_ROOT/assets/media/capture/out}"
QA_IMAGE="${QA_IMAGE:-herdr-keep-qa:v0.1.12-rc1}"
RUST_IMAGE="${RUST_IMAGE:-rust:1-bookworm}"

mkdir -p "$OUT_DIR/bin" "$OUT_DIR/raw" "$OUT_DIR/stills" "$OUT_DIR/clips"

t0=$(date +%s)

LINUX_BIN="${HERDR_VEIL_LINUX_BIN:-}"
if [ -n "$LINUX_BIN" ]; then
  if [ "$LINUX_BIN" != "$OUT_DIR/bin/herdr-veil" ]; then
    cp -f "$LINUX_BIN" "$OUT_DIR/bin/herdr-veil"
  fi
  chmod +x "$OUT_DIR/bin/herdr-veil"
else
  echo "[capture] Building Linux release binary with $RUST_IMAGE..."
  docker run --rm \
    -v "$REPO_ROOT:/src:ro" \
    -v "$OUT_DIR:/out" \
    "$RUST_IMAGE" bash -c '
      set -euo pipefail
      export PATH="/usr/local/cargo/bin:$PATH"
      cp -a /src /tmp/src
      cd /tmp/src
      cargo build --release --locked
      install -Dm755 target/release/herdr-veil /out/bin/herdr-veil
    '
fi

t_build=$(date +%s)
echo "[capture] Linux binary ready in $((t_build - t0))s ($OUT_DIR/bin/herdr-veil)"

docker run --rm \
  -v "$REPO_ROOT:/src:ro" \
  -v "$OUT_DIR:/out" \
  "$QA_IMAGE" bash -c '
    set -euo pipefail
    export DEBIAN_FRONTEND=noninteractive
    export DISPLAY=:99
    export HOME=/home/qa
    export PATH="$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"

    t_start=$(date +%s)

    if ! command -v ffmpeg >/dev/null 2>&1; then
      sudo apt-get update -qq
      sudo apt-get install -y -qq --no-install-recommends ffmpeg >/dev/null
    fi

    # Clean synthetic environment (MED-25: no personal hostnames, users, or secrets).
    cat > "$HOME/.bashrc" <<'"'"'EOF'"'"'
export PS1="$ "
export HISTFILE=/dev/null
export TERM=xterm-256color
EOF
    mkdir -p "$HOME/demo-api"
    if [ ! -d "$HOME/demo-api/.git" ]; then
      git -C "$HOME/demo-api" init -b main >/dev/null
      git -C "$HOME/demo-api" config user.name "Demo User"
      git -C "$HOME/demo-api" config user.email "demo@example.com"
      printf "# demo-api\n" > "$HOME/demo-api/README.md"
      git -C "$HOME/demo-api" add README.md
      git -C "$HOME/demo-api" commit -m "init" >/dev/null
    fi

    # Start headless X11 + Openbox at 1280x720x24 before `herdr-app check`.
    Xvfb :99 -screen 0 1280x720x24 -ac +extension GLX +render -noreset >/tmp/xvfb.log 2>&1 &
    XVFB_PID=$!
    WATCH_PID=""
    APP_PID=""
    OPENBOX_PID=""
    cleanup() {
      kill $WATCH_PID $APP_PID $OPENBOX_PID $XVFB_PID 2>/dev/null || true
    }
    trap cleanup EXIT

    for _ in $(seq 1 50); do
      xdpyinfo -display :99 >/dev/null 2>&1 && break
      sleep 0.1
    done
    openbox >/tmp/openbox.log 2>&1 &
    OPENBOX_PID=$!
    sleep 0.4

    # Copy repo scripts/mods cleanly so installer can install without mutating /src.
    rm -rf /tmp/veil-src && cp -a /src /tmp/veil-src
    python3 /tmp/veil-src/scripts/install.py --prebuilt-bin /out/bin/herdr-veil --yes

    # Synthetic target command that intentionally echoes the injected secret (raw + Base64)
    # so the video clearly demonstrates herdr-veil streaming redaction on stdout.
    sudo tee /usr/local/bin/deploy-staging >/dev/null <<'"'"'EOF'"'"'
#!/usr/bin/env bash
set -euo pipefail
if [ -z "${DEPLOY_TOKEN:-}" ]; then
  echo "error: DEPLOY_TOKEN is unset" >&2
  exit 1
fi
b64="$(printf "%s" "$DEPLOY_TOKEN" | base64)"
echo "POST https://api.example.com/v1/deploys (env=staging)"
echo "Authorization: Bearer ${DEPLOY_TOKEN}"
echo "Audit digest (base64): ${b64}"
echo "HTTP/2 200 OK - deployed demo-api@1.4.2 to staging"
EOF
    sudo chmod 755 /usr/local/bin/deploy-staging

    # Preseed Herdr welcome overlay off (keep default layout; no keep layout needed).
    mkdir -p "$HOME/.config/herdr-app"
    cat > "$HOME/.config/herdr-app/shared.json" <<'"'"'EOF'"'"'
{
  "frame.welcomed": "finished"
}
EOF
    herdr-app check "$HOME/.config/herdr-app/mods/herdr-veil"

    # Start herdr-core + herdr-app (software Vulkan lavapipe) + herdr-veil watch.
    hc server start --json >/dev/null
    ICD="$(ls /usr/share/vulkan/icd.d/lvp_icd*.json /etc/vulkan/icd.d/lvp_icd*.json 2>/dev/null | head -n 1 || true)"
    if [ -n "$ICD" ]; then
      export VK_ICD_FILENAMES="$ICD"
      export VK_DRIVER_FILES="$ICD"
    fi
    export LIBGL_ALWAYS_SOFTWARE=1
    herdr-app >/tmp/herdr-app.log 2>&1 &
    APP_PID=$!

    WID=""
    for _ in $(seq 1 80); do
      WID="$(xdotool search --onlyvisible --class herdr 2>/dev/null | head -n 1 || true)"
      if [ -n "$WID" ] && herdr-app status >/dev/null 2>&1; then
        break
      fi
      sleep 0.1
    done
    if [ -z "$WID" ]; then
      WID="$(xdotool search --onlyvisible --name ".*" 2>/dev/null | tail -n 1 || true)"
    fi
    if [ -n "$WID" ]; then
      xdotool windowactivate --sync "$WID" windowmove "$WID" 0 0 windowsize "$WID" 1280 720
    fi

    herdr-veil watch >/tmp/herdr-veil-watch.log 2>&1 &
    WATCH_PID=$!

    herdr-app do overlay.close --id core-update-error >/dev/null 2>&1 || true
    herdr-app do space.new --name "demo-api" --folder "$HOME/demo-api" >/dev/null
    TERM_ID=""
    for _ in $(seq 1 50); do
      TERM_ID="$(hc ls --json | python3 -c "import json,sys; ts=json.load(sys.stdin).get(\"terminals\",[]); print(ts[-1][\"address\"] if ts else \"\")" 2>/dev/null || true)"
      if [ -n "$TERM_ID" ]; then
        break
      fi
      sleep 0.1
    done
    if [ -z "$TERM_ID" ]; then
      echo "No live terminal found after space.new" >&2
      exit 1
    fi
    sleep 0.8

    # Set a clean prompt before recording starts.
    if [ -n "$WID" ]; then
      xdotool windowfocus --sync "$WID" || true
    fi
    xdotool type --clearmodifiers --delay 5 "cd ~/demo-api && export PS1=\"\\$ \" && clear"
    xdotool key Return
    sleep 0.6

    t_setup=$(date +%s)
    echo "[capture] setup_secs=$((t_setup - t_start))"

    # MED-15: Real-time calibration check (3.00s clip, verify +/-2% via ffprobe).
    ffmpeg -y -loglevel error -f x11grab -framerate 20 -video_size 1280x720 -t 3 -i :99 \
      -c:v libx264rgb -crf 0 -preset ultrafast /out/raw/timing-check.mkv
    actual_dur="$(ffprobe -v error -show_entries format=duration -of default=noprint_wrappers=1:nokey=1 /out/raw/timing-check.mkv)"
    echo "[capture] timing_check_duration=${actual_dur}s"
    python3 -c "d=float(\"$actual_dur\"); assert 2.94 <= d <= 3.06, f\"timing out of +-2% tolerance: {d}\""

    t_cal=$(date +%s)
    echo "[capture] calibration_secs=$((t_cal - t_setup))"

    # Begin main capture (20 fps CFR lossless MKV).
    rm -f "$HOME/.local/state/herdr-veil/ui-request.json"
    ffmpeg -y -loglevel error -f x11grab -framerate 20 -video_size 1280x720 -i :99 \
      -c:v libx264rgb -crf 0 -preset ultrafast /out/raw/raw-demo.mkv &
    FF_PID=$!
    sleep 0.8

    CMD="herdr-veil ask --purpose \"Deploy demo-api to staging\" --field token:masked --env token=DEPLOY_TOKEN -- deploy-staging --env staging"
    xdotool type --clearmodifiers --delay 12 "$CMD"
    sleep 0.3
    xdotool key Return

    # Wait for the dialog handoff file so we know Herdr Veil overlay is opening.
    for _ in $(seq 1 100); do
      [ -f "$HOME/.local/state/herdr-veil/ui-request.json" ] && break
      sleep 0.1
    done
    if [ ! -f "$HOME/.local/state/herdr-veil/ui-request.json" ]; then
      echo "ui-request.json never appeared; watch log:" >&2
      cat /tmp/herdr-veil-watch.log >&2 || true
      kill -INT "$FF_PID" 2>/dev/null || true
      wait "$FF_PID" 2>/dev/null || true
      exit 1
    fi
    sleep 0.8

    # Type masked secret visibly (55ms/key shows dots appearing one by one).
    xdotool type --clearmodifiers --delay 55 "demo_tok_9f3a8c7e1b2d"
    sleep 0.9

    # Still 1: Herdr Veil masked dialog open over terminal.
    scrot -z /out/stills/herdr-veil-dialog.png

    # Submit dialog with Enter.
    xdotool key Return

    # Wait for ui-request cleanup and redacted command output.
    for _ in $(seq 1 100); do
      if [ ! -f "$HOME/.local/state/herdr-veil/ui-request.json" ] && hc read --lines 20 "$TERM_ID" 2>/dev/null | grep -q "HTTP/2 200 OK"; then
        break
      fi
      sleep 0.1
    done
    sleep 2.2

    # Still 2: Terminal after submit showing [REDACTED] raw + Base64 output.
    scrot -z /out/stills/herdr-veil-redacted.png
    sleep 0.4

    kill -INT "$FF_PID"
    wait "$FF_PID" || true

    t_end=$(date +%s)
    echo "[capture] capture_secs=$((t_end - t_cal))"
  '

t_done=$(date +%s)
echo "[capture] total_secs=$((t_done - t0)) out=$OUT_DIR"
ls -lh "$OUT_DIR/raw/" "$OUT_DIR/stills/"
