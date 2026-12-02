# Demo Media Capture Notes

- **Capture entrypoint**: `./assets/media/capture/run.sh`
- **Runtime versions**: `herdr-app 0.1.18`, `herdr-core 0.1.22`, `rust:1-bookworm`, `ffmpeg` (Xvfb `1280x720x24`, Openbox, software Vulkan `lavapipe`)
- **Scenario**: Synthetic `claude-demo` coding agent (`HERDR_VEIL_AGENT="Claude Code"` in `~/payments-api`) calling `herdr-veil mcp` (`request_secret` bound to `deploy-staging --release 2.4.0`), masked token entry in the redesigned Herdr Veil sheet (`modal: true`, `frame: "none"`), `herdr-veil exec`, and live raw + Base64 redaction.

## Timing & Frame Verification

- **Real-time calibration (`timing-check.mkv`, target 5.00s @ 20 fps)**: `5.100000s` (within `+-2%` tolerance)
- **Main capture (`raw-demo.mkv` / `herdr-veil-demo.mp4`)**:
  - Frames: `117`
  - Duration: `6.900s`
  - Frame interval: `median = 50.00ms`, `p95 = 150.00ms` (20 fps `x11grab` under software `lavapipe`)
- **Stage timings (`run.sh`)**:
  - Container setup (`install.py`, `herdr-app check`, Xvfb/Openbox/core/app boot): `10s`
  - Real-time calibration: `6s`
  - Main GUI capture + stills: `7s`
  - Total container capture run (with prebuilt Linux binary): `25s`

## Derived Assets

- Master lossless recording (`raw-demo.mkv`) and review contact sheet (`contact-sheet.png`) remain outside git.
- Committed clip:
  - `assets/media/clips/herdr-veil-demo.png` (`280K`, `960x540`, `83` frames, `12 fps` APNG, infinite loop)
- Committed stills:
  - `assets/media/stills/herdr-veil-dialog.png` (`84K`)
  - `assets/media/stills/herdr-veil-redacted.png` (`94K`)
- MP4 encode (`herdr-veil-demo.mp4`, `131K`, H.264 `yuv420p`, `crf 20`, `+faststart`, no audio) verified alongside the APNG.
