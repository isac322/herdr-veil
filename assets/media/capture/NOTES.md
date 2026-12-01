# Demo Media Capture Notes

- **Source revision**: `5d77c5b` (`main`)
- **Capture entrypoint**: `./assets/media/capture/run.sh`
- **Runtime versions**: `herdr-app 0.1.18`, `herdr-core 0.1.22`, `rust:1-bookworm`, `ffmpeg` (Xvfb `1280x720x24`, Openbox, software Vulkan `lavapipe`)

## Timing & Frame Verification

- **Real-time calibration (`timing-check.mkv`, target 3.00s)**: `2.950000s` (within `+-2%` tolerance)
- **Main capture (`raw-demo.mkv` / `herdr-veil-demo.mp4`)**:
  - Frames: `147`
  - Duration: `8.600s`
  - Frame interval: `median = 50.00ms`, `p95 = 150.00ms` (20 fps `x11grab` under software `lavapipe`)
- **Stage timings (`run.sh`)**:
  - Setup (container packages, install, `herdr-app check`, Xvfb/Openbox/core/app boot): `11s`
  - Real-time calibration: `3s`
  - Main GUI capture + stills: `9s`
  - Total container capture run (excluding prebuilt Linux binary): `24s`

## Derived Assets

- Master lossless recording (`raw-demo.mkv`) and review contact sheet (`contact-sheet.png`) are excluded from git (`MED-28`).
- Committed clip:
  - `assets/media/clips/herdr-veil-demo.png` (`213K`, `800x450`, `104` frames, `12 fps` APNG, infinite loop)
- Committed stills:
  - `assets/media/stills/herdr-veil-dialog.png` (`59K`)
  - `assets/media/stills/herdr-veil-redacted.png` (`64K`)
- MP4 encode (`herdr-veil-demo.mp4`, `115K`, H.264 `yuv420p`, `crf 20`, `+faststart`, no audio) was also encoded from `raw-demo.mkv` and verified with `ffprobe`.
