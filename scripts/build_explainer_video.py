"""Render the explainer video: docs/assets/story/explainer.html, frame by frame, into an H.264 MP4.

The page draws any moment with window.renderAt(t), so every frame is exact (no screen recording, no dropped frames).
Frames go straight from headless Chrome to ffmpeg's standard input as JPEG; nothing large is written to disk.
Run scripts/build_story_charts.py first: the page shows its charts.

  python scripts/build_explainer_video.py                     # 1920x1080, 30 fps, docs/assets/story/tetrascribe-explainer.mp4
  python scripts/build_explainer_video.py --fps 10 --out x.mp4 --stills 5   # a quick draft, plus 5 still frames to look at
"""
from __future__ import annotations

import argparse
import base64
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import record_demo as rd  # noqa: E402  (headless Chrome over CDP, serving docs/)

PAGE = "assets/story/explainer.html"
OUT = ROOT / "docs" / "assets" / "story" / "tetrascribe-explainer.mp4"
W, H = 1920, 1080


def render(out: Path, fps: int, stills: int) -> None:
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise SystemExit("ffmpeg is needed for the MP4")
    s = rd.Session(W, H)
    proc = None
    try:
        assert s.cdp
        s.cdp.goto(s.base + PAGE)
        s.cdp.wait_for("Array.from(document.images).every(i => i.complete && i.naturalWidth > 0)", 60, "the charts")
        s.cdp.js("document.fonts.ready.then(() => true)")
        duration = float(s.cdp.js("window.DURATION"))
        frames = int(round(duration * fps))
        still_at = {int(frames * (k + 0.5) / stills) for k in range(stills)} if stills else set()
        proc = subprocess.Popen([ffmpeg, "-v", "error", "-y", "-f", "image2pipe", "-framerate", str(fps), "-c:v", "mjpeg",
                                 "-i", "-", "-vf", "scale=in_range=full:out_range=tv", "-c:v", "libx264", "-preset", "slow", "-crf", "20", "-pix_fmt", "yuv420p",
                                 "-movflags", "+faststart", str(out)], stdin=subprocess.PIPE)
        assert proc.stdin
        t0 = time.monotonic()
        for i in range(frames):
            s.cdp.js(f"renderAt({i / fps:.4f}); true")
            shot = s.cdp.call("Page.captureScreenshot", {"format": "jpeg", "quality": 92,
                                                         "clip": {"x": 0, "y": 0, "width": W, "height": H, "scale": 1}})
            data = base64.b64decode(shot["data"])
            proc.stdin.write(data)
            if i in still_at:
                (out.parent / f"{out.stem}_still_{i // fps:03d}s.jpg").write_bytes(data)
            if i % (fps * 10) == 0:
                print(f"  {i / fps:5.1f} s of {duration:.0f} s  ({time.monotonic() - t0:.0f} s elapsed)", flush=True)
        proc.stdin.close()
        if proc.wait() != 0:
            raise SystemExit("ffmpeg failed")
    finally:
        if proc and proc.poll() is None:
            proc.kill()
        s.close()
    print(f"wrote {out} ({out.stat().st_size / 1e6:.1f} MB, {frames} frames at {fps} fps)")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--fps", type=int, default=30)
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--stills", type=int, default=0, help="also save this many evenly spaced frames as JPEG next to the MP4")
    a = ap.parse_args(argv)
    render(Path(a.out), a.fps, a.stills)
    return 0


if __name__ == "__main__":
    sys.exit(main())
