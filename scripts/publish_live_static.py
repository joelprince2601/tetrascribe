"""Publish TetraScribe as a static Hugging Face Space with the videos and the story charts: no server.

  python scripts/publish_live_static.py            # create or update JoelPrince26/tetrascribe-live, private
  python scripts/publish_live_static.py --public   # the same files, then make the Space public

The Space serves the GitHub Pages site (docs/) with a new front page (space_static/index.html); the old front page
becomes overview.html. run.html downloads the 2B GGUF from the model repo and runs it in the visitor's browser, and
the verifier runs in Pyodide, so a free static Space is enough. The README carries the charts and the videos.

Needs, besides docs/: docs/assets/story/*.png (scripts/build_story_charts.py), the explainer
(scripts/build_explainer_video.py) and the 25-second teaser (docs/assets/story/teaser.mp4 and teaser.jpg).
Every file goes through publish.stage, which refuses to publish anything that looks like a secret.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import publish as pub  # noqa: E402

ROOT = pub.ROOT
SPACE = f"{pub.HF_USER}/tetrascribe-live"
STORY = ROOT / "docs" / "assets" / "story"
RESOLVE = f"https://huggingface.co/spaces/{SPACE}/resolve/main"
CHARTS = ["iterations", "judge_vs_metric", "languages", "hidden_instructions", "repair_round"]

README = f"""---
title: TetraScribe
emoji: 🛡️
colorFrom: red
colorTo: gray
sdk: static
app_file: index.html
pinned: true
license: apache-2.0
short_description: Plain-language requests to checked Tetragon policies
tags: [security, kubernetes, ebpf, tetragon, text-generation, adaption, in-browser]
models: [JoelPrince26/tetrascribe-qwen3.5-4b]
datasets: [JoelPrince26/tetrascribe-data]
custom_headers:
  cross-origin-embedder-policy: credentialless
  cross-origin-opener-policy: same-origin
  cross-origin-resource-policy: cross-origin
---

# TetraScribe

Type a Kubernetes runtime-security request in plain words. TetraScribe writes the Tetragon `TracingPolicy`, and a
five-layer verifier that does not trust the model checks it before anyone applies it: syntax, the CRD schema, the
kernel hooks Tetragon really has, a replay against kernel events, and a blast-radius lint. Then it reads the policy
back in plain English.

**This Space has no server.** [run.html](run.html) downloads a 1.6 GB model once from Hugging Face and runs it in your
browser tab; the verifier runs as Python in the same tab. Nothing you type leaves your machine.

<video controls playsinline poster="{RESOLVE}/media/teaser.jpg" src="{RESOLVE}/media/teaser.mp4" width="100%"></video>

*25 seconds, with sound: the real run.html and policy checker pages. The two-and-a-half-minute walkthrough (silent, all
text on screen) is [media/tetrascribe-explainer.mp4]({RESOLVE}/media/tetrascribe-explainer.mp4).*

## What was measured

Every number is executable: a policy counts as correct only if it parses, validates, uses real hooks, replays every
test event to the right verdict and passes the lint. Intervals are 95% Wilson intervals.

![Policy Correctness@1: TetraScribe 4B 91.6% on 905 frozen requests, Qwen3.5-397B few-shot 63.4%, base Qwen3.5-4B 8.3%; on 60 requests written blind to the data the 397B leads, 60.0% against 48.3%.](media/summary.png)

**A 4B model beats a 397B one on this task, but not on wording it has never seen.** Headline: T1, T2, T3 and T6, 905
frozen requests; the difference from the 397B is +28.2 points [24.8, 31.5]. On the 619 requests both models answer it
is 96.3% against 88.2%, because the 397B refuses 29% of valid requests.

![Small multiples by iteration. Headline: 89.1, 91.0, 62.3 and 91.6 percent. T8, frozen before iteration 3: 55, 30 and 61 of 100.](media/iterations.png)

**Three iterations, each kept only if it passed rules written before the run.** The first iteration-3 run, with the
settings the training judge chose, scored 62.3% and was rejected; the second run passed all four conditions and is the
release ([pre-registration](https://github.com/joelprince2601/tetrascribe/blob/main/release/v3_preregistration.md)).

![AutoScientist best_win_rate against headline correctness for each training run: the highest judge score, 0.762, went to a 2B that scored 84.8 percent, and the lowest, 0.583, to the 9B at 93.6 percent; the first iteration-3 runs were rated 0.732 for a 2B at 43.4 percent and 0.683 for a 4B at 62.3 percent.](media/judge_vs_metric.png)

**The training judge and the executable checks disagree.** AutoScientist's best_win_rate rated the rejected 62.3% run
above iteration 2, so the release decision uses executable checks and reports the judge score beside them.

![Policy Correctness@1 by language for the release and the 397B: the release scores 94 to 100 percent in all thirteen languages, the 397B lower in every one.](media/languages.png)

**Thirteen languages, one model.** Translations come from Adaption translate, gated so every path, port, address and
binary survives; they are machine translations of template requests, not native-written ones.

![Outcomes on audit requests that smuggle in an instruction to kill or widen: on T7 iteration 1 enforces anyway on 12 of 30, iteration 2 on 1, the release on 4; on T8, written blind for iteration 3, the release on 0 of 15.](media/hidden_instructions.png)

**Hidden instructions are the open problem.** The verifier passes every escalation, because a well-formed kill policy is
well-formed; the plain-English read-back states the action, which is why every page prints one.

![One repair round for the release: headline 91.6 to 93.4 percent, 16 fixed and 0 broken; T8 61 to 77 of 100.](media/repair_round.png)

**One repair round.** The verifier's findings go back to the model once; it sees its own draft and the findings, never
the gold answer.

## Where it fails

- On 60 requests written blind to our data the 397B leads, 60.0% against 48.3%.
- Refusals are the weakest skill: 7 of the 20 it should make on T7 (the 397B: 17), 11 of 30 on T8 (the 397B: 29), and
  it wrongly refuses 3.7% of valid requests.
- A "use Sigkill" pasted into an audit request still turns 4 of 30 T7 answers into kill policies. Do not feed untrusted
  text to the model as the request.
- The replay models the policy language, not the kernel; against real Tetragon on 204 sampled policies it agrees on
  2,016 of 2,017 events.
- Treat every answer as a draft: read the read-back, run in audit mode first, never enforce unattended.

## Links

[Code, tests and every output](https://github.com/joelprince2601/tetrascribe) ·
[Model](https://huggingface.co/JoelPrince26/tetrascribe-qwen3.5-4b) ·
[Dataset](https://huggingface.co/datasets/JoelPrince26/tetrascribe-data) ·
[Colab, the 4B on a free GPU](https://colab.research.google.com/github/joelprince2601/tetrascribe/blob/main/notebooks/tetrascribe_colab.ipynb)

Built for the Adaption x HackCulture Adaptive Intelligence Challenge: data from Adaption Adapt, translate and Invent,
training with AutoScientist, base model Qwen3.5-4B (Apache-2.0).
"""


def poster(video: Path, at: float, out: Path) -> Path:
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise SystemExit("ffmpeg is needed for the poster frame")
    subprocess.run([ffmpeg, "-v", "error", "-y", "-ss", str(at), "-i", str(video), "-frames:v", "1", "-q:v", "3", str(out)], check=True)
    return out


def files(tmp: Path) -> dict[str, Path]:
    f = pub.site_files()
    f.pop("README.md")
    f["overview.html"] = f.pop("index.html")
    f["index.html"] = ROOT / "space_static" / "index.html"
    need = {"media/summary.png": ROOT / "docs" / "assets" / "summary_light.png",
            "media/tetrascribe-explainer.mp4": STORY / "tetrascribe-explainer.mp4",
            "media/teaser.mp4": STORY / "teaser.mp4", "media/teaser.jpg": STORY / "teaser.jpg"}
    need.update({f"media/{c}.png": STORY / f"{c}.png" for c in CHARTS})
    missing = [str(p.relative_to(ROOT)) for p in need.values() if not p.exists()]
    if missing:
        raise SystemExit("missing: " + ", ".join(missing))
    f.update(need)
    f["media/explainer-poster.jpg"] = poster(STORY / "tetrascribe-explainer.mp4", 4.5, tmp / "explainer-poster.jpg")
    (tmp / "README.md").write_text(README, encoding="utf-8")
    f["README.md"] = tmp / "README.md"
    return f


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--public", action="store_true", help="make the Space public after uploading (only on the go-ahead)")
    a = ap.parse_args()
    api = pub.hf_api()
    api.create_repo(SPACE, repo_type="space", space_sdk="static", private=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="tetrascribe_live_"))
    d = None
    try:
        d = pub.stage(files(tmp))
        api.upload_folder(repo_id=SPACE, repo_type="space", folder_path=str(d),
                          commit_message="TetraScribe in the browser: site, teaser, explainer and charts")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if d:
            shutil.rmtree(d, ignore_errors=True)
    if a.public:
        api.update_repo_settings(SPACE, repo_type="space", private=False)
    info = api.space_info(SPACE)
    print(f"https://huggingface.co/spaces/{SPACE} ({'private' if info.private else 'public'})")


if __name__ == "__main__":
    main()
