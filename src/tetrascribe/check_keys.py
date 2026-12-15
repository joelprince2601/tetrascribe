"""Check that the API keys in .env work. Never prints a key.

    python -m tetrascribe.check_keys          # check only
    python -m tetrascribe.check_keys --fill   # also write HF_USERNAME and KAGGLE_USERNAME into .env when empty

Every call here is free: Adaption is probed with invent_domains and a credit estimate, Hugging Face with whoami,
Kaggle with a one-page list of your own datasets.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from dotenv import load_dotenv, set_key

ROOT = Path(__file__).resolve().parents[2]
ENV = ROOT / ".env"
GATED_BASE = "google/gemma-3-4b-it"


def _val(name: str) -> str | None:
    v = os.environ.get(name, "").strip()
    if not v or v.endswith("..."):
        return None
    return v


def _err(e: BaseException) -> str:
    return f"{type(e).__name__}: {str(e).splitlines()[0][:160] if str(e) else ''}"


def check_adaption() -> tuple[bool, str]:
    if not _val("ADAPTION_API_KEY"):
        return False, "ADAPTION_API_KEY missing (create it at adaptionlabs.ai/app/settings?tab=api_keys)"
    from adaption import Adaption

    from tetrascribe.adaption_pipeline.client import balance

    c = Adaption()
    try:
        doms = c.datasets.invent_domains().domains
    except Exception as e:
        return False, f"key rejected or API unreachable: {_err(e)}"
    return True, f"authenticated; {len(doms)} invent domains; available credits: {balance(c)}"


def check_hf(fill: bool) -> tuple[bool, str]:
    tok = _val("HF_TOKEN")
    if not tok:
        return False, "HF_TOKEN missing (create a Write token at huggingface.co/settings/tokens)"
    from huggingface_hub import HfApi

    api = HfApi(token=tok)
    try:
        me = api.whoami()
    except Exception as e:
        return False, f"token rejected: {_err(e)}"
    name = me.get("name")
    role = (me.get("auth") or {}).get("accessToken", {}).get("role", "?")
    try:
        api.auth_check(GATED_BASE)
        gated = f"access to {GATED_BASE}: yes"
    except Exception as e:
        gated = f"access to {GATED_BASE}: NO ({type(e).__name__}; accept the licence on its model page)"
    if fill and name and not _val("HF_USERNAME"):
        set_key(str(ENV), "HF_USERNAME", name, quote_mode="never")
    return True, f"user {name}; token role {role}; {gated}"


def check_kaggle(fill: bool) -> tuple[bool, str]:
    if not (_val("KAGGLE_API_TOKEN") or (_val("KAGGLE_USERNAME") and _val("KAGGLE_KEY"))):
        return False, "KAGGLE_API_TOKEN missing (create an API token at kaggle.com/settings)"
    try:
        from kaggle.api.kaggle_api_extended import KaggleApi

        api = KaggleApi()
        api.authenticate()
        name = api.config_values.get(api.CONFIG_NAME_USER)
        api.dataset_list(mine=True, page=1)
    except (Exception, SystemExit) as e:
        return False, f"token rejected: {_err(e)}"
    if fill and name and not _val("KAGGLE_USERNAME"):
        set_key(str(ENV), "KAGGLE_USERNAME", name, quote_mode="never")
    return True, f"user {name}"


def main() -> int:
    fill = "--fill" in sys.argv
    if not ENV.exists():
        print(f"no {ENV}; copy .env.example to .env first")
        return 1
    load_dotenv(ENV, override=True)
    results = {
        "Adaption": check_adaption(),
        "Hugging Face": check_hf(fill),
        "Kaggle": check_kaggle(fill),
    }
    for svc, (ok, msg) in results.items():
        print(f"{'OK  ' if ok else 'FAIL'} {svc:<13} {msg}")
    return 0 if results["Adaption"][0] else 1


if __name__ == "__main__":
    raise SystemExit(main())
