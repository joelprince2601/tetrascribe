# Kaggle GPU eval for TetraScribe. Runs every arm on the frozen eval sets and writes outputs/ to /kaggle/working.
# Needs: internet on and a GPU (T4 x2 or P100). Qwen3.5 base models are not gated, so no HF_TOKEN secret is needed.
import os, subprocess, sys

REPO = os.environ.get("TETRASCRIBE_REPO", "https://github.com/<github-user>/tetrascribe.git")
BASE = os.environ.get("TETRASCRIBE_BASE", "Qwen/Qwen3.5-4B")
ADAPTER_DATASET = "/kaggle/input/tetrascribe-checkpoint"  # attach the checkpoint as a Kaggle dataset

try:
    from kaggle_secrets import UserSecretsClient
    os.environ["HF_TOKEN"] = UserSecretsClient().get_secret("HF_TOKEN")
except Exception as e:
    print("no HF_TOKEN secret:", e)

def sh(cmd):
    print("+", cmd, flush=True)
    subprocess.run(cmd, shell=True, check=True)

sh(f"git clone --depth 1 {REPO} /kaggle/working/tetrascribe")
os.chdir("/kaggle/working/tetrascribe")
sh(f"{sys.executable} -m pip install -q -e . 'transformers>=4.50' 'peft>=0.13' accelerate")
sets = "t1,t2,t3,t4,t5,t6"
sh(f"{sys.executable} -m tetrascribe.eval.run_eval --arm base_zero --model {BASE} --sets {sets} --batch-size 16")
sh(f"{sys.executable} -m tetrascribe.eval.run_eval --arm base_fewshot --model {BASE} --sets {sets} --batch-size 8")
if os.path.isdir(ADAPTER_DATASET):
    adapter = next((os.path.join(r) for r, _, fs in os.walk(ADAPTER_DATASET) if "adapter_config.json" in fs), None)
    sh(f"{sys.executable} -m tetrascribe.eval.run_eval --arm tuned --model {BASE} --adapter {adapter} --sets {sets} --batch-size 16")
sh(f"{sys.executable} -m tetrascribe.eval.report")
sh("cp -r outputs release /kaggle/working/ && cp viz/eval_failures.csv /kaggle/working/")
