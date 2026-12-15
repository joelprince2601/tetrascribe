"""Poll an AutoScientist run; print a line when anything changes, and the balance every 10 minutes."""
import sys, time, json
sys.path.insert(0, "src")
from tetrascribe.adaption_pipeline.client import get_client, balance
rid = sys.argv[1]
c = get_client()
prev, last_bal = None, 0
while True:
    try:
        r = c.autoscientist.get(rid)
        d = r.model_dump() if hasattr(r, "model_dump") else dict(r)
        cur = {k: d.get(k) for k in ("status", "iterations_completed", "max_iterations", "best_win_rate", "download_available", "error")}
        if cur != prev:
            print(time.strftime("%H:%M"), json.dumps(cur, default=str), flush=True)
            prev = cur
        if time.time() - last_bal > 600:
            print(time.strftime("%H:%M"), "balance", balance(c), flush=True)
            last_bal = time.time()
        if cur["download_available"] or cur["status"] in ("failed", "cancelled", "completed", "succeeded", "error"):
            print(time.strftime("%H:%M"), "TERMINAL", flush=True)
            break
    except Exception as e:
        print(time.strftime("%H:%M"), "poll_error", type(e).__name__, str(e)[:120], flush=True)
    time.sleep(120)
