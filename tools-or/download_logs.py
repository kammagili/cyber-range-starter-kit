"""Resumable log download: python3 tools-or/download_logs.py network [page_size]
Writes range_data/<kind>.jsonl; rerun to continue where it stopped. Python 3.9, stdlib only."""
import json, os, pathlib, sys, time
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from starter_kit.client import RangeClient, RangeError
from starter_kit.skeleton_agent import load_dotenv

load_dotenv()
kind = sys.argv[1]
limit = int(sys.argv[2]) if len(sys.argv) > 2 else 250   # 1000+ row pages timed out and preceded a range restart
c = RangeClient(os.environ["RANGE_API"], token=os.environ["TOKEN"])
out, state = ROOT / "range_data" / (kind + ".jsonl"), ROOT / "range_data" / (kind + ".state")
offset, size = json.loads(state.read_text()) if state.exists() else (0, 0)
fails = 0
with open(out, "a+b") as f:
    f.truncate(size)            # drop any page written but not checkpointed
    while True:
        t = time.time()
        try:
            r = c.logs(kind, limit=limit, offset=offset)
        except (RangeError, OSError, ValueError) as e:
            fails += 1
            print("offset", offset, "limit", limit, type(e).__name__, str(e)[:200], flush=True)
            if fails >= 8:
                sys.exit("giving up; rerun to resume")
            limit = max(50, limit // 2)
            time.sleep(min(30, 3 * fails))
            continue
        fails = 0
        rows = r["results"]
        if not rows:
            break
        f.write("".join(json.dumps(x) + "\n" for x in rows).encode())
        f.flush()
        offset += len(rows)
        state.write_text(json.dumps([offset, f.tell()]))
        print("%d/%d (%d rows, %.1fs)" % (offset, r["count"], len(rows), time.time() - t), flush=True)
        if offset >= r["count"]:
            break
print("DONE", offset)
