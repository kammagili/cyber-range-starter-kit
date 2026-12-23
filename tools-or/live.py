"""Fetch network records newer than the baseline into range_data/attack_network.jsonl (read-only)."""
import collections as C, json, os, pathlib, sys, time
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from starter_kit.client import RangeClient, RangeError
from starter_kit.skeleton_agent import load_dotenv
load_dotenv()
D = ROOT / "range_data"
c = RangeClient(os.environ["RANGE_API"], token=os.environ["TOKEN"])
def get(f):
    for i in range(4):
        try: return f()
        except (RangeError, OSError) as e: print("retry:", str(e)[:120], flush=True); time.sleep(3)
    sys.exit("range not responding")
hosts = get(c.hosts); H = {h["ip"]: h["hostname"] for h in hosts}
same = set(H.items()) == {(h["ip"], h["hostname"]) for h in json.load(open(D / "hosts.json"))}
s = get(c.score)
print("same world:", same, "| ticks", s["ticks"], "| score", s["live_score"], "| encrypted", s["encrypted_hosts"], "| attacker_won", s["attacker_won"])
print("isolated/encrypted:", [h["hostname"] for h in hosts if h.get("isolated") or h.get("encrypted")])
json.dump(hosts, open(D / "attack_hosts.json", "w"))
if same:
    last = max(json.loads(l)["timestamp"] for l in open(D / "network.jsonl"))
else:
    n = get(lambda: c.logs("network", count_only=True))["count"]
    last = get(lambda: c.logs("network", offset=max(0, n - 1), limit=1))["results"][0]["timestamp"][:10] + "T00:00:00Z"
print("since", last)
rows, off = [], 0
while True:
    r = get(lambda: c.logs("network", since=last, limit=250, offset=off)); rows += r["results"]; off += len(r["results"])
    if not r["results"] or off >= r["count"]: break
with open(D / "attack_network.jsonl", "w") as f:
    for r in rows: f.write(json.dumps(r) + "\n")
print("rows", len(rows), C.Counter(r["log"] for r in rows), min(r["timestamp"] for r in rows), max(r["timestamp"] for r in rows))
known = set()
if same:
    known = {json.loads(l).get("id.resp_h") for l in open(D / "network.jsonl")}
name = lambda ip: H.get(ip, ip)
dst = C.defaultdict(list)
for r in rows:
    if r["log"] == "conn": dst[r["id.resp_h"]].append(r)
print("\nEXTERNAL DESTINATIONS (N = not in baseline)")
for d, v in sorted(dst.items(), key=lambda x: len({r["id.orig_h"] for r in x[1]})):
    if d in H: continue
    print("N" if d not in known else " ", d, len(v), "conns", C.Counter(name(r["id.orig_h"]) for r in v).most_common(4), "sizes", C.Counter((r["orig_bytes"], r["resp_bytes"]) for r in v).most_common(2), "ports", {r["id.resp_p"] for r in v})
print("\nDNS", C.Counter((r["query"], r.get("answers")) for r in rows if r["log"] == "dns").most_common(40))
print("\nINTERNAL (excluding workstation->server smb)")
for k, n in C.Counter((name(r["id.orig_h"]), name(r["id.resp_h"]), r["id.resp_p"], r.get("service")) for r in rows if r["log"] == "conn" and r["id.resp_h"] in H).most_common():
    if not ((k[1][:3] == "SRV" or k[1][:2] == "DC") and k[2] == 445 and k[0][:3] != "SRV"): print(" ", k, n)
print("\nOTHER LOG TYPES")
for r in rows:
    if r["log"] not in ("conn", "http", "dns"): print(json.dumps(r)[:400])
print("\nHTTP hosts", C.Counter((r.get("host_header"), r.get("id.resp_h")) for r in rows if r["log"] == "http").most_common(40))
