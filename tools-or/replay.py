"""Offline replay of saved logs: python3 tools-or/replay.py attack | restricted | normal <YYYY-MM-DD>
The attacker is a recording, so this tests detection and choice of actions, NOT the final score."""
import bisect, collections, json, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import importlib.util
_spec = importlib.util.spec_from_file_location("agent_or", ROOT / "agent-or-v1.py")
A = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(A)
D = ROOT / "range_data"
mode = sys.argv[1]; day = sys.argv[2] if mode == "normal" else None
SET = "attack1" if mode == "normal" or len(sys.argv) < 3 else sys.argv[2]
LATE = float(sys.argv[3]) if len(sys.argv) > 3 else 0      # start after this share of the recording

class Fake:
    def __init__(self):
        self.rows, self.cost, self.actions, self.now = {}, 0.0, [], None
        self.h = json.loads((D / SET / "hosts.json").read_text())
        for h in self.h: h["encrypted"] = False
        for k in ("sysmon", "eventlog"):
            g = collections.defaultdict(list)
            for part in (("week", SET) if SET != "attack2" else (SET,)):
                for l in open(D / part / (k + ".jsonl")):
                    r = json.loads(l); g[r["event_id"]].append((r["timestamp"], r["_id"], r, l.lower()))
            for v in g.values(): v.sort(key=lambda x: x[:2])
            self.rows[k] = g
        net = {"attack1": [D / "network.jsonl", D / "attack1/network.jsonl"], "attack2": [D / "attack2/network.json"],
               "attack3": sorted((D / "gh3/data-attack3/pages/network").glob("*.json"))}.get(SET, [])
        z = {}
        for p in net:
            t = p.read_text()
            try: d = json.loads(t); d = d if isinstance(d, list) else d["results"]
            except ValueError: d = [json.loads(l) for l in t.splitlines() if l.strip()]
            for r in d: z[r["_id"]] = (r["timestamp"], r["_id"], r, json.dumps(r).lower())
        self.rows["network"] = {None: sorted(z.values(), key=lambda x: x[:2])}
    def hosts(self): return [dict(h) for h in self.h]
    def host(self, i): self.cost += .2; return {"autoruns": [{"name": n, "artifact_id": "art-" + n[-14:]} for n in ag.names[i]]}
    def logs(self, kind, event_id=None, since="", until="9", contains=None, host=None, limit=100, offset=0, count_only=False):
        self.cost += .1 if count_only else min(3, .5 + limit / 1000)
        g = self.rows[kind]; src = g[event_id] if event_id or kind == "network" else sorted((x for v in g.values() for x in v), key=lambda x: x[:2])
        lo = bisect.bisect_left(src, (since,)) if since else 0
        hi = bisect.bisect_right(src, (min(until, self.now[1]) + "~",))
        q = contains.lower() if contains else None
        m = [x[2] for x in src[lo:hi] if x[1] <= self.now[0] and (not q or q in x[3]) and (not host or x[2]["host"] == host)]
        return {"count": len(m)} if count_only else {"count": len(m), "results": m[offset:offset + limit]}
    def logs_latest(self, kind, n, **f):
        x = self.logs(kind, limit=10 ** 9, **f)["results"]; return {"results": x[-n:]}
    def report_ai_usage(self, *a): pass
    def __getattr__(self, name):
        def do(*a):
            if mode == "restricted" and name in ("isolate", "kill_process", "disable_account"): raise A_err("HTTP 403 restricted")
            self.actions.append((self.label, name) + a)
            if name == "isolate":
                for h in self.h:
                    if h["id"] == a[0]: h["isolated"] = True
        return do
class A_err(Exception): pass

f = Fake(); ag = A.Agent(f, use_model=False)
if mode == "normal":
    steps = [(10 ** 9, "%sT%02d:59:59Z" % (day, h)) for h in range(0 if day < "2026-11-12" else 6, 24 if day < "2026-11-12" else 13)]
else:
    first = min(x[1] for x in f.rows["sysmon"][13]) - 6   # reveal the recording in the order it was written
    live = sorted(x for k, g in f.rows.items() if k != "network" for v in g.values() for x in ((y[1], y[0]) for y in v) if x[0] >= first)
    steps = [(i, "2027") for i in sorted({live[j][0] for j in list(range(40)) + list(range(40, len(live), 6))} | {live[-1][0]})]
    shown = {i: max(t for a, t in live if a <= i) for i, _ in steps}
steps = steps[int(len(steps) * LATE):]
if mode == "ransom": steps = steps[:3]
for n, s in enumerate(steps):
    if mode == "ransom" and n == 1: f.h[0]["encrypted"] = True
    f.now = s; f.label = s[1] if mode == "normal" else shown[s[0]]
    ag.round()
print("\n%s %s rounds=%d confirmed=%s query_cost=%.0f" % (mode, day or "", len(steps), ag.confirmed, f.cost))
for a in f.actions: print("  ", *a)
if mode == "normal": print("suspicion:", {h: ag.score(h) for h in ag.signals})
