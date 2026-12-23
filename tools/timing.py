"""Where did the time go? Summarizes the event file that agent_chimera/agent.py writes.

    python tools/timing.py [chimera-*.jsonl]      # default: the newest one in the current folder
"""
import collections
import glob
import json
import os
import re
import sys


def load(path):
    rows = []
    for line in open(path, encoding="utf-8"):
        try:
            rows.append(json.loads(line[line.index("{"):]))      # also accepts "[event]" lines saved from stdout
        except ValueError:                                       # other text, or a last line cut off by a kill
            continue
    return [r for r in rows if isinstance(r, dict) and "kind" in r]


def table(title, head, rows):
    print("\n" + title)
    rows = [[str(c) for c in r] for r in [head] + rows]
    widths = [max(len(r[i]) for r in rows) for i in range(len(head))]
    for r in rows:
        print("  " + "  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip())


def grouped(rows, name):
    groups = collections.defaultdict(list)
    for r in rows:
        groups[name(r)].append(r)
    return sorted(((k, [r["ms"] for r in v], v) for k, v in groups.items()), key=lambda x: -sum(x[1]))


def main():
    files = sys.argv[1:2] or sorted(glob.glob("chimera-*.jsonl"), key=os.path.getmtime)[-1:]
    if not files:
        sys.exit("no chimera-*.jsonl here: run the agent first, or name a file")
    by = collections.defaultdict(list)
    for r in load(files[0]):
        by[r["kind"]].append(r)
    print(files[0])

    table("Rounds", ("round", "ms", "requests", "rows", "cache hit/miss", "confirmed"),
          [(r["n"], r["ms"], r["used"].get("requests", 0), r["used"].get("rows", 0),
            "%d/%d" % (r["used"].get("cache_hits", 0), r["used"].get("cache_misses", 0)), ",".join(r["confirmed"]) or "-")
           for r in by["round"][:20]])

    print("\nPhases contain each other and some run in parallel, so these times do not add up to the round.")
    table("Slowest phases", ("phase", "times", "total ms", "max ms"),
          [(k, len(ms), sum(ms), max(ms)) for k, ms, _ in grouped(by["phase"], lambda r: r["name"])[:15]])
    table("Requests by the work that made them", ("phase", "requests", "total ms", "max ms", "rows"),
          [(k or "-", len(ms), sum(ms), max(ms), sum(r["rows"] for r in v))
           for k, ms, v in grouped(by["api"], lambda r: r["phase"].split(" > ")[-1])[:15]])
    table("Slowest single requests", ("ms", "rows", "phase", "path"),
          [(r["ms"], r["rows"], r["phase"].split(" > ")[-1], r["path"][:110])
           for r in sorted(by["api"], key=lambda r: -r["ms"])[:10]])
    failed = collections.Counter((r["method"] + " " + r["path"].split("?")[0], (re.search(r"HTTP \d+|connection error", r["err"])
                                  or ["other error"])[0]) for r in by["api"] if r["err"])
    if failed:
        table("Failed requests (409 on /sim/scorecard only means the run is live)", ("request", "error", "times"),
              [(k[0], k[1], n) for k, n in failed.most_common(10)])
    waste = collections.defaultdict(lambda: [0, 0])
    for r in by["feed"]:
        name = "%s %s %s" % (r["source"], r["event_id"] or "", r["contains"] or "")
        waste[name][0] += r["pulled"]
        waste[name][1] += r["fresh"]
    table("Records read again", ("feed", "pulled", "new"),
          [(k, p, f) for k, (p, f) in sorted(waste.items(), key=lambda x: x[1][1] - x[1][0]) if p > f][:10])

    hosts = collections.defaultdict(dict)
    for r in by["host"]:
        hosts[r["host"]][r["milestone"]] = r["t"]
    gap = lambda m, a, b: "%.3f" % (m[b] - m[a]) if a in m and b in m else "-"
    table("Reaction time, seconds", ("host", "first signal at", "signal>confirm", "confirm>acting", "acting>acted"),
          [(h, "%.3f" % m["signal"] if "signal" in m else "-", gap(m, "signal", "confirm"), gap(m, "confirm", "acting"), gap(m, "acting", "acted"))
           for h, m in hosts.items() if "ask" in m or "confirm" in m or "acting" in m])
    table("Actions", ("t", "action", "ok", "ms", "score", "why"),
          [("%.3f" % r["t"], r["action"] + " " + " ".join(map(str, r["args"])), r["ok"], r["ms"], r["score"],
            ",".join(r["signals"])[:70] or r["phase"]) for r in by["action"]])
    if by["model"]:
        table("Model", ("host", "verdict", "queue ms", "investigate ms", "api ms", "tokens in/out"),
              [(r["host"], r["err"] or r["verdict"], r["queue_ms"], r["investigate_ms"], r["api_ms"],
                "%s/%s" % (r["input_tokens"], r["output_tokens"])) for r in by["model"]])
    table("Why nothing was done", ("what", "reason", "times", "example"),
          [(k[0], k[1], n, next("%s %s" % (r["host"] or "", r.get("text") or "") for r in by["skip"]
                               if (r["what"], r["why"]) == k)[:80])
           for k, n in collections.Counter((r["what"], r["why"]) for r in by["skip"]).most_common()])
    table("Never confirmed", ("host", "score", "signals"),
          [(r["host"], r["score"], ",".join(r["signals"])[:100]) for r in by["unconfirmed"][:15]])
    for r in by["scorecard"]:
        card = r["card"]
        print("\nScore", card.get("score_v2"), card.get("outcome"), json.dumps(card.get("components_v2")))
        table("Judged", ("tick", "action", "target", "verdict"),
              [(a.get("tick"), a.get("action"), a.get("target"), a.get("verdict")) for a in card.get("breakdown") or []])


if __name__ == "__main__":
    main()
