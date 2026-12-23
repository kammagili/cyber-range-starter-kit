"""Build range_data/network_map.html from downloaded Zeek logs. Python 3.9, stdlib only."""
import collections, datetime, json, pathlib, statistics
D = pathlib.Path(__file__).resolve().parent.parent / "range_data"
hosts = {h["ip"]: h for h in json.loads((D / "hosts.json").read_text())}
rows = []
for line in open(D / "network.jsonl"):
    try:
        rows.append(json.loads(line))
    except ValueError:
        pass                                    # last line may be mid-write
names = collections.defaultdict(collections.Counter)
for r in rows:
    if r["log"] == "http" and r.get("host_header"):
        names[r["id.resp_h"]][r["host_header"]] += 1
    elif r["log"] == "dns":
        for a in str(r.get("answers") or "").split(","):
            names[a.strip()][r["query"]] += 1

nodes, edges = {}, {}
for ip, h in hosts.items():
    nodes[ip] = {"id": ip, "label": h["hostname"], "sub": ip,
                 "kind": "ws" if h["role"] == "workstation" else "srv"}
VIS = "web-visitors"
visitors = set()
for r in rows:
    s, d = r.get("id.orig_h"), r.get("id.resp_h")
    if not d or (r["log"] != "conn" and s in hosts):
        continue                                # conn is the record of truth for internal sources
    if r["log"] not in ("conn", "http"):
        continue
    if s not in hosts:
        visitors.add(s); s = VIS
    if d not in nodes:
        n = names[d].most_common(1)
        nodes[d] = {"id": d, "label": n[0][0] if n else d, "sub": d, "kind": "ext"}
    e = edges.setdefault((s, d), {"n": 0, "out": 0, "in": 0, "svc": collections.Counter(), "t": []})
    e["n"] += 1
    e["out"] += r.get("orig_bytes") or 0
    e["in"] += r.get("resp_bytes") or 0
    e["svc"]["%s/%s" % (r.get("service") or r["log"], r.get("id.resp_p", "?"))
             if r["log"] == "conn" else "http requests"] += 1
    e["t"].append(r["timestamp"])
if visitors:
    nodes[VIS] = {"id": VIS, "label": "Internet visitors", "sub": "%d addresses" % len(visitors), "kind": "ext"}

last_day = max(r["timestamp"] for r in rows)[:10]
first_day = min(r["timestamp"] for r in rows)[:10]
sources, first_seen = collections.defaultdict(set), {}
for (s, d), e in edges.items():
    sources[d].add(s)
    first_seen[d] = min(first_seen.get(d, "9"), min(e["t"]))
out = []
for (s, d), e in edges.items():
    ts = sorted(datetime.datetime.fromisoformat(t.replace("Z", "+00:00")).timestamp() for t in e["t"])
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    med = statistics.median(gaps) if gaps else None
    # median deviation rather than stdev: overnight pauses do not hide a steady beat
    jitter = statistics.median(abs(g - med) for g in gaps) / med if gaps and med else None
    flags = []
    if s != VIS:
        if nodes[d]["kind"] == "ext" and len(sources[d]) <= 2:
            flags.append("rare destination")
        if nodes[d]["kind"] == "ext" and first_day < last_day == first_seen[d][:10]:
            flags.append("new on last day")
        if len(ts) >= 20 and jitter is not None and jitter < 0.25:
            flags.append("regular timing")
        if nodes[s]["kind"] == nodes[d]["kind"] == "ws":
            flags.append("workstation to workstation")
    out.append({"s": s, "d": d, "n": e["n"], "out": e["out"], "in": e["in"],
                "svc": ", ".join(k for k, _ in e["svc"].most_common(4)),
                "gap": med, "jitter": jitter, "flags": flags})
data = {"nodes": list(nodes.values()), "edges": out, "records": len(rows),
        "from": min(r["timestamp"] for r in rows), "to": max(r["timestamp"] for r in rows)}

HTML = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Network map</title><style>
:root{color-scheme:light;--bg:#fff;--ink:#191919;--mute:#666;--line:#ddd;--ext:#f47230;--ws:#257de0;--srv:#00b894;--flag:#dc3c3d}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#191919;--ink:#efefef;--mute:#9c9c9c;--line:#383838;--ext:#e76624;--ws:#338ced;--srv:#00a888}}
body{margin:0 auto;padding:24px;max-width:1160px;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,sans-serif}
h1{font-size:22px;margin:0}p{margin:4px 0 14px;color:var(--mute)}
.bar{display:flex;gap:18px;flex-wrap:wrap;align-items:center;margin-bottom:8px}
svg{width:100%;height:auto;display:block}text{fill:var(--ink);font-size:12px}.sub{fill:var(--mute);font-size:10px}.head{font-weight:600;font-size:13px}
.edge{fill:none;stroke:var(--mute);opacity:.16}.edge.flag{stroke:var(--flag);opacity:.75}.edge.on{stroke:var(--ink);opacity:.7}.edge.flag.on{stroke:var(--flag);opacity:1}.dim{opacity:.04!important}
.node{cursor:pointer}.node:focus{outline:none}.node:focus circle,.node.sel circle{stroke:var(--ink);stroke-width:3}.node.fade{opacity:.25}
#tip{position:fixed;pointer-events:none;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:6px 9px;display:none;max-width:300px;white-space:pre-line;box-shadow:0 2px 8px #0003}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}th,td{text-align:left;padding:5px 10px 5px 0;border-bottom:1px solid var(--line)}th{color:var(--mute);font-weight:500}td.r,th.r{text-align:right}
h2{font-size:16px;margin:24px 0 6px}</style></head><body>
<h1>Who talks to whom</h1><p id="meta"></p>
<div class="bar"><label><input type="checkbox" id="only"> Only flagged connections</label><button id="clear">Show all machines</button><span id="count"></span></div>
<div class="wrap"><svg id="g" viewBox="0 0 1100 800" style="min-width:820px" role="img" aria-label="Network map; the same data is in the table below"></svg></div>
<h2 id="th"></h2><div class="wrap"><table><thead><tr><th>From</th><th>To</th><th>Service</th><th class="r">Connections</th><th class="r">Sent</th><th class="r">Received</th><th class="r">Typical gap</th><th>Flags</th></tr></thead><tbody id="tb"></tbody></table></div>
<div id="tip"></div><script>
const D=__DATA__,NS="http://www.w3.org/2000/svg",$=i=>document.getElementById(i),N={};let sel=null;
const el=(t,a,p,txt)=>{const e=document.createElementNS(NS,t);for(const k in a)e.setAttribute(k,a[k]);if(txt!=null)e.textContent=txt;p&&p.append(e);return e};
const by=b=>!b?"-":b>1e9?(b/1e9).toFixed(1)+" GB":b>1e6?(b/1e6).toFixed(1)+" MB":b>1e3?(b/1e3).toFixed(1)+" KB":b+" B";
const gap=s=>s==null?"-":s>=5400?(s/3600).toFixed(1)+" h":s>=90?(s/60).toFixed(1)+" min":s.toFixed(0)+" s";
const col={ext:[250,"Internet"],ws:[560,"Workstations"],srv:[850,"Servers"]},g=$("g");
const big=Math.max(...["ext","ws","srv"].map(k=>D.nodes.filter(n=>n.kind==k).length)),H=Math.max(800,big*30+70);g.setAttribute("viewBox","0 0 1100 "+H);
const E=el("g",{},g);
for(const k in col){const a=D.nodes.filter(n=>n.kind==k);if(k!="ext")a.sort((x,y)=>x.sub.localeCompare(y.sub,undefined,{numeric:true}));const step=(H-60)/a.length;
 el("text",{x:col[k][0],y:20,class:"head","text-anchor":k=="ext"?"end":k=="ws"?"middle":"start"},g,col[k][1]+" ("+a.length+")");
 a.forEach((n,i)=>{n.x=col[k][0];n.y=45+step*(i+.5);N[n.id]=n})}
const w=n=>1+Math.log10(n)*1.5;
D.edges.forEach(e=>{const a=N[e.s],b=N[e.d],m=a.x==b.x?a.x+110:(a.x+b.x)/2;
 const c=`M${a.x},${a.y}C${m},${a.y} ${m},${b.y} ${b.x},${b.y}`;e.el=el("path",{d:c,class:"edge"+(e.flags.length?" flag":""),"stroke-width":w(e.n)},E);
 const hit=e.hit=el("path",{d:c,fill:"none",stroke:"transparent","stroke-width":9},E);
 tip(hit,()=>`${a.label} to ${b.label}\n${e.n.toLocaleString()} connections, ${e.svc}\nTypical gap: ${gap(e.gap)}${e.flags.length?"\n⚠ "+e.flags.join(", "):""}`)});
D.nodes.forEach(n=>{const q=n.el=el("g",{class:"node",tabindex:0,role:"button","aria-label":n.label},g);el("circle",{cx:n.x,cy:n.y,r:6,fill:`var(--${n.kind})`,stroke:"var(--bg)","stroke-width":2},q);
 const L=n.kind=="ext",x=n.x+(L?-12:12);el("text",{x,y:n.y+1,"text-anchor":L?"end":"start"},q,n.label);el("text",{x,y:n.y+12,class:"sub","text-anchor":L?"end":"start"},q,n.sub);
 const pick=()=>{sel=sel==n.id?null:n.id;draw()};q.onclick=pick;q.onkeydown=e=>{if(e.key=="Enter"||e.key==" "){e.preventDefault();pick()}}});
function tip(o,f){o.onmousemove=e=>{const t=$("tip");t.textContent=f();t.style.display="block";t.style.left=Math.min(e.clientX+14,innerWidth-310)+"px";t.style.top=e.clientY+14+"px"};o.onmouseleave=()=>$("tip").style.display="none"}
function draw(){const only=$("only").checked,near=new Set([sel]);const v=D.edges.filter(e=>{const ok=!only||e.flags.length,on=sel&&(e.s==sel||e.d==sel);e.el.style.display=e.hit.style.display=ok&&(!sel||on)?"":"none";e.el.classList.toggle("on",!!on);if(on&&ok){near.add(e.s);near.add(e.d)}return ok&&(!sel||on)});
 D.nodes.forEach(n=>{n.el.classList.toggle("fade",!!sel&&!near.has(n.id));n.el.classList.toggle("sel",sel==n.id)});
 v.sort((a,b)=>b.flags.length-a.flags.length||b.n-a.n);$("count").textContent=v.length+" links shown";$("th").textContent=sel?"Connections for "+N[sel].label:"Busiest connections (flagged first)";
 $("tb").replaceChildren(...v.slice(0,sel?500:60).map(e=>{const r=document.createElement("tr");[N[e.s].label,N[e.d].label,e.svc,e.n.toLocaleString(),by(e.out),by(e.in),gap(e.gap),e.flags.length?"⚠ "+e.flags.join(", "):""].forEach((x,i)=>{const c=document.createElement("td");c.textContent=x;if(i>2&&i<7)c.className="r";r.append(c)});return r}))}
$("only").onchange=draw;$("clear").onclick=()=>{sel=null;draw()};
$("meta").textContent=`${D.records.toLocaleString()} Zeek records, ${D.from.slice(0,10)} to ${D.to.slice(0,10)}. Click a machine to see only its connections. Thicker lines mean more connections; red lines are worth checking, not proof of an attack.`;draw();
</script></body></html>"""
(D / "network_map.html").write_text(HTML.replace("__DATA__", json.dumps(data).replace("<", "\\u003c")))
print("records", len(rows), data["from"], data["to"], "nodes", len(nodes), "links", len(out), "visitors", len(visitors))
print("flags", collections.Counter(f for e in out for f in e["flags"]))
for e in sorted((e for e in out if e["flags"]), key=lambda e: -len(e["flags"]))[:25]:
    print(nodes[e["s"]]["label"], "->", nodes[e["d"]]["label"], e["n"], e["svc"], "gap", e["gap"], "jitter", e["jitter"] and round(e["jitter"], 2), e["flags"])
js = sorted(e["jitter"] for e in out if e["jitter"] is not None and e["n"] >= 20)
if js: print("jitter min/median", round(js[0], 2), round(js[len(js) // 2], 2))
