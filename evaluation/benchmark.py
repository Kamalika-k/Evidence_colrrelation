"""Run from the repository root with python -m evaluation.benchmark."""
import csv
import hashlib
import json
import platform
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import networkx as nx
import psutil
from core.services.evaluation import score_labels

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "results"
METHODS = ("Rules", "Graph", "Temporal graph")
DATA = ("BGL", "Thunderbird")
METRICS = ("accuracy","precision","recall","F1")
WINDOW = 300
ALERT = re.compile(r"\b(fatal|panic|failure|failed|critical|uncorrectable|exception|aborted|denied|timeout)\b", re.I)


def read_sample(path):
    truth, features = {}, []
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            key = row["LineId"]
            label = row["Label"].strip()
            if not label or not key or key in truth:
                raise ValueError(f"Missing label or invalid record ID in {path.name}")
            truth[key] = int(label != "-")
            features.append((key, int(row["Timestamp"]), row.get("Node") or row.get("Location"),
                             row["Component"], row.get("Level",""), row["Content"]))
    return features, truth


def predict(features, method):
    # Use the same seeds in all three conditions. Only original seeds propagate.
    seeds = {key for key, _, _, _, level, message in features
             if level.upper() in {"FATAL","ERROR","CRITICAL","SEVERE"} or ALERT.search(message)}
    if method == "Rules":
        return seeds
    graph = nx.Graph()
    for key, stamp, host, component, _, _ in features:
        if host and component and "-" not in (host,component):
            graph.add_edge(key, (host,component), stamp=stamp)
    predicted = seeds.copy()
    for seed in seeds:
        if seed not in graph:
            continue
        for entity, edge in graph[seed].items():
            for other, link in graph[entity].items():
                if method == "Graph" or abs(link["stamp"]-edge["stamp"]) <= WINDOW:
                    predicted.add(other)
    return predicted


def measure(name, method):
    path = ROOT/"inputs"/(name+".csv")
    features, truth = read_sample(path)
    process = psutil.Process()
    initial = process.memory_info().rss
    count = 0
    start = time.perf_counter()
    cpu = time.process_time()
    while True:
        result = predict(features, method)
        count += 1
        elapsed = time.perf_counter()-start
        if elapsed >= 1:
            break
    used = time.process_time()-cpu
    memory = process.memory_info()
    scores = score_labels(truth,result)
    scores.update(dataset=name, method=method, repetitions=count,
                  mean_ms=round(elapsed*1000/count,4), cpu_ms=round(used*1000/count,4),
                  cpu_percent=round(100*used/elapsed,2), initial_rss_mib=round(initial/1048576,2),
                  rss_mib=round(memory.rss/1048576,2),
                  peak_rss_mib=round(memory.peak_wset/1048576,2) if hasattr(memory,"peak_wset") else None,
                  sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    with (OUT/f"{name}-{method.replace(' ','_')}.csv").open("w",newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["LineId","actual","predicted"])
        writer.writerows((key,value,int(key in result)) for key,value in truth.items())
    return scores


def percent(value):
    return "N/A" if value is None else f"{value:.2%}"


def render(rows, info):
    page = """<!doctype html><meta charset="utf-8"><title>Correlation study</title>
<style>body{font:16px/1.5 Segoe UI,Arial;color:#19344a;max-width:1140px;margin:3% auto;padding:20px;background:#f4f8fa}
section{background:white;border:1px solid #dae6ee;border-radius:14px;padding:22px;margin:20px 0;overflow:auto;break-inside:avoid}
a,h2{color:#006c68}table{width:100%;text-align:right;border-collapse:collapse;font-variant-numeric:tabular-nums}
td,th{padding:9px;border-bottom:1px solid #dae6ee}th:first-child{text-align:left}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:22px}
i{display:block;background:#087c79;height:9px;border-radius:6px}b{display:block;margin-top:10px}
.good{background:#d9f3ec}.bad{background:#ffeadb}small{overflow-wrap:anywhere} @media print{body{margin:0;font-size:12px}}</style>
<h1>System log alert detection</h1>
<p>Independent Loghub labels · retrospective event classification · <a href="comparison.csv">Download comparison</a> · <a href="results.json">Run details</a></p>
<p>These samples measure agreement with operational alerts. They cannot establish Windows attack detection accuracy or incident reconstruction quality. N/A means the denominator was zero.</p>"""
    for name in DATA:
        group = [r for r in rows if r["dataset"]==name]
        a = group[0]
        page += f'<section><h2>{name} · {a["labeled"]:,} events</h2><p>{a["TP"]+a["FN"]} alerts · {a["TN"]+a["FP"]} non-alerts</p>'
        if not a["TP"]+a["FN"]:
            page += "<p>Negative control only. Check false positives. This sample cannot measure sensitivity.</p>"
        page += "<table><tr>"+"".join(f"<th>{h}</th>" for h in ("Method","Accuracy","Precision","Recall","F1","Wall ms","CPU ms","CPU %","RSS MiB","Peak MiB"))+"</tr>"
        for r in group:
            page += '<tr><th><a href="'+name+'-'+r["method"].replace(" ","_")+'.csv">'+r["method"]+'</a></th>'
            page += "".join(f"<td>{percent(r[k])}</td>" for k in METRICS)
            page += "".join(f"<td>{r[k] if r[k] is not None else 'N/A'}</td>" for k in ("mean_ms","cpu_ms","cpu_percent","rss_mib","peak_rss_mib"))+"</tr>"
        page += '</table><h3>Confusion matrices</h3><div class="grid">'
        for r in group:
            page += f"""<div><b>{r['method']}</b><table><tr><th>Actual ↓</th><th>Pred −</th><th>Pred +</th></tr>
<tr><th>Non-alert</th><td class="good">TN {r['TN']}</td><td class="bad">FP {r['FP']}</td></tr>
<tr><th>Alert</th><td class="bad">FN {r['FN']}</td><td class="good">TP {r['TP']}</td></tr></table></div>"""
        page += '</div><div class="grid">'
        for field,title in (("F1","F1 · scale 0–1"),("FP","False positives"),("mean_ms","Processing time · ms")):
            maximum = 1 if field=="F1" else max(r[field] for r in group) or 1
            page += f"<div><h3>{title}</h3>"
            for r in group:
                val = r[field]
                page += f"<b>{r['method']} · {val if val is not None else 'N/A'}</b>"
                if val is not None:
                    page += f'<i style="width:{100*val/maximum}%"></i>'
            page += "</div>"
        page += f'</div><p><small>Input SHA-256 {a["sha256"]}</small></p></section>'
    page += """<h2>Study design</h2><p>Rules flag severe log levels or failure terms. The graph extends these predictions to records sharing a host and component with an original match. The temporal graph additionally requires a separation of at most five minutes in either direction. Labels, category tags and template IDs are withheld from prediction. There is no training. These experimental methods are separate from the desktop Windows detector.</p>
<p>Each condition runs in a fresh process. Wall and CPU times are per pass averaged over at least one second, excluding CSV loading and scoring. CPU % is relative to one core. RSS is the final process working set. Peak is the Windows process high-water mark including startup. Count and timing bars use the largest value in each panel.</p>
<p>Sources · <a href="https://github.com/logpai/loghub/tree/master/BGL">BGL</a> and <a href="https://github.com/logpai/loghub/tree/master/Thunderbird">Thunderbird</a> · Oliner and Stearley (DSN 2007), Zhu et al. (ISSRE 2023).</p>"""
    (OUT/"index.html").write_text(page+"<small>"+info["utc"]+"</small>", encoding="utf8")


def run():
    OUT.mkdir(exist_ok=True)
    rows = [json.loads(subprocess.check_output([sys.executable,"-m","evaluation.benchmark",name,method]))
            for name in DATA for method in METHODS]
    info = dict(utc=datetime.now(timezone.utc).isoformat(),platform=platform.platform(),
                python=platform.python_version(),networkx=nx.__version__,window_seconds=WINDOW,results=rows)
    (OUT/"results.json").write_text(json.dumps(info,indent=2))
    with (OUT/"comparison.csv").open("w",newline="") as stream:
        keys = ["dataset","method"]+[k for k in rows[0] if k not in {"dataset","method","confusion_matrix"}]
        writer = csv.DictWriter(stream,keys,extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    render(rows,info)


if __name__ == "__main__":
    if len(sys.argv)==3:
        print(json.dumps(measure(*sys.argv[1:])))
    else:
        run()
