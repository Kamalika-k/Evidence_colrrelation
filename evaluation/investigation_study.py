"""Run python -m evaluation.investigation_study in the project root."""
from pathlib import Path
import csv, hashlib, json, os, platform, subprocess, sys, tempfile, time
from datetime import datetime, timezone
from types import SimpleNamespace
import psutil
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from core.database import Base, Case, ForensicEvent
from core.services.evaluation import score_labels
from core.services.investigation import process_match, norm, guid
from core.services.graph import EvidenceGraph
from core.services.offline_analysis import run_offline_analysis
from core.services.readers import adapt
from core.services.normalization import normalize_records

HERE=Path(__file__).resolve().parent
OUT=HERE/"results"/"investigation"
SOURCE=HERE.parent/"datasets"/"Conference-Datasets"/"schtask_create.jsonl"
def reference():
    return json.loads((HERE/"task_reference.json").read_text(encoding="utf-8-sig"))
METHODS=["Time only","Host and PID","Host PID and time","Framework without GUID"]


def load():
    REF=reference()
    data=SOURCE.read_bytes()
    if hashlib.sha256(data).hexdigest()!=REF["sha256"]:
        raise ValueError("Unrecognized acquisition. Do not transfer ordinal labels to a different file.")
    return {n:json.loads(line) for n,line in enumerate(filter(str.strip,data.decode().splitlines()),1)}


def cohort(raw):
    starts,activities={},{}
    truth={}
    for i,row in raw.items():
        if "Sysmon" not in row["Channel"] or row["EventID"] not in (1,3,7,11):
            continue
        event,=normalize_records([adapt(row)],"windows_log","study","capture")
        if not guid(event):
            continue
        truth[i]=guid(event)
        # Remove all unapproved fields, including messages, record IDs and GUIDs.
        fields={key:getattr(event,key) for key in ("pid","host","timestamp","process","event_type")}
        fields.update(path=None,metadata_json={})
        (starts if row["EventID"]==1 else activities)[i]=SimpleNamespace(**fields)
    pairs={(i,j):(a,b) for i,a in starts.items() for j,b in activities.items()}
    labels={(i,j):int(truth[i]==truth[j]) for i,j in pairs}
    return pairs,labels


def classify(method,a,b):
    if method==METHODS[0]:
        return 0 <= (b.timestamp-a.timestamp).total_seconds() <= 300
    if method==METHODS[1]:
        return bool(a.pid and a.pid==b.pid and norm(a.host)==norm(b.host))
    if method==METHODS[2]:
        return classify(METHODS[1],a,b) and classify(METHODS[0],a,b)
    if method==METHODS[3]:
        return process_match(a,b,use_guid=False)
    raise ValueError(method)


def measure(index):
    pairs,labels=cohort(load())
    method=METHODS[index]
    process=psutil.Process()
    initial=process.memory_info().rss
    cpu=time.process_time()
    start=time.perf_counter()
    count=0
    while True:
        pred={key for key,(a,b) in pairs.items() if classify(method,a,b)}
        count+=1
        elapsed=time.perf_counter()-start
        if elapsed>=1.2:
            break
    used=time.process_time()-cpu
    mem=process.memory_info()
    with (OUT/f"pairs-{index}.csv").open("w",newline="") as f:
        w=csv.writer(f)
        w.writerow(("start","activity","reference","prediction"))
        for key,v in labels.items():
            w.writerow((*key,v,int(key in pred)))
    return dict(method=method,**score_labels(labels,pred),passes=count,
        wall_ms=round(elapsed*1000/count,4),cpu_ms=round(used*1000/count,4),
        cpu_pct=round(100*used/elapsed,2),start_mib=round(initial/1048576,2),
        rss_mib=round(mem.rss/1048576,2),
        peak_mib=round(mem.peak_wset/1048576,2) if hasattr(mem,"peak_wset") else None)


def incident(raw):
    # Explicitly unconnected to the user's workspace engine.
    previous=Path.cwd()
    with tempfile.TemporaryDirectory() as tmp:
        engine=create_engine("sqlite://")
        try:
            os.chdir(tmp)
            Base.metadata.create_all(engine)
            with Session(engine,expire_on_commit=False) as db:
                case=Case(name="Published remote task exercise")
                db.add(case)
                db.commit()
                # Channel partition only. Ordinals are for scoring, never matching.
                graph=EvidenceGraph(case.id)
                for n,channel in enumerate(sorted({e["Channel"] for e in raw.values()})):
                    path=Path(tmp)/f"channel-{n}.jsonl"
                    path.write_text("".join(json.dumps(dict(e,study_ordinal=i))+"\n"
                                    for i,e in raw.items() if e["Channel"]==channel),encoding="utf8")
                    result=run_offline_analysis(db,case.id,str(path),graph)
                    if not result.success or result.limited:
                        raise ValueError(result.error_message or "Truncated analysis")
                events={e.id:e for e in db.query(ForensicEvent)}
                assert len(events)==len(raw)
                return review(graph.snapshot(),events,raw)
        finally:
            engine.dispose()
            os.chdir(previous)


def review(graph,events,raw):
    REF=reference()
    from core.services.reconstruction import reconstruct_incidents
    from core.services.suspicious import detect_suspicious_activity
    findings=detect_suspicious_activity(graph)
    groups=reconstruct_incidents(graph,findings)
    ordinal={k:e.metadata_json["study_ordinal"] for k,e in events.items()}
    labels={int(k):1 for k in REF["positive"]}
    labels.update({i:0 for i in REF["negative"]})
    positives={i for i,v in labels.items() if v}
    predictions={ordinal[k] for f in findings for k in f["event_ids"]}
    output=[]
    for title,ids in [("Direct findings",predictions),("Finding-linked incident coverage",
        {ordinal[k] for group in groups if group["suspicious_activities"] for k in group["event_ids"]})]:
        output.append(dict(method=title,**score_labels(labels,ids)))
        with (OUT/(title.split()[0]+".csv")).open("w",newline="") as f:
            writer=csv.writer(f)
            writer.writerow(["ordinal","reference","prediction"])
            writer.writerows((k,v,int(k in ids)) for k,v in sorted(labels.items()))
    # Published success is independently corroborated by two destination providers.
    checks=[i for i,e in raw.items() if e.get("TaskName")==REF["task"] and
            e["Hostname"].split(".")[0]==REF["target"] and e["EventID"] in (106,4698)]
    assert {raw[i]["EventID"] for i in checks}=={106,4698}
    assert len({raw[i]["Channel"] for i in checks})==2
    for i in positives:
        e=raw[i]
        if e["EventID"] in (1,4688):
            assert REF["task"] in e["CommandLine"] and REF["target"] in e["CommandLine"]
    selected=[g for g in groups if set(checks)<=set(ordinal[k] for k in g["event_ids"])]
    assert len(selected)==1
    group=selected[0]
    linked={ordinal[k] for k in group["event_ids"]}
    nodes=[]
    for k in group["event_ids"]:
        i=ordinal[k]
        if i not in positives:
            continue
        e=events[k]
        nodes.append(dict(id=i,stamp=e.timestamp.isoformat(timespec="milliseconds"),host=e.host.split(".")[0],
                      code=raw[i]["EventID"],label=REF["positive"][str(i)],endpoint=f"{e.ip}:{e.port}" if e.ip else ""))
    edges=[]
    for edge in group["relationships"]:
        ids=[ordinal[k] for k in edge["event_ids"]]
        if len(ids)==2 and set(ids)<=positives:
            edges.append(dict(ids=ids,kind=edge["relationship_type"],basis=edge["reasons"]))
    assert {"REQUESTED_TASK","REGISTERED_TASK","CORROBORATES"}<={e["kind"] for e in edges}
    return dict(scores=output,events=sorted(nodes,key=lambda x:x["stamp"]),edges=edges,
                group_size=len(linked),unlinked=sorted(positives-linked),total=len(events),groups=len(groups))


def run():
    REF=reference()
    OUT.mkdir(parents=True,exist_ok=True)
    result=incident(load())
    rows=[json.loads(subprocess.check_output([sys.executable,"-m","evaluation.investigation_study",str(i)]))
          for i in range(len(METHODS))]
    result.update(relationships=rows,sha256=REF["sha256"],utc=datetime.now(timezone.utc).isoformat(),
                  python=platform.python_version(),os=platform.platform(),source=REF["source"])
    (OUT/"study.json").write_text(json.dumps(result,indent=2),encoding="utf8")
    for name,items in (("relationships",rows),("detection",result["scores"])):
        with (OUT/(name+".csv")).open("w",newline="") as f:
            w=csv.DictWriter(f,[k for k in items[0] if k!="confusion_matrix"],extrasaction="ignore")
            w.writeheader()
            w.writerows(items)
    render(result)


def render(result):
    page=(HERE/"study.html").read_text(encoding="utf8")
    (OUT/"index.html").write_text(page.replace("STUDY_DATA",json.dumps(result).replace("<","\\u003c")),encoding="utf8")


if __name__=="__main__":
    if len(sys.argv)>1:
        print(json.dumps(measure(int(sys.argv[1]))))
    else:
        run()
