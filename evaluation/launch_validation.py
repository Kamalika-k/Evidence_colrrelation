"""Compare inferred links to independent launcher PID and NTFS reference pairs."""
import csv
import hashlib
import json
import os
from pathlib import Path
import tempfile
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from core.database import Base, Case, ForensicEvent
from core.services.graph import EvidenceGraph
from core.services.offline_analysis import run_offline_analysis


def measure(root, reverse=False):
    root = root.resolve()
    previous = Path.cwd()
    with tempfile.TemporaryDirectory() as tmp:
        engine = create_engine("sqlite://")
        try:
            os.chdir(tmp)
            Base.metadata.create_all(engine)
            with Session(engine, expire_on_commit=False) as db:
                case = Case(name="Independent launch verification")
                db.add(case)
                db.commit()
                graph = EvidenceGraph(case.id)
                paths = [root/"ntfs.csv", root/"launch.evtx"]
                for p in paths[::-1] if reverse else paths:
                    result = run_offline_analysis(db,case.id,str(p),graph)
                    if not result.success or result.limited:
                        raise ValueError(result.error_message or "Incomplete import")
                events = db.query(ForensicEvent).all()
                refs = {e.id:e.metadata_json["filereference"] for e in events if e.event_type=="file_created"}
                pids = {e.id:e.pid for e in events if e.event_type=="script_invoked"}
                found = set()
                for _,_,edge in graph.snapshot().edges(data=True):
                    if edge["relationship_type"]=="SCRIPT_INVOCATION":
                        for s in edge["support"]:
                            a,b=s["event_ids"]
                            found.add((refs[a],pids[b]))
        finally:
            engine.dispose()
            os.chdir(previous)
    with (root/"launch.csv").open(encoding="utf-8-sig") as f:
        launches=list(csv.DictReader(f))
    with (root/"ntfs.csv").open(encoding="utf-8-sig") as f:
        files=list(csv.DictReader(f))
    expected={(r["FileReference"],int(r["PID"])) for r in launches}
    universe={(r["FileReference"],int(l["PID"])) for r in files for l in launches}
    if (set(pids.values())!={int(l["PID"]) for l in launches}
            or set(refs.values())!={r["FileReference"] for r in files}
            or len(files)!=len(refs) or len(launches)!=len(pids) or len(universe)!=len(files)*len(launches)
            or not expected or not expected<=universe or not found<=universe):
        raise ValueError("Incomplete or ambiguous trial")
    for row in files:
        d=root/Path(row["ParentPath"]).name
        script=d/row["FileName"]
        if hashlib.sha256(script.read_bytes()).hexdigest()!=row["SHA256"].lower():
            raise ValueError("Script changed")
        for launch in launches:
            if launch["FileReference"]==row["FileReference"]:
                token=launch["Output"]
                if not token or token not in script.read_text() or token!=(d/"stdout.txt").read_text().strip():
                    raise ValueError("Unverified launch")
    hits=len(found&expected)
    return dict(precision=hits/len(found) if found else None,recall=hits/len(expected),
                f1=2*hits/(len(found)+len(expected)), reverse=reverse,TP=len(found&expected),FP=len(found-expected),
                FN=len(expected-found),TN=len(universe-expected-found),
                pairs=[dict(reference=r,pid=p,expected=(r,p) in expected,predicted=(r,p) in found)
                       for r,p in sorted(universe)])


if __name__=="__main__":
    for p in Path("evaluation/ntfs_trial").glob("*/launch.evtx"):
        scores=[measure(p.parent,r) for r in (False,True)]
        (p.parent/"scores.json").write_text(json.dumps(scores,indent=2))
        for s in scores:
            print({k:v for k,v in s.items() if k!="pairs"})

