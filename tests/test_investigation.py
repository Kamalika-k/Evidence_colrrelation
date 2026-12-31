"""These small synthetic records check isolation and schema handling only."""
import json
from pathlib import Path

import pytest
from isolated import sandbox
from core.database import Case, SessionLocal, init_db, ForensicEvent
from core.services.graph import EvidenceGraph
from core.services.offline_analysis import run_offline_analysis
from core.services.reconstruction import reconstruct_incidents
from core.services.evaluation import score_labels


@pytest.mark.parametrize("reverse",[True,False])
@sandbox
def test_four_sources(reverse):
    init_db()
    with SessionLocal() as db:
        c=Case(name="four sources")
        db.add(c)
        db.commit()
        graph=EvidenceGraph(c.id)
        Path("mft.csv").write_text("SourceHost,ParentPath,FileName,Created0x10,EntryNumber\nPC,C:\\Apps,Tool.exe,2024-10-04T12:00:00Z,55\n")
        files=["mft.csv"]
        for index,row in enumerate([
            dict(Computer="pc",TimeCreated="2024-10-04T12:00:02Z",EventID=4688,NewProcessId="0x20",
                 ProcessId="0x09",NewProcessName="C:\\Apps\\Tool.exe"),
            dict(timestamp="2024-10-04T12:00:02.1Z",host="PC",source_type="process",
                 action="process_start",pid=32,process="tool.exe",path="c:/apps/tool.exe"),
            dict(timestamp="2024-10-04T12:01:00Z",host="PC",source_type="network",
                 event_type="connection",pid=32,process="tool.exe",destination_ip="192.0.2.1",destination_port=443),
            dict(timestamp="2024-10-04T12:00:03Z",host="PC",EventID=4663,
                 ObjectName="C:\\Apps\\Tool.exe",ProcessName="tool.exe",ProcessId="0x20")]):
            files.append(f"{index}.jsonl")
            Path(files[-1]).write_text(json.dumps(row))
        if reverse:
            files.reverse()
        for path in files:
            r=run_offline_analysis(db,c.id,path,graph)
            assert r.success,r.error_message
            assert all(set(x["evidence_ids"])=={r.evidence.id} for x in r.relationships)
        full=graph.snapshot()
        from core.services.evaluation import evaluate
        import csv
        support=next(e["support"][0] for _,_,e in full.edges(data=True)
                     if e["relationship_type"]=="CORROBORATES")
        left,right=support["event_ids"]
        with open("reference.csv","w",newline="") as f:
            w=csv.writer(f)
            w.writerow(["source_event_id","target_event_id","relationship_type","label"])
            w.writerow([left,right,"CORROBORATES",1])
            w.writerow([right,left,"CORROBORATES",0])
            w.writerow([right,left,"SPAWNED",1])
        score=evaluate(db,c.id,None,[],"reference.csv",full)
        assert score["confusion_matrix"]==[[1,0],[1,1]]
        with pytest.raises(ValueError):
            evaluate(db,c.id,r.evidence.id,[],"reference.csv",full)
        types={d["relationship_type"] for _,_,d in full.edges(data=True)}
        assert {"EXECUTED_AS","CONNECTED_TO","CORROBORATES","ACCESS_RECORDED"}<=types
        assert max(len(i["evidence_ids"]) for i in reconstruct_incidents(full))==5
        assert db.query(ForensicEvent).filter_by(source_type="windows_log",event_type="process_started").one().pid==32
        for _,_,e in full.edges(data=True):
            for s in e["support"]:
                assert set(s["fingerprints"])==set(s["evidence_ids"])


def test_no_guess_on_conflict():
    from types import SimpleNamespace
    from datetime import datetime,timedelta
    from core.services.investigation import process_match
    a=SimpleNamespace(host="A",timestamp=datetime(2020,1,1),pid=8,process="x.exe",
                      event_type="process_started",metadata_json={"process_guid":"AA"})
    for delta,host,guid in [(301,"A","AA"),(-1,"A","AA"),(2,"B","AA"),(2,"A","BB")]:
        other=SimpleNamespace(host=host, timestamp=a.timestamp+timedelta(seconds=delta),
                    pid=8,process="x.exe",event_type="connection",metadata_json={"process_guid":guid})
        assert not process_match(a,other)


def test_study_outputs():
    import csv
    root=Path(__file__).resolve().parents[1]/"evaluation"/"results"/"investigation"
    study=json.loads((root/"study.json").read_text())
    expected=None
    for i,row in enumerate(study["relationships"]):
        with (root/f"pairs-{i}.csv").open() as f:
            records=list(csv.DictReader(f))
        labels={(r["start"],r["activity"]):int(r["reference"]) for r in records}
        if expected is None:
            expected=labels
        assert expected==labels and len(labels)==len(records)
        predicted={(r["start"],r["activity"]) for r in records if r["prediction"]=="1"}
        for field,value in score_labels(labels,predicted).items():
            assert row[field]==value
    for row in study["scores"]:
        with (root/(row["method"].split()[0]+".csv")).open() as f:
            records=list(csv.DictReader(f))
        labels={r["ordinal"]:int(r["reference"]) for r in records}
        predicted={r["ordinal"] for r in records if r["prediction"]=="1"}
        for field,value in score_labels(labels,predicted).items():
            assert row[field]==value
