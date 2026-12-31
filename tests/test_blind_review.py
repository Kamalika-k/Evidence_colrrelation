import csv
import json
from pathlib import Path
from datetime import datetime
import pytest
import dpkt
from isolated import sandbox
from core.database import SessionLocal, init_db, Case, ForensicEvent
from core.services.evaluation import evaluate, template, score_labels
from core.services.offline_analysis import run_offline_analysis
from core.services.graph import EvidenceGraph
from core.services.report import export_case


def setup_case(db):
    init_db()
    case = Case(name="QA")
    db.add(case)
    db.commit()
    return case, EvidenceGraph(case.id)


@sandbox
def test_schema_and_independent_labels():
    with SessionLocal() as db:
        c,g=setup_case(db)
        Path("a.tsv").write_text("Observed At\tEventCode\tComputerName\n1700000000000\t4698\tbox\nwrong\t1\tbox\n")
        r=run_offline_analysis(db,c.id,"a.tsv",g)
        assert r.success and r.records_read==2 and r.events_stored==1
        assert r.events[0].host=="box" and r.events[0].timestamp.year==2023
        assert r.suspicious_activities[0]["technique"]=="T1053.005"
        template(db,c.id,None,"labels.csv")
        with pytest.raises(ValueError):
            evaluate(db,c.id,None,r.suspicious_activities,"labels.csv")
        labels=Path("labels.csv")
        labels.write_text(labels.read_text().replace(",,",",1,"))
        result = evaluate(db,c.id,None,r.suspicious_activities,labels,g.snapshot())
        assert result["F1"] == result["accuracy"] == 1
        assert result["confusion_matrix"] == [[0,0],[0,1]]
        assert all(m["TP"]==1 for m in result["comparison"].values())
        labels.write_text("event_id,label\nother,1\n")
        with pytest.raises(ValueError):
            evaluate(db,c.id,None,[],labels)
        assert score_labels(dict(a=1,b=0,c=1,d=0),{"a","b"})["F1"]==0.5
        assert score_labels(dict(a=0),set())["precision"] is None


@sandbox
def test_cross_and_isolation():
    with SessionLocal() as db:
        c,g=setup_case(db)
        for i,guid in enumerate(["aa","bb","aa"]):
            row=dict(timestamp=f"2025-03-01T10:00:0{i}Z",process=dict(name="review.exe",pid=21,guid=guid),
                     host=dict(name="WS"),event=dict(action="process_start" if i==0 else "connection"))
            if i:
                row["destination"]=dict(ip="192.0.2.4",port=443)
            name=f"{i}.jsonl"
            Path(name).write_text(json.dumps(row)+"\nmalformed\n")
            r=run_offline_analysis(db,c.id,name,g)
            assert r.success and r.records_read==2 and r.events_stored==1,r.error_message
            assert all(len(set(m["evidence_ids"]))==1 for _,_,d in r.file_graph.edges(data=True) for m in d["support"])
            linked=[m for _,_,d in g.graph.edges(data=True) for m in d["support"] if len(set(m["evidence_ids"]))>1]
            assert len(linked)==int(i==2)
        export_case(db,c.id,g,"trial.json")
        assert len(json.loads(Path("trial.json").read_text())["timeline"])==3


@sandbox
def test_packet_formats():
    with SessionLocal() as db:
        c,g=setup_case(db)
        packet=dpkt.ethernet.Ethernet(data=dpkt.ip.IP(src=bytes([192,0,2,1]),dst=bytes([192,0,2,2]),
                    p=17,data=dpkt.udp.UDP(sport=23000,dport=53,data=b"")))
        for kind in ("pcap","pcapng"):
            path=Path("capture."+kind)
            with path.open("wb") as f:
                writer=getattr(dpkt,kind).Writer(f)
                writer.writepkt(bytes(packet),ts=1700000000)
            result=run_offline_analysis(db,c.id,str(path),g)
            assert result.success,result.error_message
            assert result.relationships[0]["type"]=="PACKET_TO"
            assert db.query(ForensicEvent).filter_by(evidence_id=result.evidence.id).one().port==53
            assert not result.suspicious_activities


@sandbox
def test_batch_ui():
    from test_workflows import app, wait_until
    from gui.main_window import MainWindow
    w=MainWindow()
    try:
        Path("first.csv").write_text("Timestamp,EventID,Host\n2025-01-02,4702,A\n")
        Path("second.csv").write_text("Timestamp,EventID,Host\n2025-01-03,7045,B\n")
        w.import_batch(["first.csv","second.csv","missing.csv"])
        wait_until(lambda:not w.busy)
        assert w.pages.currentWidget()==w.evaluation
        assert "first.csv" in w.evaluation.view.toPlainText()
        assert w.live_stream.count()==2
        assert "missing.csv" in w.batch_box.detailedText()
        w.batch_box.close()
    finally:
        w.close()


@sandbox
def test_stream_boundaries_and_export():
    with SessionLocal() as db:
        c,g=setup_case(db)
        rows = [{"timestamp":1700000000+i,"event_type":"file_accessed","host":"H"} for i in range(1100)]
        for i in range(498,501):
            rows[i].update(source_type="windows_log",event_id=4625,user="tester")
        Path("large.json").write_text(json.dumps({"data":rows}),encoding="utf-8-sig")
        r=run_offline_analysis(db,c.id,"large.json",g)
        assert r.success and r.streaming and r.events_stored==1100,r.error_message
        assert len(r.suspicious_activities)==1
        export_case(db,c.id,g,"all.json")
        assert len(json.loads(Path("all.json").read_text())["timeline"])==1100
        export_case(db,c.id,g,"short.txt")
        assert "first 500 events" in Path("short.txt").read_text(encoding="utf8")


@sandbox
def test_behavior_and_negative_control():
    with SessionLocal() as db:
        c,g=setup_case(db)
        records=[
            dict(timestamp="2026-05-06",event_type="process_started",process="cmd.exe",parent_process="excel.exe"),
            dict(timestamp="2026-05-07",event_type="process_started",process="notepad.exe",parent_process="excel.exe"),
            dict(timestamp="2026-05-08",event_type="registry_modified",path=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\NewAgent")]
        Path("review.json").write_text(json.dumps(records))
        r=run_offline_analysis(db,c.id,"review.json",g)
        assert len(r.suspicious_activities)==2,r.error_message
        assert r.events[1].id not in {i for f in r.suspicious_activities for i in f["event_ids"]}
