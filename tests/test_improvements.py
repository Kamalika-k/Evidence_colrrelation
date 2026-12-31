from datetime import datetime, timedelta
from pathlib import Path
import hashlib
import json
import pytest
import networkx as nx
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from core.database import Base, AuditLog, EvidenceArtifact, ForensicEvent, Case, init_db, SessionLocal
from core.database.models import AuditSeal
from core.services.behavior import behavior_findings
from core.services.custody import receipt_file
from core.services.graph import EvidenceGraph
from core.services.offline_analysis import run_offline_analysis
from core.services.reconstruction import reconstruct_incidents
from core.services.readers import adapt
from isolated import sandbox


def test_external_receipt(tmp_path):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    path = tmp_path/"record"
    path.write_bytes(b"original")
    receipt = tmp_path/"receipt.json"
    with Session(engine) as db:
        item = EvidenceArtifact(case_id="c", filename="record", source_type="file",
            original_path=str(path), created_by="examiner", file_size=8,
            sha256_hash=hashlib.sha256(path.read_bytes()).hexdigest())
        db.add_all([item, AuditLog(actor="a",action="received",object_id="c")])
        db.commit()
        receipt_file(db,receipt,False)
        with pytest.raises(FileExistsError):
            receipt_file(db,receipt,False)
        db.add(AuditLog(actor="b",action="transfer",object_id="c"))
        db.commit()
        receipt_file(db,receipt,True)
        item.created_by="other"
        db.flush()
        with pytest.raises(ValueError, match="changed"):
            receipt_file(db,receipt,True)
        db.rollback()
        path.write_bytes(b"tampered")
        with pytest.raises(ValueError, match="missing or changed"):
            receipt_file(db,receipt,True)
        path.write_bytes(b"original")
        db.query(AuditSeal).delete()
        db.query(AuditLog).delete()
        db.commit()
        with pytest.raises(ValueError,match="rollback"):
            receipt_file(db,receipt,True)


def test_context_survives_chunks():
    def start(i, parent, image, guid, parent_guid, host="alpha"):
        return ForensicEvent(id=str(i), timestamp=datetime(2021,1,1)+timedelta(seconds=i),
            event_type="process_started",process=image,host=host,case_id="c",evidence_id="e",
            parent_process=parent,pid=i+1,metadata_json=dict(process_guid=guid,parent_process_guid=parent_guid))
    state={}
    assert behavior_findings([start(0,"wmiprvse.exe","cmd.exe","A","B")],state)
    assert not behavior_findings([start(5,"cmd.exe","whoami.exe","C","A","beta")],state)
    assert behavior_findings([start(8,"cmd.exe","whoami.exe","C","A")],state)
    assert not behavior_findings([start(130,"cmd.exe","whoami.exe","D","A")],state)


def test_connection_without_corroboration():
    graph=nx.MultiDiGraph()
    graph.add_edge("app","ip",origin="Recorded",relationship_type="CONNECTED_TO",event_ids=["one"])
    assert not reconstruct_incidents(graph,[])
    assert len(reconstruct_incidents(graph,[dict(event_ids=["one"])]))==1
    assert graph.number_of_edges()==1


@sandbox
def test_identity_join_and_drive():
    assert adapt(dict(ParentPath=r"\Apps",DriveLetter="D:",FileName="test.exe",
                      Created0x10="2025-01-01T12:00:00"))["path"]==r"D:\Apps\test.exe"
    init_db()
    with SessionLocal() as db:
        case=Case(name="Identity")
        db.add(case)
        db.commit()
        graph=EvidenceGraph(case.id)
        for i, fields in enumerate([
            dict(source_type="network",event_type="connection",ip="192.0.2.7",process_guid="abc"),
            dict(source_type="process",event_type="process_started",process="child.exe",pid=23,
                 parent_process_guid="abc",process_guid="def",parent_process="app.exe"),
            dict(source_type="process",event_type="process_started",process="app.exe",pid=22,process_guid="abc")
        ]):
            path=Path(f"input{i}.jsonl")
            path.write_text(json.dumps(dict(host="pc", timestamp=f"2025-01-01T12:00:0{3-i}",**fields))+"\n")
            r=run_offline_analysis(db,case.id,str(path),graph)
            assert r.success,r.error_message
        assert {"SPAWNED","CONNECTED_TO"} <= {d["relationship_type"] for _,_,d in graph.snapshot().edges(data=True)}

