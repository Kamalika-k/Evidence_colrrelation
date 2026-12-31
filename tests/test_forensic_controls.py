from core.database.models import AuditLog, check_chain
from core.database import Base
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from core.monitoring.removable import changes
from core.services.normalization import normalize_records
from core.services.readers import mapped_rows
from core.services.reconstruction import reconstruct_incidents
import networkx as nx


def test_audit_mutation_and_deletion():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        rows = [AuditLog(actor="tester", action="transfer", object_id=str(i)) for i in range(3)]
        db.add_all(rows)
        db.commit()
        assert check_chain(db).startswith("3 verified")
        rows[1].description = "altered"
        db.commit()
        assert "mismatch at entry 2" in check_chain(db)
        db.delete(rows[0])
        db.commit()
        assert "mismatch at entry 1" in check_chain(db)


def test_replaced_volume():
    assert list(changes({"E":"one"}, {"E":"two"})) == [
        ("E","one","volume_removed"), ("E","two","volume_mounted")]


def test_windows_export(tmp_path):
    path = tmp_path / "log.csv"
    path.write_text("TimeCreated;EventID;Computer;NewProcessID;NewProcessName\n2025-05-01T12:00:00Z;4688;host;0xff;app.exe\n", encoding="utf-16")
    event, = normalize_records(mapped_rows(path,"CSV"),"windows_log","case","file")
    assert (event.event_type,event.pid,event.process)==("process_started",255,"app.exe")


def test_session_boundaries():
    graph = nx.MultiDiGraph()
    matches = [dict(event_ids=[str(i)], evidence_ids=["file"], flow=["TCP",["a","b"]],
                    start_time=f"2026-01-01T12:{minute}:00") for i,minute in enumerate(["01","01","03"])]
    graph.add_edge("a","b",support=matches,relationship_type="PACKET_TO")
    assert sorted(len(i["event_ids"]) for i in reconstruct_incidents(graph,[])) == [1,2]
