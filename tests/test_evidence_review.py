from pathlib import Path
from isolated import sandbox
from core.database import init_db, Case, SessionLocal
from core.services.graph import EvidenceGraph
from core.services.offline_analysis import run_offline_analysis
from core.services.suspicious import detect_suspicious_activity
from core.services.reconstruction import reconstruct_incidents


@sandbox
def test_windows_import():
    init_db()
    with SessionLocal() as db:
        case = Case(name="Windows")
        db.add(case)
        db.commit()
        graph = EvidenceGraph(case.id)
        path = Path("events.csv")
        path.write_text("TimeCreated,EventID,Computer,TargetUserName\n" + "".join(
            f"2024-01-01T00:0{i}:00Z,{code},PC,guest\n"
            for i, code in enumerate([4625, 4625, 4625, 1102, 7045])
        ) + "invalid,1102,PC,guest\n")
        result = run_offline_analysis(db, case.id, str(path), graph)
        assert result.success, result.error_message
        assert result.summary_dict()["coverage"] == 5 / 6
        assert result.current_hash == result.evidence.sha256_hash
        findings = detect_suspicious_activity(EvidenceGraph(case.id).snapshot())
        assert sorted(len(f["event_ids"]) for f in findings) == [1, 1, 3]
        assert not result.incidents


@sandbox
def test_mixed_support():
    graph = EvidenceGraph("mixed")
    link = dict(source=dict(id="a", type="Process"), target=dict(id="b", type="IP"),
                type="CONNECTED_TO", confidence=1, evidence_ids=["x"], fingerprints={"x":"abc"})
    for origin, ids in [("Recorded", ["2"]), ("Inferred", ["1","2"])]:
        graph.add_relationship(dict(link, origin=origin, event_ids=ids))
    graph.save()
    incident, = reconstruct_incidents(EvidenceGraph("mixed").snapshot())
    assert "Recorded" in incident["timeline"] and "Inferred" in incident["timeline"]
    assert incident["relationships"][0]["support"][0]["fingerprints"]["x"] == "abc"


DEMO_FILE = Path(__file__).resolve().parents[1] / ("datasets/demo/Demo-Evidence.json")


@sandbox
def test_demo_pdf():
    from core.services.report import export_case
    from core.services.integrity import calculate_sha256
    import pytest

    init_db()
    with SessionLocal() as db:
        case = Case(name="Demo <review>")
        db.add(case)
        db.commit()
        graph = EvidenceGraph(case.id)
        result = run_offline_analysis(db, case.id, str(DEMO_FILE), graph)
        assert result.success and result.events_stored == 11
        assert len(result.suspicious_activities) == 6
        assert len(result.incidents) == 2
        assert graph.graph.number_of_edges() == 3
        path = Path("case.pdf")
        digest = export_case(db, case.id, graph, path)
        assert path.read_bytes().startswith(b"%PDF-")
        assert digest == calculate_sha256(path)
        with pytest.raises(ValueError):
            export_case(db, case.id, graph, path)
