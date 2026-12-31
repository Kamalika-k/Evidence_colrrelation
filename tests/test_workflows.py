import json
from pathlib import Path
import time
from datetime import datetime
import pytest
from PySide6.QtWidgets import QApplication
from PySide6.QtCore import QThreadPool
from core.database import (
    SessionLocal,
    Case,
    AuditLog,
    EvidenceArtifact,
    ForensicEvent,
    init_db,
)
from core.services.normalization import parse_iso_datetime
from core.services.graph import EvidenceGraph
from core.services.offline_analysis import run_offline_analysis
from core.services.report import export_case
from core.services.integrity import verify_all_evidence
from gui.main_window import MainWindow
from gui.offline_analysis_window import OfflineAnalysisDialog
from isolated import sandbox
import test_csv_and_imports, test_sysmon_adapter, test_offline_analysis

app = QApplication.instance() or QApplication([])
fixture = Path(__file__).resolve().parents[1] / ("datasets/demo/test_sysmon.json")


def wait_until(predicate):
    deadline = time.monotonic() + 10
    while not predicate():
        app.processEvents()
        time.sleep(0.01)
        assert time.monotonic() < deadline


def test_csv():
    assert test_csv_and_imports.main() == 0


def test_sysmon():
    test_sysmon_adapter.run_test()


def test_offline():
    assert test_offline_analysis.main() == 0


def test_time():
    assert parse_iso_datetime("2026-03-03T05:30:00+05:30") == datetime(2026, 3, 3)
    with pytest.raises(ValueError):
        parse_iso_datetime("badrow")


@sandbox
def test_custody():
    init_db()
    with SessionLocal() as db:
        c, other = Case(name="case"), Case(name="private")
        db.add_all([c, other])
        db.commit()
        db.add(AuditLog(actor="a", action="secret", object_id=other.id))
        graph = EvidenceGraph(c.id)
        src = Path("events.log")
        src.write_text("2026-01-02T11:30:00Z event_type=login user=alex host=pc")
        result = run_offline_analysis(db, c.id, str(src), graph)
        assert result.success and result.events_stored == 1
        copy = Path(result.evidence.original_path)
        assert copy.read_bytes() == src.read_bytes()
        digest = export_case(db, c.id, graph, "report.json")
        assert len(digest) == 64
        report = json.loads(Path("report.json").read_text())
        assert report["integrity"][0]["status"] == "VALID"
        assert not any(a["action"] == "secret" for a in report["audit_before_export"])
        with pytest.raises(ValueError):
            export_case(db, c.id, graph, "report.json")
        copy.write_bytes(b"changed")
        assert verify_all_evidence(db, c.id)[0]["status"] == "MODIFIED"
        copy.unlink()
        assert verify_all_evidence(db, c.id)[0]["status"] == "UNVERIFIABLE"
        assert (
            db.query(AuditLog).filter_by(action="INTEGRITY_STATUS_CHANGED").count() == 2
        )


@sandbox
def test_desktop():
    w = MainWindow()
    w.show()
    try:
        d = OfflineAnalysisDialog(
            w.current_case.id, str(fixture), w.graph_db, "tester", w
        )
        d.start_analysis()
        wait_until(lambda: d._offline_thread is None)
        assert d._result.success
        w.reload_case()
        assert w.live_stream.count() == d._result.events_stored > 0
        assert w.incident_view.topLevelItemCount()
        root = w.incident_view.topLevelItem(0)
        root.setExpanded(True)
        assert root.childCount() >= 3
        w.incident_filter.setText("no-such-incident-XYZ")
        assert root.isHidden()
        w.incident_filter.clear()
        assert not root.isHidden()
        w.search.setText("type:never-a-real-event")
        assert w.live_stream.item(0).isHidden()
        w.search.clear()
        assert all(r["event_ids"] for r in w.graph_db.get_all_edges())
        assert len(w.evidence_classifications) == w.live_stream.count()
        for index in range(7):
            w.nav.button(index).click()
            assert w.pages.currentIndex() == index
        w.navigate(1)
        w.search.setText("nomatch-12345678")
        assert w.live_stream.item(0).isHidden()
        assert not w.timeline_list.item(0).isHidden()
        w.search.clear()
        w.on_event_clicked(w.live_stream.item(0))
        assert "sha256_hash" in w.event_details_view.toPlainText()
        w.back.click()
        assert w.pages.currentIndex() == 1
        w.graph_widget.filter_combo.setCurrentText("NETWORK")
        wait_until(lambda: not w.graph_widget._is_layout_running)
        assert w.graph_widget.scene.items()
        w.verify_integrity()
        wait_until(lambda: not w.busy)
        assert w.integrity_table.item(0, 4).text() == "VALID"
        w.run_check("result.json")
        wait_until(lambda: not w.busy)
        assert Path("result.json").is_file()
        import json as report_json
        report = report_json.loads(Path("result.json").read_text(encoding="utf8"))
        assert report["summary"]["timeline_records"] == len(report["timeline"])
        assert report["summary"]["integrity_exceptions"] == 0
    finally:
        w.close()
    w = MainWindow()
    try:
        assert w.live_stream.count() and w.snapshot.number_of_edges()
    finally:
        w.close()
        QThreadPool.globalInstance().waitForDone()
        app.processEvents()


@sandbox
def test_live_shutdown():
    w = MainWindow()
    try:
        for i in range(20):
            w.monitor.collectors[0].event_captured.emit(
                dict(
                    source_type="network",
                    event_type="connection",
                    timestamp="2026-01-02T11:30:00Z",
                    pid=17,
                    process="test.exe",
                    ip="192.0.2.4",
                    port=80 + i,
                )
            )
    finally:
        w.close()
    with SessionLocal() as db:
        assert (
            db.query(ForensicEvent).count() == db.query(EvidenceArtifact).count() == 20
        )
        assert db.query(AuditLog).filter_by(action="LIVE_CAPTURE").count() == 20
        assert (
            len(EvidenceGraph(w.current_case.id).get_all_edges()[0]["event_ids"]) == 20
        )


@pytest.mark.parametrize("family", ["Chromium", "Firefox"])
@sandbox
def test_browser(family):
    import sqlite3
    from core.services.report_parser import parse_report

    path = "History" if family == "Chromium" else "places.sqlite"
    db = sqlite3.connect(path)
    if family == "Chromium":
        db.executescript(
            "CREATE TABLE urls(id,url,title); CREATE TABLE visits(id,url,visit_time); INSERT INTO urls VALUES(1,'https://example.org','demo'); INSERT INTO visits VALUES(7,1,11644473601000000);"
        )
    else:
        db.executescript(
            "CREATE TABLE moz_places(id,url,title); CREATE TABLE moz_historyvisits(id,place_id,visit_date); INSERT INTO moz_places VALUES(1,'https://example.org','demo'); INSERT INTO moz_historyvisits VALUES(7,1,1000000);"
        )
    db.close()
    original = Path(path).read_bytes()
    result = parse_report(path)
    assert result.records[0]["timestamp"] == "1970-01-01T00:00:01Z"
    assert result.records[0]["browser"] == family
    assert original == Path(path).read_bytes()


@sandbox
def test_real_files():
    from core.monitoring.filesystem import FilesystemCollector

    folder = Path("watched").absolute()
    folder.mkdir()
    c = FilesystemCollector("test", [str(folder)])
    events = []
    c.event_captured.connect(events.append)
    c.start_monitoring()
    try:
        wait_until(lambda: c.observer and c.observer.is_alive())
        f = folder / "MixedCase.txt"
        f.write_text("a")
        wait_until(lambda: any(e["event_type"] == "file_created" for e in events))
        f.write_text("b")
        new = f.rename(folder / "Renamed.txt")
        wait_until(lambda: any(e["event_type"] == "file_moved" for e in events))
        new.unlink()
        wait_until(lambda: any(e["event_type"] == "file_deleted" for e in events))
        assert any(e["event_type"] == "file_modified" for e in events)
        assert any(
            e.get("old_path") == str(f) and e["path"] == str(new) for e in events
        )
    finally:
        c.stop_monitoring()
        c.wait()


@sandbox
def test_process_and_loopback():
    import subprocess, socket, sys
    from core.monitoring.network import NetworkCollector
    from core.monitoring.process import ProcessCollector

    processes = ProcessCollector("test", 0.1)
    network = NetworkCollector("test", 0.1)
    events = []
    for c in (processes, network):
        c.event_captured.connect(events.append)
        c.start_monitoring()
    child = None
    try:
        time.sleep(0.4)
        child = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(15)"])
        wait_until(
            lambda: any(
                e.get("pid") == child.pid and e["event_type"] == "process_started"
                for e in events
            )
        )
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            with socket.create_connection(server.getsockname()) as client:
                assert client.getpeername() == server.getsockname()
                with server.accept()[0]:
                    wait_until(
                        lambda: any(
                            e.get("ip") == "127.0.0.1"
                            and e.get("port") == server.getsockname()[1]
                            for e in events
                        )
                    )
        child.terminate()
        child.wait()
        wait_until(
            lambda: any(
                e.get("pid") == child.pid and e["event_type"] == "process_terminated"
                for e in events
            )
        )
    finally:
        if child and child.poll() is None:
            child.terminate()
            child.wait()
        for c in (processes, network):
            c.stop_monitoring()
            c.wait()


@sandbox
def test_evtx_adapter(monkeypatch):
    import importlib
    from core.services.report_parser import parse_report

    class FakeLog:
        def __init__(self, path):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def records(self):
            return [self]

        def timestamp(self):
            return datetime(2025, 1, 1)

        def xml(self):
            return '<Event xmlns="urn:test"><System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>3</EventID><Computer>PC</Computer></System><EventData><Data Name="DestinationIp">192.0.2.9</Data><Data Name="ProcessId">91</Data></EventData></Event>'

    monkeypatch.setattr(importlib.import_module("Evtx.Evtx"), "Evtx", FakeLog)
    Path("events.evtx").touch()
    event = parse_report("events.evtx").records[0]
    assert (event["event_type"], event["pid"], event["ip"]) == (
        "connection",
        91,
        "192.0.2.9",
    )


@sandbox
def test_restart_monitoring_and_case_switch(monkeypatch):
    from PySide6.QtWidgets import QInputDialog
    from core.monitoring.filesystem import FilesystemCollector

    w = MainWindow()
    w.show()
    folder = Path("watched").absolute()
    folder.mkdir()
    collector = next(
        c for c in w.monitor.collectors if isinstance(c, FilesystemCollector)
    )
    collector.monitored_dirs = [str(folder)]
    try:
        for i in range(2):
            w.start_monitoring()
            wait_until(lambda: collector.observer and collector.observer.is_alive())
            (folder / f"proof{i}.txt").write_text("event")
            wait_until(
                lambda: (
                    w.db.query(ForensicEvent).filter_by(file=f"proof{i}.txt").count()
                    > 0
                )
            )
            w.stop_monitoring()
        assert w.live_stream.count() >= 2
        monkeypatch.setattr(
            QInputDialog, "getText", lambda *args: ("New investigation", True)
        )
        w.change_case(True)
        new = app.window
        try:
            assert (
                new.current_case.name == "New investigation"
                and not new.live_stream.count()
            )
        finally:
            new.close()
    finally:
        if w.isVisible():
            w.close()


@sandbox
def test_malformed_preserved():
    init_db()
    with SessionLocal() as db:
        case = Case(name="bad data")
        db.add(case)
        db.commit()
        Path("bad.json").write_text('{"timestamp":"unknown","event_type":"login"}')
        r = run_offline_analysis(db, case.id, "bad.json", EvidenceGraph(case.id))
        assert not r.success and r.events_stored == 0
        assert (
            Path(r.evidence.original_path).read_bytes() == Path("bad.json").read_bytes()
        )
        assert verify_all_evidence(db, case.id)[0]["status"] == "VALID"


@sandbox
def test_file_scope():
    w = MainWindow()
    try:
        case = w.current_case.id
        first = run_offline_analysis(w.db, case, str(fixture), w.graph_db)
        assert first.success and first.incidents
        file = Path("clear.csv")
        file.write_text("TimeCreated,EventID,Computer\n2024-01-01T01:02:03Z,1102,PC\n")
        second = run_offline_analysis(w.db, case, str(file.resolve()), w.graph_db)
        assert second.success and len(second.suspicious_activities) == 1
        assert not second.incidents and not second.file_graph
        w.reload_case(second.evidence.id)
        assert w.live_stream.count() == 1 and not w.snapshot
        assert w.integrity_table.rowCount() == 1
        w.run_check("single.json")
        wait_until(lambda: not w.busy)
        report = json.loads(Path("single.json").read_text())
        assert len(report["timeline"]) == len(report["artifacts"]) == 1
        assert not report["incidents"] and first.evidence.id not in str(report)
        w.scope.setCurrentIndex(0)
        assert w.snapshot.number_of_edges() and w.cached_incidents
        w.scope.setCurrentIndex(w.scope.findData(second.evidence.id))
        wait_until(lambda: not w.graph_widget._is_layout_running)
        assert not w.graph_widget.scene.items()
    finally:
        w.close()


@sandbox
def test_workspace_shortcuts_and_transitions():
    from PySide6.QtWidgets import QPushButton
    w = MainWindow()
    try:
        w.show()
        app.processEvents()
        cards = w.findChildren(QPushButton, "metric")
        assert len(cards) == 5
        next(b for b in cards if b.accessibleName() == "Findings").click()
        assert w.pages.currentIndex() == 2
        w.focus_search()
        assert w.pages.currentIndex() == 1
        w.details({"finding":{"reason":"<test>","score":0.7}})
        assert "<test>" in w.detail_summary.toPlainText()
        assert w.detail_tabs.currentIndex() == 0
        w.escape_details()
        assert w.pages.currentIndex() == 1
        for i in range(24):
            w.navigate(i % 8)
        wait_until(lambda: not w.pages.graphicsEffect().isEnabled())
        assert w.pages.currentIndex() == 7
    finally:
        w.close()


@sandbox
def test_dataset_viewer():
    w = MainWindow()
    try:
        w.show()
        w.nav.button(8).click()
        viewer=w.viewer
        path=Path("faculty.jsonl")
        records=[json.dumps(dict(timestamp=1700000000+i, user="examiner", event_type="login",
                                 original_field=f"Row-{i:03}")) for i in range(123)]
        path.write_text("\n".join(records+["invalid record"]))
        original=path.read_bytes()
        viewer.open_path(path)
        wait_until(lambda:viewer.complete)
        assert viewer.table.rowCount()==100 and viewer.next.isEnabled()
        viewer.next.click()
        wait_until(lambda:viewer.table.rowCount()==24)
        viewer.search.setText("ROW-120")
        viewer.reset_page()
        wait_until(lambda:viewer.table.rowCount()==1)
        assert "Row-120" in viewer.source.toPlainText()
        viewer.search.clear()
        viewer.filter.setCurrentIndex(viewer.filter.findData("__unmapped__"))
        viewer.reset_page()
        wait_until(lambda:"invalid record" in viewer.source.toPlainText())
        viewer.open_path(fixture)
        wait_until(lambda:viewer.complete)
        assert len(viewer.records)==6
        assert w.db.query(EvidenceArtifact).count()==0
        assert w.db.query(ForensicEvent).count()==0
        assert path.read_bytes()==original
        viewer.clear()
        wait_until(lambda:not viewer.jobs)
        assert viewer.library.isVisible()
    finally:
        w.close()
