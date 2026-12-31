import os
import time
from PySide6.QtWidgets import QApplication
from core.database import init_db, get_db, Case
from core.monitoring.manager import MonitoringManager
from core.services.integrity import verify_all_evidence

from isolated import sandbox


@sandbox
def test_phase1():
    app = QApplication.instance() or QApplication([])
    init_db()
    db = next(get_db())

    case = db.query(Case).first()
    if not case:
        case = Case(name="Test Case", description="Testing Phase 1")
        db.add(case)
        db.commit()

    print("Starting monitor...")
    monitor = MonitoringManager(case.id)
    monitor.start_all()
    monitor.collectors[0].event_captured.emit(
        dict(
            source_type="process",
            event_type="process_started",
            timestamp="2025-01-01T00:00:00Z",
            pid=7,
            process="fixture.exe",
        )
    )

    # Wait for 3 seconds to collect some events
    for _ in range(30):
        app.processEvents()
        time.sleep(0.1)

    monitor.shutdown()
    app.processEvents()
    print("Monitor stopped.")

    # Check if files were created
    evidence_dir = os.path.join("data", "evidence", str(case.id))
    files = os.listdir(evidence_dir)
    assert files
    with open(os.path.join(evidence_dir, files[0]), "ab") as f:
        f.write(b"tamper")
    results = verify_all_evidence(db, case.id)
    db.close()
    assert any(r["status"] == "MODIFIED" for r in results)


if __name__ == "__main__":
    test_phase1()
