from pathlib import Path
import json
from urllib.request import urlopen
from urllib.error import HTTPError

import pytest
from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import QApplication, QInputDialog
from core.services.offline_analysis import run_offline_analysis
from core.services.evaluation import evaluate
from gui.main_window import MainWindow
from isolated import sandbox

ROOT=Path(__file__).resolve().parents[1]
app=QApplication.instance() or QApplication([])


@sandbox
def test_follow_upload_and_scope(monkeypatch):
    w=MainWindow()
    try:
        dashboard=w.evaluation.dashboard
        base=dashboard.url("study").rsplit("/",1)[0]+"/"
        def get(path):
            with urlopen(base+path, timeout=15) as r:
                return json.load(r)
        with pytest.raises(HTTPError):
            urlopen(base.split(dashboard.token)[0]+"summary")
        assert get("summary")["total"]==0
        assert b"Timeline" in urlopen(base+"study").read()
        assert b"comparison" in urlopen(base+"experiments").read()
        previous=get("version")
        def upload(path):
            r=run_offline_analysis(w.db,w.current_case.id,str(path),w.graph_db)
            assert r.success,r.error_message
            w.reload_case(r.evidence.id)
            return r
        demo=upload(ROOT/"datasets/demo/Demo-Evidence.json")
        report=get("summary")
        assert report["version"]!=previous
        assert report["total"]==11 and report["links"] and report["incidents"]
        assert not report["labels"] and not report["direct"][0]["labeled"]
        page=get("page?incident=0&page=0")
        assert page["rows"] and page["edges"]
        Path("labels.csv").write_text("event_id,label\n"+demo.events[0].id+",1\n")
        evaluate(w.db,w.current_case.id,w.evidence_id,w.cached_suspicious,"labels.csv",w.snapshot)
        dashboard.publish(w)
        assert get("summary")["direct"][0]["labeled"]==1
        Path("new.csv").write_text("timestamp,host,event_id,ground_truth\n2024-03-01T10:00:00Z,server,1102,1\n2024-03-01T10:02:00Z,server,4624,0\n")
        upload("new.csv")
        report=get("summary")
        assert report["total"]==2 and not report["manual"] and not report["links"]
        assert report["methods"][0]["confusion_matrix"]==[[1,0],[0,1]]
        assert get("page?incident=-1&page=0")["rows"][0]["host"]=="server"
        w.scope.setCurrentIndex(0)
        assert get("summary")["total"]==13
        monkeypatch.setattr(QInputDialog,"getText",lambda *a:("Another case",True))
        QThreadPool.globalInstance().waitForDone()
        app.processEvents()
        w.change_case(True)
        w=app.window
        assert get("summary")["total"]==0
        assert "Another case" in get("summary")["name"]
    finally:
        w.close()
