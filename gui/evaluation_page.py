from html import escape
import json
from PySide6.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QPushButton,
                               QTextBrowser,QFileDialog,QMessageBox)
from core.services.evaluation import template, evaluate
from core.database import AuditLog, EvidenceArtifact


class EvaluationPage(QWidget):
    def __init__(self, window):
        super().__init__()
        from gui.dashboard import Dashboard
        self.dashboard = Dashboard()
        self.window = window
        layout = QVBoxLayout(self)
        bar = QHBoxLayout()
        for label, action in [("Save label template", self.save_template),
                              ("Score independent labels", self.score), ("Incident study", self.study), ("Experiments", self.experiments), ("Refresh", self.refresh)]:
            button = QPushButton(label)
            button.clicked.connect(action)
            bar.addWidget(button)
        layout.addLayout(bar)
        self.view = QTextBrowser()
        layout.addWidget(self.view)

    def open_dashboard(self,view):
        from PySide6.QtCore import QUrl
        from PySide6.QtGui import QDesktopServices
        try:
            if not self.dashboard.current:
                self.dashboard.publish(self.window)
            if not QDesktopServices.openUrl(QUrl(self.dashboard.url(view))):
                raise OSError("Cannot open the default browser.")
        except OSError as exc:
            QMessageBox.warning(self,"Local dashboard",str(exc))

    def study(self):
        self.open_dashboard("study")

    def experiments(self):
        self.open_dashboard("experiments")

    def save_template(self):
        w = self.window
        path,_ = QFileDialog.getSaveFileName(self,"New label template","labels.csv","CSV (*.csv)")
        if path:
            try:
                template(w.db,w.current_case.id,w.evidence_id,path)
                w.statusBar().showMessage("Label template saved",5000)
            except Exception as exc:
                QMessageBox.warning(self,"Template",str(exc))

    def score(self):
        w = self.window
        path,_ = QFileDialog.getOpenFileName(self,"Independent event or pair labels","","CSV (*.csv)")
        if path:
            try:
                evaluate(w.db,w.current_case.id,w.evidence_id,w.cached_suspicious,path,w.snapshot)
                self.dashboard.publish(w)
                self.refresh()
            except Exception as exc:
                w.db.rollback()
                QMessageBox.warning(self,"Cannot score labels",str(exc))

    def refresh(self):
        w = self.window
        files = {a.id:a.filename for a in w.scoped_query(EvidenceArtifact).filter(EvidenceArtifact.created_by!="system_monitor")}
        rows = w.db.query(AuditLog).filter(AuditLog.action=="IMPORT_METRICS",
                AuditLog.object_id.in_(files)).order_by(AuditLog.timestamp.desc())
        html = "<h2>Import quality</h2><p>Successful imports with recorded measurements. Coverage is the fraction of input records normalized.</p>"
        html += "<table width='100%' cellpadding='6'><tr bgcolor='#d5efed'>" + "".join(
            f"<th>{x}</th>" for x in ["File","Read","Stored","Unknown action","Rejected","Coverage","Seconds","CPU %","RSS MiB","Cross-file matches"])+"</tr>"
        count = 0
        for row in rows:
            m = json.loads(row.description)
            count += 1
            title = escape(files[row.object_id] or "") + (" (limited)" if m["limited"] else " (chunked)" if m["streamed"] else "")
            html += "<tr bgcolor='#f0f5f9'>" + "".join(f"<td>{x}</td>" for x in [
                title,m["read"],m["stored"],m.get("unknown","-"),m["read"]-m["stored"],format(m["stored"]/max(m["read"],1),".2%"),
                m["seconds"],m.get("cpu_percent","-"),m.get("rss_mib","-"),m["cross_matches"]])+"</tr>"
        html += "</table>"
        if not count:
            html += "<p>No measured imports yet. Older cases retain their original analysis.</p>"
        html += "<p>CPU % is process CPU time divided by elapsed time, relative to one core. RSS measures application memory at import completion. Chunked analysis uses limited history. Limited means a result cap was reached. Cross-file matches appear in Entire case.</p>"
        html += "<h2>Event-level evaluation</h2><p>Save the template and independently label each event 1 for suspicious or 0 for benign. Leave unknowns blank. A positive prediction means at least one rule cited that event. Only labeled events are scored.</p>"
        score = w.db.query(AuditLog).filter_by(object_id=w.evidence_id or w.current_case.id,action="LABEL_SCORE").order_by(AuditLog.timestamp.desc()).first()
        if score:
            values = json.loads(score.description)
            html += f"<h3>Last evaluation / {score.timestamp} UTC</h3><p>Re-score after changing the evidence or rules.</p>"
            html += ("<h3>Confusion matrix</h3><table cellpadding='7' bgcolor='#edf5f9'>"
                     "<tr><th>Actual / predicted</th><th>Benign</th><th>Suspicious</th></tr>"
                     f"<tr><th>Benign</th><td>TN {values['TN']}</td><td>FP {values['FP']}</td></tr>"
                     f"<tr><th>Suspicious</th><td>FN {values['FN']}</td><td>TP {values['TP']}</td></tr></table>")
            if "comparison" in values:
                html += "<h3>Case comparison</h3><p>Record rules seed one-hop expansion through shared entities in the existing evidence graph. Temporal expansion also requires events within 300 seconds. The existing graph may already contain time restrictions. The main score above uses all application findings.</p>"
                html += "<table cellpadding='5'><tr><th>Method</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>TN</th><th>FP</th><th>FN</th><th>TP</th></tr>"
                for name, result in values["comparison"].items():
                    html += "<tr><td>"+escape(name)+"</td>"
                    for metric in ("accuracy","precision","recall","F1","TN","FP","FN","TP"):
                        number = result[metric]
                        display = "N/A" if number is None else (f"{number:.2%}" if isinstance(number,float) else str(number))
                        html += f"<td>{display}</td>"
                    html += "</tr>"
                html += "</table>"
            for k,v in values.items():
                if k in ("comparison","confusion_matrix"):
                    continue
                html += f"<b>{escape(k)}</b> &nbsp; {escape(str(v if v is not None else 'Undefined'))}<br>"
        else:
            html += "<p>Precision, recall and F1 require independent labels.</p>"
        html += ("<h2>Relationship accuracy</h2><p>Score independent labels also accepts CSV columns "
                 "source_event_id, target_event_id, relationship_type, label. Use ordered source records "
                 "from the JSON report and include negative candidate pairs. Only labeled pairs are scored.</p>")
        pair = w.db.query(AuditLog).filter_by(object_id=w.evidence_id or w.current_case.id,
                action="RELATIONSHIP_SCORE").order_by(AuditLog.timestamp.desc()).first()
        if pair:
            result=json.loads(pair.description)
            html += f"<p>Last pair review {pair.timestamp} UTC · Re-score after changes.</p>"
            html += "<table cellpadding='6'><tr><th>Actual / predicted</th><th>No link</th><th>Link</th></tr>"
            html += f"<tr><th>No link</th><td>TN {result['TN']}</td><td>FP {result['FP']}</td></tr>"
            html += f"<tr><th>Link</th><td>FN {result['FN']}</td><td>TP {result['TP']}</td></tr></table>"
            for name in ("labeled","accuracy","precision","recall","F1","unscored_predictions","labels_sha256"):
                html += f"<br>{name} &nbsp; {result[name] if result[name] is not None else 'Undefined'}"
        self.view.setHtml(html)
