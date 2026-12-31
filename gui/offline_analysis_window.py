from gui.workspace import add_transition, FindingRow
from PySide6.QtWidgets import QProgressBar
from PySide6.QtCore import Qt
import os
from html import escape
from PySide6.QtWidgets import (
    QDialog,
    QVBoxLayout,
    QLabel,
    QTextEdit,
    QPushButton,
    QHBoxLayout,
    QTabWidget,
    QListWidget,
    QListWidgetItem,
)
from PySide6.QtCore import Slot, QThread, Signal
from PySide6.QtGui import QFont

from core.services.offline_analysis import OfflineAnalysisWorker, OfflineAnalysisResult
from gui.theme import STYLE
from gui.graph_view import InteractiveGraphWidget


class OfflineAnalysisDialog(QDialog):
    analysis_complete = Signal(object)  # Emits OfflineAnalysisResult

    def __init__(self, case_id, source_file_path, graph_db, actor, parent=None):
        super().__init__(parent)
        self.case_id = case_id
        self.source_file_path = source_file_path
        self.graph_db = graph_db
        self.actor = actor

        self.setWindowTitle("File analysis - " + os.path.basename(source_file_path))
        self.setStyleSheet(STYLE)
        self.resize(1010, 700)
        self.setMinimumSize(720, 480)

        self._offline_thread = None
        self._offline_worker = None
        self._result = None

        self.setup_ui()

    def setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20,18,20,18)
        layout.setSpacing(14)

        # Header
        header_layout = QHBoxLayout()
        header = QLabel("Evidence review")
        header.setFont(QFont("Segoe UI", 16, QFont.Weight.Bold))
        header.setObjectName("section")
        header_layout.addWidget(header)

        self.status_label = QLabel(f"File: {os.path.basename(self.source_file_path)}")
        self.status_label.setObjectName("hint")
        self.status_label.setMinimumWidth(0)
        self.status_label.setWordWrap(True)
        header_layout.addWidget(self.status_label, stretch=1)

        self.progress_label = QLabel("Initializing...")
        self.progress_label.setStyleSheet(
            "color: #086e68; font-weight: bold;"
        )
        self.progress_label.setTextFormat(Qt.PlainText)
        self.progress_label.setWordWrap(True)
        self.progress_label.setMaximumWidth(340)
        header_layout.addWidget(self.progress_label)
        layout.addLayout(header_layout)

        # Tab Widget
        self.progress = QProgressBar()
        self.progress.setRange(0,0)
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(4)
        layout.addWidget(self.progress)
        self.tabs = QTabWidget()
        add_transition(self.tabs)
        layout.addWidget(self.tabs, stretch=1)

        # Tab 1: Overview (Summary)
        self.summary_view = QTextEdit()
        self.summary_view.setReadOnly(True)
        self.summary_view.setHtml("<p style='color: gray;'>Analysis in progress...</p>")
        self.tabs.addTab(self.summary_view, "Overview")

        # Tab 2: Suspicious Events
        self.suspicious_list = QListWidget()
        self.suspicious_list.setMouseTracking(True)
        self.suspicious_list.setItemDelegate(FindingRow(self.suspicious_list))
        self.suspicious_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.tabs.addTab(self.suspicious_list, "Findings")

        # Tab 3: Evidence Graph
        self.graph_widget = InteractiveGraphWidget()
        self.tabs.addTab(self.graph_widget, "Evidence Graph")

        # Tab 4: Incident Reconstruction
        self.incident_view = QTextEdit()
        self.incident_view.setReadOnly(True)
        self.incident_view.setHtml(
            "<p style='color: gray;'>Waiting for analysis...</p>"
        )
        self.tabs.addTab(self.incident_view, "Incidents")

        # Footer
        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        self.btn_close = QPushButton("Close",objectName="primary")
        self.btn_close.clicked.connect(self.accept)
        self.btn_close.setEnabled(False)  # Disable until finished
        btn_layout.addWidget(self.btn_close)
        layout.addLayout(btn_layout)

    def done(self, code):
        if self._offline_thread and self._offline_thread.isRunning():
            return
        super().done(code)

    def start_analysis(self):
        self._offline_thread = QThread(self)
        self._offline_worker = OfflineAnalysisWorker(
            case_id=self.case_id,
            source_file_path=self.source_file_path,
            graph_db=self.graph_db,
            actor=self.actor,
        )
        self._offline_worker.moveToThread(self._offline_thread)

        self._offline_thread.started.connect(self._offline_worker.run)
        self._offline_worker.progress.connect(self.on_progress)
        self._offline_worker.analysis_complete.connect(self.on_complete)
        self._offline_worker.analysis_error.connect(self.on_error)

        self._offline_worker.analysis_complete.connect(self._offline_thread.quit)
        self._offline_worker.analysis_error.connect(self._offline_thread.quit)
        self._offline_thread.finished.connect(self._offline_worker.deleteLater)
        self._offline_thread.finished.connect(self.on_thread_finished)

        self._offline_thread.finished.connect(lambda: self.btn_close.setEnabled(True))
        self._offline_thread.start()

    @Slot(str)
    def on_progress(self, msg: str):
        self.progress_label.setText(msg)

    @Slot(object)
    def on_error(self, err: str):
        self.progress.hide()
        self.progress_label.clear()
        self.status_label.setText(f"<span style='color: red;'>ERROR: {escape(err)}</span>")
        self.summary_view.setHtml(f"<p style='color: red;'>{escape(err)}</p>")
        self.btn_close.setEnabled(True)

    @Slot(object)
    def on_complete(self, result: OfflineAnalysisResult):
        self.progress.hide()
        self.progress_label.clear()
        self._result = result
        if not result.success:
            if result.evidence:
                self.status_label.setText(
                    "<span style='color: #e67e22;'>Evidence preserved but analysis limited.</span>"
                )
            else:
                self.status_label.setText(
                    "<span style='color: red;'>Analysis failed.</span>"
                )
        else:
            self.status_label.setText(
                "<span style='color: #2e7d32;'>Analysis Complete.</span>"
            )

        self._render_summary(result)
        self._populate_suspicious_list(result)
        self._populate_graph(result)
        self._populate_incidents(result)

        self.btn_close.setEnabled(True)

        # Emit so main window can process the result
        self.analysis_complete.emit(result)

    def on_thread_finished(self):
        if self._offline_worker:
            # Qt releases the worker when its thread stops.
            self._offline_worker = None
        if self._offline_thread:
            self._offline_thread.deleteLater()
            self._offline_thread = None

    def _render_summary(self, result: OfflineAnalysisResult):
        info = result.summary_dict()
        coverage = info["coverage"]
        metrics = [
            ("Records read", result.records_read),
            ("Normalized", result.events_extracted),
            ("Rejected", info["records_failed"]),
            ("Coverage", f"{coverage:.2%}" if coverage is not None else "—"),
        ]
        def cards(values):
            cells = "".join(
                f'<td width="25%" bgcolor="#e8f3f6">{name}<br>'
                f'<span style="color:#075b70;font-size:21px"><b>{value}</b></span></td>'
                for name, value in values
            )
            return f'<table width="100%" cellspacing="4" cellpadding="10"><tr>{cells}</tr></table>'

        html = "<h2>Import quality</h2>" + cards(metrics)
        if result.evidence:
            html += "<h3>Preserved copy · " + escape(result.verification) + "</h3>"
            rows = [
                ("File", info["filename"]), ("Artifact", info["evidence_id"]),
                ("Format / source", f"{info['format_detected']} / {info['source_type_detected']}"),
                ("Acquired SHA-256", info["sha256"]), ("Rechecked SHA-256", result.current_hash),
            ]
            html += '<table cellpadding="4">' + "".join(
                f"<tr><td><b>{name}</b></td><td><code>{escape(str(value or '—'))}</code></td></tr>"
                for name, value in rows
            ) + "</table>"
        if result.success:
            html += "<h3>Analysis</h3>" + cards([
                ("Stored events", result.events_stored), ("Graph links", result.file_graph.number_of_edges()),
                ("File findings", len(result.suspicious_activities)), ("File incidents", len(result.incidents)),
            ])
            if getattr(result,"cross_matches",0):
                html += f"<p><b>{result.cross_matches} cross-file observations.</b> Select Entire case to inspect combined relationships and incidents.</p>"
            if not result.file_graph.number_of_edges():
                html += "<p>No supported file links. Check host identity, full paths, timestamps and matching process records. A single alert may have no related events.</p>"
            if result.streaming:
                html += "<p>Chunked import. Correlation uses up to 128 preceding events between chunks.</p>"
            else:
                html += "<p>" + " | ".join(
                    f"{key.replace('_',' ').title()} <b>{value}</b>"
                    for key,value in result.classification_counts.items()) + "</p>"
            if result.limited:
                html += "<p style='color:#a34410'>Analysis limit reached. Review a smaller interval before interpreting findings.</p>"
        else:
            html += f'<p style="color:#ac3030">{escape(result.error_message or "Analysis incomplete")}</p>'
        self.summary_view.setHtml(html)

    def _populate_suspicious_list(self, result: OfflineAnalysisResult):
        self.suspicious_list.clear()
        if not result.suspicious_activities:
            self.suspicious_list.addItem(
                "No suspicious activities detected in this file."
            )
            return

        for act in result.suspicious_activities:
            reason = act.get("reason", "Unknown")
            item_text = (
                f"{act.get('rule_name')}   ·   Score {act.get('score', 0):.2f}\n"
                f"{reason}\nEvents  {', '.join(act.get('event_ids', []))}"
            )
            item = QListWidgetItem(item_text)
            item.setData(Qt.UserRole, act)
            item.setToolTip(item_text)
            self.suspicious_list.addItem(item)

    def _populate_graph(self, result: OfflineAnalysisResult):
        if result.file_graph is None:
            return
        self.graph_widget.update_graph(
            result.file_graph, result.suspicious_activities, result.incidents, {}
        )

    def _populate_incidents(self, result: OfflineAnalysisResult):
        if not result.incidents:
            self.incident_view.setHtml(
                "<p style='color: #086e68;'>No correlated incidents found in this file.</p>"
            )
            return

        try:
            html = "<h3>Reconstructed Incidents</h3>"
            if len(result.incidents) > 40:
                html += "<p>Preview of the first 40 groups. Open Incidents in the workspace to review all groups.</p>"
            for inc in result.incidents[:40]:
                incident_id = inc.get("incident_id", "Unknown")
                status = inc.get("status", "Unknown")
                node_count = len(inc.get("nodes", []))
                timeline = inc.get("timeline", "No timeline available")

                if len(timeline) > 3000:
                    timeline = timeline[:3000] + "… [continued in the incident tree]"
                timeline_html = escape(timeline).replace("\n", "<br/>")

                html += "<div style='border: 1px solid #30363d; padding: 10px; margin-bottom: 10px;'>"
                html += f"<h4 style='color: #9b4817; margin-top: 0;'>{incident_id}</h4>"
                html += f"<p><b>Status:</b> {status} | <b>Nodes Involved:</b> {node_count}</p>"
                html += "<div style='background-color: #edf5f9; padding: 8px; font-family: Consolas;'>"
                html += f"{timeline_html}"
                html += "</div></div>"

            self.incident_view.setHtml(html)
        except Exception as e:
            self.incident_view.setHtml(
                f"<p style='color: red;'>Error rendering incidents: {str(e)}</p>"
            )
