from gui.workspace import FindingRow, metric, event_panel, summary_html, add_transition, settings
from PySide6.QtWidgets import QTabWidget
from PySide6.QtGui import QShortcut, QKeySequence
from PySide6.QtCore import QCoreApplication, QEvent, QMetaObject, QThreadPool
from PySide6.QtWidgets import (
    QLineEdit,
    QInputDialog,
    QTreeWidget,
    QTreeWidgetItem,
    QApplication,
)
from core.database import SessionLocal, AuditLog
from core.services.suspicious import detect_suspicious_activity
from core.services.report import export_case, audit_rows, fields
import json
import os
from PySide6.QtWidgets import (
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QPushButton,
    QLabel,
    QFrame,
    QListWidget,
    QTableWidget,
    QTableWidgetItem,
    QStackedWidget, QButtonGroup, QMenu,
    QHeaderView,
    QTextEdit,
    QComboBox,
    QFileDialog,
    QMessageBox,
)
from PySide6.QtCore import Qt, QTimer, Slot, QThread
from PySide6.QtGui import QFont, QColor

from core.database import init_db, Case
from core.database.models import ForensicEvent, EvidenceArtifact
from core.services.graph import EvidenceGraph
from core.services.reconstruction import reconstruct_incidents
from core.monitoring.manager import MonitoringManager
from core.services.classification import ClassificationEngine
from core.services.correlation import CorrelationWorker
from core.services.offline_analysis import OfflineAnalysisResult
from gui.offline_analysis_window import OfflineAnalysisDialog
from gui.theme import STYLE
from gui.graph_view import InteractiveGraphWidget
from PySide6.QtCore import Signal


class MainWindow(QMainWindow):
    batch_ready = Signal(list)

    def __init__(self, case_id=None):
        super().__init__()
        self.setWindowTitle("Evidence-Backed Forensic Monitor")
        self.setMinimumSize(920, 570)

        # Initialize Database
        init_db()
        self.db = SessionLocal()

        self.current_case = (
            self.db.get(Case, case_id)
            if case_id
            else self.db.query(Case).order_by(Case.created_at.desc()).first()
        )
        if not self.current_case:
            self.current_case = Case(
                name="Default Case", description="Live Monitoring Case"
            )
            self.db.add(self.current_case)
            self.db.commit()

        self.setWindowTitle(f"Forensic Monitor  |  {self.current_case.name}")
        self.graph_db = EvidenceGraph(self.current_case.id)
        self.classification_engine = ClassificationEngine()

        self.is_monitoring = False
        self.event_buffer = []
        self.cached_suspicious = []
        self.cached_incidents = []
        self.graph_version = 0

        # Setup Monitoring Manager
        self.monitor = MonitoringManager(self.current_case.id)
        self.monitor.event_processed.connect(self.on_new_event)

        # Setup Correlation Worker
        self.correlation_thread = QThread()
        self.correlation_worker = CorrelationWorker(self.current_case.id, self.graph_db)
        self.correlation_worker.moveToThread(self.correlation_thread)
        self.correlation_thread.start()

        self.correlation_worker.correlations_found.connect(self.on_correlations_found)
        self.correlation_worker.graph_updated.connect(self.on_graph_updated)
        self.correlation_worker.suspicious_updated.connect(self.on_suspicious_updated)
        self.correlation_worker.incidents_updated.connect(self.on_incidents_updated)

        self.batch_ready.connect(self.correlation_worker.process_batch)

        self.evidence_classifications = {}

        # Offline analysis state
        self._current_offline_result: OfflineAnalysisResult = None

        self.setup_ui()

        # Setup timer for periodic UI stat polling
        self.update_timer = QTimer(self)
        self.update_timer.timeout.connect(lambda: self.poll_stats() if self.is_monitoring and not self.busy else None)
        self.update_timer.start(2000)

        # Setup timer for UI event stream batching
        self.ui_refresh_timer = QTimer(self)
        self.ui_refresh_timer.timeout.connect(self.process_event_buffer)
        self.ui_refresh_timer.start(500)

        self.busy = False
        self.monitor.failed.connect(self.show_error)
        self.correlation_worker.analysis_error.connect(self.show_error)
        self.reload_case()

    @Slot(str)
    def show_error(self, message):
        self.statusBar().showMessage(message)
        self.audit_view.insertPlainText(message + "\n")

    @property
    def evidence_id(self):
        return self.scope.currentData()

    def scoped_query(self, model):
        query = self.db.query(model).filter_by(case_id=self.current_case.id)
        if self.evidence_id is not None:
            key = model.id if model is EvidenceArtifact else model.evidence_id
            query = query.filter(key == self.evidence_id)
        return query

    def reload_case(self, selected=None):
        self.db.expire_all()
        if selected is None:
            selected = self.evidence_id
        self.scope.blockSignals(True)
        self.scope.clear()
        self.scope.addItem("Entire case", None)
        files = self.db.query(EvidenceArtifact).filter_by(case_id=self.current_case.id).filter(
            EvidenceArtifact.created_by != "system_monitor"
        ).order_by(EvidenceArtifact.collection_timestamp.desc())
        for artifact in files:
            self.scope.addItem(f"{artifact.filename}  /  {artifact.id[:8]}", artifact.id)
        self.scope.setCurrentIndex(max(0, self.scope.findData(selected)) if selected else 0)
        self.scope.blockSignals(False)
        self.scope.setToolTip(self.scope.currentText())
        self.event_details_view.clear()
        self.detail_summary.clear()
        self.navigate(self.nav.checkedId())
        self.graph_widget.scene.clear()
        self.graph_widget.details_pane.setPlainText("Select a node or edge to view details.")
        self.graph_widget.filter_combo.blockSignals(True)
        self.graph_widget.filter_combo.setCurrentIndex(0)
        self.graph_widget.filter_combo.blockSignals(False)
        self.snapshot = self.graph_db.snapshot(self.evidence_id)
        self.cached_suspicious = detect_suspicious_activity(self.snapshot)
        self.cached_incidents = reconstruct_incidents(
            self.snapshot, self.cached_suspicious
        )
        self.live_stream.clear()
        self.timeline_list.clear()
        events = (
            self.scoped_query(ForensicEvent)
            .order_by(ForensicEvent.timestamp.desc())
            .limit(2000)
            .all()
        )
        self.add_events(reversed(events))
        self.on_graph_updated(self.snapshot)
        self.populate_integrity_table()
        self.show_audit()

    def drain(self):
        self.monitor.stop_all()
        QCoreApplication.sendPostedEvents(None, QEvent.MetaCall)
        while self.event_buffer:
            self.process_event_buffer()
        QMetaObject.invokeMethod(
            self.correlation_worker, "barrier", Qt.BlockingQueuedConnection
        )
        QCoreApplication.sendPostedEvents(None, QEvent.MetaCall)
        try:
            self.graph_db.save()
        except OSError as exc:
            QMessageBox.warning(self, "Graph save failed", str(exc))

    def closeEvent(self, event):
        if getattr(self, "busy", False):
            event.ignore()
            return
        self.evaluation.dashboard.close()
        self.viewer.shutdown()
        self.update_timer.stop()
        self.ui_refresh_timer.stop()
        if self.is_monitoring:
            self.stop_monitoring()
        else:
            self.drain()
        self.monitor.shutdown()
        self.correlation_thread.quit()
        self.correlation_thread.wait()
        self.db.close()
        super().closeEvent(event)

    def change_case(self, create):
        if create:
            name, ok = QInputDialog.getText(self, "New case", "Case name")
            if not ok or not name.strip():
                return
            case = Case(name=name.strip())
            self.db.add(case)
            self.db.flush()
            self.db.add(
                AuditLog(
                    actor="investigator",
                    action="CASE_CREATED",
                    object_id=case.id,
                    description=case.name,
                )
            )
            self.db.commit()
        else:
            cases = {f"{c.name}  •  {c.id}": c for c in self.db.query(Case)}
            choice, ok = QInputDialog.getItem(
                self, "Open case", "Case", list(cases), 0, False
            )
            if not ok:
                return
            case = cases[choice]
        if case.id != self.current_case.id:
            app = QApplication.instance()
            app.window = MainWindow(case.id)
            # Keep open study tabs connected when changing the desktop case.
            previous = self.evaluation.dashboard
            self.evaluation.dashboard = app.window.evaluation.dashboard
            app.window.evaluation.dashboard = previous
            previous.publish(app.window)
            app.window.show()
            self.close()
            self.deleteLater()

    def choose_folder(self):
        from core.monitoring.filesystem import FilesystemCollector

        path = QFileDialog.getExistingDirectory(self, "Watch a folder recursively")
        if path:
            for c in self.monitor.collectors:
                if isinstance(c, FilesystemCollector):
                    c.monitored_dirs = [path]
            self.statusBar().showMessage("Watching on next start • " + path)

    def show_audit(self):
        self.audit_view.setPlainText(
            "\n\n".join(
                f"{r.timestamp} UTC   {r.action}   {r.actor}\n{r.object_id}\n{r.description}"
                for r in audit_rows(self.db, self.current_case.id, self.evidence_id).limit(500)
            )
        )

    def export_report(self):
        path, selected = QFileDialog.getSaveFileName(
            self, "Export case to a new file", "case-report", "PDF report (*.pdf);;Readable report (*.txt);;JSON (*.json)"
        )
        if path:
            if not os.path.splitext(path)[1]:
                path += next(ext for ext in (".pdf", ".txt", ".json") if ext in selected)
            self.run_check(path)

    checked = Signal(object)
    batch_done = Signal(object)
    progress_text = Signal(str)

    def import_batch(self, paths):
        from core.services.offline_analysis import run_offline_analysis
        case_id = self.current_case.id
        self.busy = True
        self.centralWidget().setEnabled(False)

        self.activity.show()
        self.case_menu.setEnabled(False)
        def work():
            summaries = []
            for i,path in enumerate(paths,1):
                name = os.path.basename(path)
                try:
                    with SessionLocal() as db:
                        self.progress_text.emit(f"Importing {i}/{len(paths)}  {name}")
                        r = run_offline_analysis(db,case_id,path,self.graph_db,
                            progress_cb=lambda step: self.progress_text.emit(f"{i}/{len(paths)}  {name} · {step}"))
                        status = (f"{r.events_stored}/{r.records_read} events, {len(r.suspicious_activities)} findings"
                                  if r.success else r.error_message)
                        if r.limited:
                            status += " (limited)"
                        summaries.append(f"{name}   {status}")
                except Exception as exc:
                    summaries.append(f"{name}   Failed: {exc}")
            self.batch_done.emit(summaries)

        QThreadPool.globalInstance().start(work)

    @Slot(object)
    def finish_batch(self, summaries):
        self.activity.hide()
        self.case_menu.setEnabled(not self.is_monitoring)
        self.busy = False
        self.centralWidget().setEnabled(True)
        self.scope.blockSignals(True)
        self.scope.setCurrentIndex(0)
        self.scope.blockSignals(False)
        self.search.clear()
        self.event_filter_combo.setCurrentIndex(0)
        self.reload_case()
        self.navigate(7)
        self.statusBar().showMessage(f"Batch finished. Reviewed {len(summaries)} files.")
        box = QMessageBox(self)
        box.setWindowTitle("Batch results")
        box.setTextFormat(Qt.PlainText)
        box.setText("\n".join(summaries[:8]))
        box.setDetailedText("\n".join(summaries))
        box.open()
        self.batch_box = box


    def run_check(self, path=None):
        from core.services.integrity import verify_all_evidence

        case_id = self.current_case.id
        evidence_id = self.evidence_id
        self.busy = True
        self.centralWidget().setEnabled(False)
        self.case_menu.setEnabled(False)
        self.activity.show()
        self.statusBar().showMessage("Verifying evidence and preparing report…" if path else "Checking evidence…")

        def work():
            try:
                with SessionLocal() as db:
                    result = (
                        export_case(db, case_id, self.graph_db, path, evidence_id)
                        if path
                        else verify_all_evidence(db, case_id, evidence_id)
                    )
            except Exception as exc:
                result = exc
            self.checked.emit(result)

        QThreadPool.globalInstance().start(work)

    @Slot(object)
    def checked_result(self, result):
        self.activity.hide()
        self.busy = False
        self.centralWidget().setEnabled(True)
        self.case_menu.setEnabled(not self.is_monitoring)
        self.db.expire_all()
        self.show_audit()
        if isinstance(result, Exception):
            message = str(result) or type(result).__name__
            if isinstance(result, PermissionError):
                message += " Close the file in other applications and check folder permissions."
            self.show_error(message)
            QMessageBox.warning(self, "Verification or export failed", message)
        elif isinstance(result, str):
            self.populate_integrity_table()
            self.statusBar().showMessage("Export SHA-256  " + result)
        else:
            self.statusBar().showMessage(
                f"Verified {len(result)} artifacts • {sum(r['status'] != 'VALID' for r in result)} exceptions"
            )
            self.fill_integrity(result)

    def setup_ui(self):
        from gui.navigation import nav_icon
        self.setStyleSheet(STYLE)
        self.resize(1210, 755)
        self.checked.connect(self.checked_result)
        self.batch_done.connect(self.finish_batch)
        from PySide6.QtWidgets import QProgressBar
        self.activity = QProgressBar()
        self.activity.setRange(0, 0)
        self.activity.setFixedWidth(150)
        self.statusBar().addPermanentWidget(self.activity)
        self.activity.hide()
        self.progress_text.connect(lambda text: self.statusBar().showMessage(text))
        root = QWidget()
        self.setCentralWidget(root)
        shell = QHBoxLayout(root)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)
        rail = QFrame()
        rail.setObjectName("rail")
        rail.setFixedWidth(210)
        shell.addWidget(rail)
        side = QVBoxLayout(rail)
        side.setContentsMargins(14, 15, 14, 12)
        side.setSpacing(3)
        side.addWidget(QLabel("Forensic Monitor", objectName="brand"))
        side.addSpacing(6)
        side.addWidget(QLabel("CURRENT CASE", objectName="caption"))
        self.case_menu = QMenu(self)
        self.case_menu.addAction("New case", lambda: self.change_case(True))
        self.case_menu.addAction("Open case", lambda: self.change_case(False))
        self.case_menu.addAction("Watch folder...", self.choose_folder)
        self.case_menu.addAction("Export report...", self.export_report)
        self.case_menu.addSeparator()
        motion = self.case_menu.addAction("Reduce motion")
        motion.setCheckable(True)
        motion.setChecked(settings.value("reduceMotion", False, type=bool))
        motion.toggled.connect(lambda checked: settings.setValue("reduceMotion", checked))
        self.case_button = QPushButton(objectName="caseButton")
        self.case_button.setMenu(self.case_menu)
        name = self.current_case.name
        self.case_button.setText(self.case_button.fontMetrics().elidedText(
            name, Qt.ElideRight, 143).replace("&", "&&"))
        self.case_button.setToolTip(name + "  •  New or open case")
        side.addWidget(self.case_button)
        side.addSpacing(8)
        side.addWidget(QLabel("INVESTIGATION", objectName="caption"))
        self.nav = QButtonGroup(self)
        self.pages = QStackedWidget()
        add_transition(self.pages)
        self.titles = ["Overview", "Events", "Findings", "Evidence graph",
                       "Incidents", "Integrity", "Audit log", "Evaluation", "Dataset viewer"]
        for i in (0,8,1,2,3,4,5,6,7):
            name = self.titles[i]
            button = QPushButton(nav_icon(i), name)
            button.setObjectName("nav")
            button.setCheckable(True)
            button.setCursor(Qt.PointingHandCursor)
            self.nav.addButton(button, i)
            side.addWidget(button)
        self.nav.idClicked.connect(self.navigate)
        side.addStretch()
        self.status_label = QLabel("Monitoring idle")
        side.addWidget(self.status_label)
        self.btn_start = QPushButton("Start monitoring", objectName="monitor")
        self.btn_stop = QPushButton("Stop monitoring", objectName="stop")
        self.btn_start.clicked.connect(self.start_monitoring)
        self.btn_stop.clicked.connect(self.stop_monitoring)
        self.btn_stop.hide()
        side.addWidget(self.btn_start)
        side.addWidget(self.btn_stop)

        work = QVBoxLayout()
        work.setContentsMargins(26, 20, 26, 22)
        work.setSpacing(16)
        shell.addLayout(work, 1)
        top = QHBoxLayout()
        self.back = QPushButton("‹  Back")
        self.back.clicked.connect(lambda: self.navigate(self.nav.checkedId()))
        top.addWidget(self.back)
        self.heading = QLabel(objectName="heading")
        top.addWidget(self.heading)
        top.addStretch()
        self.export_button = QPushButton("Export report")
        self.export_button.clicked.connect(self.export_report)
        self.btn_offline = QPushButton("+  Import evidence", objectName="primary")
        self.btn_offline.setToolTip("Select one or more evidence files")
        self.btn_offline.clicked.connect(self.on_offline_evidence_clicked)
        top.addWidget(self.export_button)
        top.addWidget(self.btn_offline)
        work.addLayout(top)
        self.scope_row = QWidget()
        scope_bar = QHBoxLayout(self.scope_row)
        scope_bar.setContentsMargins(0,0,0,0)
        scope_bar.addWidget(QLabel("Evidence scope", objectName="hint"))
        self.scope = QComboBox()
        self.scope.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.scope.setMinimumContentsLength(16)
        self.scope.currentIndexChanged.connect(lambda _: self.reload_case())
        scope_bar.addWidget(self.scope, 1)
        self.scope.setAccessibleName("Evidence included in views and exports")
        self.scope.setMaximumWidth(510)
        self.scope.setMinimumWidth(210)
        scope_bar.addStretch()
        self.quick_search = QPushButton("Find events    Ctrl+F",objectName="link")
        self.quick_search.clicked.connect(self.focus_search)
        scope_bar.addWidget(self.quick_search)
        work.addWidget(self.scope_row)
        work.addWidget(self.pages, 1)

        def page():
            widget = QWidget()
            layout = QVBoxLayout(widget)
            layout.setContentsMargins(0, 0, 0, 0)
            layout.setSpacing(12)
            self.pages.addWidget(widget)
            return layout

        overview = page()
        stats = QHBoxLayout()
        stats.setSpacing(12)
        self.lbl_evidence = self.create_stat_widget("Artifacts", "0", stats)
        self.lbl_events = self.create_stat_widget("Events", "0", stats)
        self.lbl_suspicious = self.create_stat_widget("Findings", "0", stats)
        self.lbl_relations = self.create_stat_widget("Graph links", "0", stats)
        self.lbl_incidents = self.create_stat_widget("Incidents", "0", stats)
        overview.addLayout(stats)
        recent = QHBoxLayout()
        recent.addWidget(QLabel("Recent activity", objectName="section"))
        recent.addStretch()
        self.recent_count = QLabel(objectName="hint")
        recent.addWidget(self.recent_count)
        all_events = QPushButton("View all events",objectName="link")
        all_events.clicked.connect(lambda: self.navigate(1))
        recent.addWidget(all_events)
        overview.addLayout(recent)
        self.timeline_panel, self.timeline_list = event_panel(self.on_event_clicked)
        self.empty = QLabel("No events in this case yet.\nImport evidence or start monitoring to populate the timeline.", objectName="empty")
        self.empty.setAlignment(Qt.AlignCenter)
        overview.addWidget(self.empty, 1)
        overview.addWidget(self.timeline_panel, 1)

        events = page()
        filter_layout = QHBoxLayout()
        self.event_filter_combo = QComboBox()
        self.event_filter_combo.addItems(
            [
                "ALL EVENTS",
                "USER ACTIVITY",
                "BACKGROUND",
                "SUSPICIOUS",
                "CORRELATED",
                "UNKNOWN",
                "INCIDENT RELATED",
            ]
        )
        for i in range(self.event_filter_combo.count()):
            self.event_filter_combo.setItemText(i,self.event_filter_combo.itemText(i).capitalize())
        self.event_filter_combo.setCurrentIndex(0)
        self.event_filter_combo.currentTextChanged.connect(self.apply_event_filter)
        filter_layout.addWidget(self.event_filter_combo)
        self.search = QLineEdit()
        self.search.setPlaceholderText('Search terms, "exact phrase" or host:PC user:alex ip:10.0')
        self.search_delay = QTimer(self)
        self.search_delay.setSingleShot(True)
        self.search_delay.timeout.connect(self.apply_event_filter)
        self.search.textChanged.connect(lambda: self.search_delay.start(180)
                                        if self.live_stream.count() > 250 else self.apply_event_filter())
        self.search.returnPressed.connect(self.apply_event_filter)
        filter_layout.addWidget(self.search)
        self.search.setClearButtonEnabled(True)
        events.addLayout(filter_layout)
        self.event_summary = QLabel(objectName="hint")
        events.addWidget(self.event_summary)
        self.event_panel, self.live_stream = event_panel(self.on_event_clicked)
        events.addWidget(self.event_panel,1)
        self.no_matches = QLabel("No matching events. Clear the search or change the filter.",objectName="empty")
        self.no_matches.setAlignment(Qt.AlignCenter)
        events.addWidget(self.no_matches,1)
        self.find_shortcut = QShortcut(QKeySequence.Find,self)
        self.find_shortcut.activated.connect(self.focus_search)
        self.escape_shortcut = QShortcut(QKeySequence("Esc"),self)
        self.escape_shortcut.activated.connect(self.escape_details)
        findings = page()
        findings.addWidget(QLabel("Select a rule match to review its supporting events and artifacts.", objectName="hint"))
        self.suspicious_list = QListWidget()
        self.suspicious_list.setMouseTracking(True)
        self.suspicious_list.setItemDelegate(FindingRow(self.suspicious_list))
        self.suspicious_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.suspicious_list.itemClicked.connect(self.on_suspicious_clicked)
        self.suspicious_list.itemActivated.connect(self.on_suspicious_clicked)
        findings.addWidget(self.suspicious_list)
        self.graph_widget = InteractiveGraphWidget()
        self.pages.addWidget(self.graph_widget)
        incidents = page()
        incidents.addWidget(QLabel("Expand an incident, then double-click a relationship or event ID to inspect its records.", objectName="hint"))
        self.incident_view = QTreeWidget()
        self.incident_view.setHeaderLabels(["Incident / relationship", "Details"])
        self.incident_view.itemActivated.connect(self.inspect_support)
        self.incident_view.setToolTip("Double-click a relationship or event ID to inspect its source records.")
        self.incident_view.setColumnWidth(0, 250)
        self.incident_view.setAlternatingRowColors(True)
        self.incident_view.setUniformRowHeights(True)
        self.incident_view.itemExpanded.connect(self.expand_incident)
        self.incident_filter = QLineEdit()
        self.incident_filter.setClearButtonEnabled(True)
        self.incident_filter.setPlaceholderText("Filter incidents by ID, status, date or entity")
        self.incident_filter.textChanged.connect(self.filter_incidents)
        incidents.addWidget(self.incident_filter)
        self.incident_view.header().setStretchLastSection(False)
        self.incident_view.header().setSectionResizeMode(
            1, QHeaderView.ResizeToContents
        )
        incidents.addWidget(self.incident_view)
        integrity_layout = page()
        tools = QHBoxLayout()
        tools.addWidget(QLabel("Compare acquired and current SHA-256 hashes.", objectName="hint"))
        tools.addStretch()
        self.btn_verify = QPushButton("Verify integrity")
        self.btn_verify.clicked.connect(self.verify_integrity)
        custody = QPushButton("Chain of custody")
        custody.clicked.connect(self.show_custody)
        tools.addWidget(custody)
        tools.addWidget(self.btn_verify)
        integrity_layout.addLayout(tools)
        self.integrity_table = QTableWidget(0, 6)
        self.integrity_table.setHorizontalHeaderLabels(
            ["Evidence ID", "Source", "Original Hash", "Current Hash", "Status", "Time"]
        )
        self.integrity_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.Stretch
        )
        self.integrity_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.integrity_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.Interactive
        )
        self.integrity_table.horizontalHeader().setStretchLastSection(True)
        self.integrity_table.verticalHeader().hide()
        for col, width in enumerate([115, 185, 145, 145, 112, 160]):
            self.integrity_table.setColumnWidth(col, width)
        integrity_layout.addWidget(self.integrity_table)
        audit = page()
        refresh = QPushButton("Refresh audit")
        refresh.clicked.connect(self.show_audit)
        audit.addWidget(refresh, 0, Qt.AlignRight)
        self.audit_view = QTextEdit(readOnly=True)
        audit.addWidget(self.audit_view)
        from gui.evaluation_page import EvaluationPage
        self.evaluation = EvaluationPage(self)
        self.pages.addWidget(self.evaluation)
        from gui.dataset_viewer import DatasetViewer
        self.viewer = DatasetViewer(self)
        self.pages.addWidget(self.viewer)
        self.event_details_view = QTextEdit(readOnly=True)
        self.event_details_view.setFont(QFont("Consolas", 10))
        self.detail_tabs = QTabWidget()
        self.detail_summary = QTextEdit(readOnly=True)
        self.detail_tabs.addTab(self.detail_summary,"Summary")
        self.detail_tabs.addTab(self.event_details_view,"Full JSON")
        self.pages.addWidget(self.detail_tabs)
        self.navigate(0)

    def focus_search(self):
        if self.pages.currentWidget() is self.viewer:
            self.viewer.search.setFocus()
            self.viewer.search.selectAll()
            return
        self.navigate(1)
        self.search.setFocus()
        self.search.selectAll()

    def escape_details(self):
        if self.pages.currentWidget() is self.detail_tabs:
            self.navigate(self.nav.checkedId())
        elif self.viewer.search.hasFocus():
            self.viewer.search.clear()
        elif self.search.hasFocus():
            self.search.clear()

    def navigate(self, index):
        self.nav.button(index).setChecked(True)
        self.pages.setCurrentIndex(index)
        self.heading.setText(self.titles[index])
        self.back.hide()
        self.quick_search.setVisible(index != 1)
        for widget in (self.scope_row, self.btn_offline, self.export_button):
            widget.setVisible(index != 8)
        if index == 8:
            self.viewer.refresh()

        if index == 7:
            self.evaluation.refresh()
        if index == 5 and self.is_monitoring:
            self.populate_integrity_table()
        if index == 6:
            self.show_audit()
        if index == 3 and getattr(self, "graph_dirty", False):
            self.refresh_graph_view()
        if index == 3 and self.graph_widget.scene.items():
            graph = self.graph_widget
            graph.view.fitInView(graph.scene.itemsBoundingRect(), Qt.KeepAspectRatio)

    def create_stat_widget(self, title, value, parent_layout):
        destination = {"Artifacts":5,"Events":1,"Findings":2,"Graph links":3,"Incidents":4}
        return metric(title,value,parent_layout,destination[title],self.navigate)

    def start_monitoring(self):
        self.scope.setCurrentIndex(0)
        self.scope.setEnabled(False)
        self.evaluation.setEnabled(False)
        self.case_menu.setEnabled(False)
        self.btn_verify.setEnabled(False)
        self.btn_offline.setEnabled(False)
        self.export_button.setEnabled(False)
        self.is_monitoring = True
        self.status_label.setText("Monitoring active")
        self.status_label.setStyleSheet(
            "color: #6ce4ca;"
        )
        self.btn_start.setEnabled(False)
        self.btn_stop.show()
        self.btn_start.hide()
        self.case_button.setEnabled(False)
        self.record_action("MONITOR_STARTED")
        self.statusBar().showMessage("Monitoring started. Waiting for activity.", 4000)
        self.monitor.start_all()

    def record_action(self, action):
        self.db.add(
            AuditLog(
                actor="investigator",
                action=action,
                object_id=self.current_case.id,
                description="Live monitoring",
            )
        )
        self.db.commit()

    def stop_monitoring(self):
        self.is_monitoring = False
        self.scope.setEnabled(True)
        self.evaluation.setEnabled(True)
        self.status_label.setText("Monitoring idle")
        self.status_label.setStyleSheet(
            "color: #b2c4d6;"
        )
        self.btn_start.setEnabled(True)
        self.btn_stop.hide()
        self.btn_start.show()
        self.case_button.setEnabled(True)
        self.statusBar().showMessage("Monitoring stopped.", 4000)
        self.drain()
        self.record_action("MONITOR_STOPPED")
        self.case_menu.setEnabled(True)
        self.btn_verify.setEnabled(True)
        self.btn_offline.setEnabled(True)
        self.export_button.setEnabled(True)
        self.reload_case()

    def apply_event_filter(self):
        text = self.event_filter_combo.currentText().upper()
        import re
        self.search_delay.stop()
        terms, filters = [], []
        aliases = {"type":"event_type", "source":"source_type", "evidence":"evidence_id",
                   "date":"timestamp", "event":"id"}
        for word in re.findall(r'(?:[^\s"]|"[^"]*")+', self.search.text().casefold()):
            word = word.replace('"','')
            name, sep, value = word.partition(":")
            name = aliases.get(name, name)
            if sep and value and name in ForensicEvent.__table__.columns:
                filters.append((name,value))
            else:
                terms.append(word)
        related = {i for inc in self.cached_incidents for i in inc.get("event_ids", [])}
        visible = 0
        for view in (self.live_stream,):
            for i in range(view.count()):
                item = view.item(i)
                event = item.data(Qt.UserRole)
                if not event:
                    continue
                cls = self.evidence_classifications.get(event.id, "UNKNOWN")
                match = (
                    text == "ALL EVENTS"
                    or (text == "INCIDENT RELATED" and event.id in related)
                    or cls.replace("_", " ").removesuffix(" ACTIVITY")
                    == text.removesuffix(" ACTIVITY")
                )
                key = item.data(Qt.UserRole + 1)
                match = (match and all(term in key for term in terms) and
                         all(value in str(getattr(event,name)).casefold() for name,value in filters))
                if item.isHidden() == match:
                    item.setHidden(not match)
                visible += int(not item.isHidden())
        self.event_panel.setVisible(bool(visible))
        self.no_matches.setVisible(not visible)
        self.event_summary.setText(f"Showing {visible:,} of {self.live_stream.count():,} recent entries")

    def add_events(self, events):
        from PySide6.QtWidgets import QListWidgetItem

        for ev in events:
            desc = (
                ev.process
                or ev.file
                or ev.ip
                or ev.device_id
                or ev.domain
                or ev.user
                or ""
            )
            action = ev.event_type.replace("_", " ").capitalize()
            label = f"{ev.timestamp:%Y-%m-%d %H:%M:%S}      {action}      {desc}"
            key = json.dumps(fields(ev), default=str, ensure_ascii=False).casefold()
            for view, limit in ((self.live_stream, 2000), (self.timeline_list, 500)):
                item = QListWidgetItem(label)
                item.setData(Qt.UserRole, ev)
                item.setToolTip(label)
                item.setData(Qt.UserRole + 1, key + ' ' + action.casefold())
                view.insertItem(0, item)
                if view.count() > limit:
                    removed = view.takeItem(limit)
                    if view is self.live_stream:
                        self.evidence_classifications.pop(removed.data(Qt.UserRole).id, None)

    @Slot(object)
    def on_new_event(self, event):
        self.event_buffer.append(event)

    def process_event_buffer(self):
        if self.event_buffer:
            if len(self.classification_engine._cache) > 2500:
                self.classification_engine.clear_cache()
            batch = self.event_buffer[:100]
            del self.event_buffer[:100]
            if self.event_buffer:
                QTimer.singleShot(25, self.process_event_buffer)
            self.add_events(batch)
            for event in batch:
                self.classify(event)
            if self.search.text() or self.event_filter_combo.currentIndex():
                self.apply_event_filter()
            else:
                self.event_panel.show()
                self.no_matches.hide()
                self.event_summary.setText(f"{self.live_stream.count():,} recent entries")
            self.batch_ready.emit(batch)

    def classify(self, event):
        cls = self.classification_engine.classify_event(
            event, self.snapshot, self.cached_suspicious, self.graph_version
        )
        self.evidence_classifications[event.id] = cls["classification"]

    def on_correlations_found(self, relationships):
        self.graph_version += 1

    def on_suspicious_updated(self, suspicious):
        self.cached_suspicious = suspicious

    def on_incidents_updated(self, incidents):
        self.cached_incidents = incidents

    @Slot(object)
    def on_graph_updated(self, graph_snapshot):
        self.snapshot = graph_snapshot
        self.evaluation.dashboard.publish(self)
        self.classification_engine.clear_cache()
        self.evidence_classifications.clear()
        for i in range(self.live_stream.count()):
            event = self.live_stream.item(i).data(Qt.UserRole)
            if event:
                self.classify(event)
        self.apply_event_filter()
        self.graph_dirty = True
        if not self.is_monitoring or self.pages.currentIndex() == 3:
            self.refresh_graph_view()
        self.update_incidents_ui()
        if not self.is_monitoring:
            self.poll_stats()

    def refresh_graph_view(self):
        self.graph_dirty = False
        self.graph_widget.update_graph(
            self.snapshot, self.cached_suspicious, self.cached_incidents,
            self.evidence_classifications,
        )

    def update_incidents_ui(self):
        # We don't update graph widget here directly, it's done via on_graph_updated

        all_suspicious = self.cached_suspicious

        # Update suspicious feed
        self.suspicious_list.clear()
        self.nav.button(2).setText(f"Findings   {len(all_suspicious)}")
        if not all_suspicious:
            self.suspicious_list.addItem("No rule matches in this selection.")
        for act in all_suspicious:
            reason = ((act.get("technique") or "")+"  "+act.get("reason", "")).strip()
            nodes = ", ".join(str(n) for n in act.get("nodes", []))
            score = act.get("score", 0)
            when = ("Event UTC  " + act["event_time"].replace("T", " ") if act.get("event_time")
                    else "Analyzed UTC  " + act.get("timestamp", "")[:19].replace("T", " "))
            item_text = (
                f"{act['rule_name']}    •    Score {score:.2f}\n"
                f"{when}  {act.get('host') or ''}\n"
                f"Reason: {reason}\n"
                f"{nodes}"
            )
            from PySide6.QtWidgets import QListWidgetItem

            item = QListWidgetItem(item_text.strip())
            item.setToolTip(item_text.strip())
            item.setData(Qt.UserRole, act)
            self.suspicious_list.addItem(item)

        if not self.is_monitoring:
            self.incident_filter.clear()
        self.incident_view.clear()
        if not self.cached_incidents:
            QTreeWidgetItem(self.incident_view, ["No incidents", "No linked events in this selection. Check Findings for individual alerts."])
        self.incident_rows = {}
        for inc in sorted(self.cached_incidents, key=lambda x:x.get("start_time") or ""):
            when = str(inc.get("start_time",""))[:19].replace("T"," ")
            parent = QTreeWidgetItem(self.incident_view, [
                f"{inc['incident_id']}   {when}", f"{inc['status']}   ·   {len(inc['event_ids'])} events"])
            parent.setForeground(1, QColor("#ac5413" if inc.get("suspicious_activities") else "#14766c"))
            parent.setChildIndicatorPolicy(QTreeWidgetItem.ChildIndicatorPolicy.ShowIndicator)
            parent.setData(0, Qt.UserRole+1, inc["incident_id"])
            self.incident_rows[inc["incident_id"]] = inc
            parent.setData(0, Qt.UserRole+2, " ".join([parent.text(0),parent.text(1),
                *(str(n.get("id")) for n in inc["nodes"])]).casefold())
        self.filter_incidents()

    def filter_incidents(self):
        query = self.incident_filter.text().strip().casefold()
        for i in range(self.incident_view.topLevelItemCount()):
            item = self.incident_view.topLevelItem(i)
            item.setHidden(query not in (item.data(0,Qt.UserRole+2) or ""))

    def expand_incident(self, parent):
        inc = self.incident_rows.get(parent.data(0, Qt.UserRole+1))
        if not inc or parent.childCount():
            return
        QTreeWidgetItem(parent, ["Time range · UTC", f"{inc['start_time']} → {inc['end_time']}"])
        QTreeWidgetItem(parent, ["Grouping", inc["reconstruction_reason"]])
        for finding in inc["suspicious_activities"]:
            QTreeWidgetItem(parent, ["Finding", finding["rule_name"]]).setData(0, Qt.UserRole, finding)
        for r in sorted(inc["relationships"],key=lambda x:x.get("start_time") or "~"):
            stamp = str(r.get("start_time") or "Undated").replace("T"," ")
            action = r["relationship_type"].replace("_"," ").title()
            child = QTreeWidgetItem(parent,[stamp, f"{action}   ·   {r['source']} → {r['target']}"])
            child.setData(0, Qt.UserRole, r)
            origins = sorted({entry.get("origin") or "Unknown" for entry in r.get("support", [])})
            QTreeWidgetItem(child, ["Basis", " + ".join(origins) or "Legacy link"])
            QTreeWidgetItem(child, ["Confidence", str(r.get("confidence","Unknown"))])
            for reason in r.get("reasons", []):
                QTreeWidgetItem(child, ["Reason", reason]).setToolTip(1,reason)
            for key in ("event_ids", "evidence_ids"):
                for value in r.get(key, []):
                    row = QTreeWidgetItem(child, [key, value])
                    if key == "event_ids":
                        row.setData(0, Qt.UserRole, {"event_ids": [value]})

    def supporting_records(self, item):
        ids = item.get("event_ids", [])
        return [
            fields(e) for e in self.scoped_query(ForensicEvent)
            .filter(ForensicEvent.case_id == self.current_case.id, ForensicEvent.id.in_(ids))
            .order_by(ForensicEvent.timestamp, ForensicEvent.id)
        ]

    def inspect_support(self, item, column):
        link = item.data(0, Qt.UserRole)
        if link:
            self.details({"relationship": link, "records": self.supporting_records(link)})

    def poll_stats(self):
        # Update summary statistics lightly

        # Don't do heavy DB queries on the main thread for count,
        # instead just run quick counts.
        # SQLite handles simple count(*) fast enough, but we should not do it if it freezes.
        # For small DBs it's fine.
        event_count = self.scoped_query(ForensicEvent).count()
        ev_count = self.scoped_query(EvidenceArtifact).count()

        if (
            self.is_monitoring
            and not self.busy
            and self.pages.currentIndex() == 5
            and self.lbl_evidence.text() != str(ev_count)
        ):
            self.populate_integrity_table()
        self.lbl_events.setText(str(event_count))
        self.lbl_evidence.setText(str(ev_count))

        rel_count = self.snapshot.number_of_edges()

        suspicious_count = len(self.cached_suspicious)
        inc_count = len(self.cached_incidents)

        self.lbl_relations.setText(str(rel_count))
        self.lbl_incidents.setText(str(inc_count))
        self.lbl_suspicious.setText(str(suspicious_count))

        user_acts = sum(
            1
            for v in self.classification_engine._cache.values()
            if v["classification"] == "USER_ACTIVITY"
        )
        bg_acts = sum(
            1
            for v in self.classification_engine._cache.values()
            if v["classification"] == "BACKGROUND_ACTIVITY"
        )

        if not self.search.text() and self.event_filter_combo.currentIndex()==0:
            self.event_summary.setText(f"Latest {self.live_stream.count()} entries   /   UTC      •      {user_acts} user activities      •      {bg_acts} background activities")
        self.empty.setVisible(not event_count)
        self.timeline_panel.setVisible(bool(event_count))
        self.recent_count.setText(f"Most recent {self.timeline_list.count()}" if event_count else "")

    def on_event_clicked(self, item):
        event = item.data(Qt.UserRole)
        if event:
            artifact = self.db.get(EvidenceArtifact, event.evidence_id)
            self.details(
                {
                    "event": fields(event),
                    "classification": self.classification_engine.classify_event(
                        event, self.snapshot, self.cached_suspicious, self.graph_version
                    ),
                    "evidence": fields(artifact) if artifact else "Missing",
                }
            )

    def details(self, data):
        self.event_details_view.setPlainText(
            json.dumps(data, default=str, indent=2, ensure_ascii=False)
        )
        self.detail_summary.setHtml(summary_html(data))
        self.detail_tabs.setCurrentIndex(0)
        self.pages.setCurrentWidget(self.detail_tabs)
        self.heading.setText("Record details")
        self.back.show()

    def on_suspicious_clicked(self, item):
        act = item.data(Qt.UserRole)
        if act:
            self.details(
                {
                    "finding": act,
                    "records": self.supporting_records(act),
                    "artifacts": [
                        fields(a)
                        for a in self.db.query(EvidenceArtifact).filter(
                            EvidenceArtifact.case_id == self.current_case.id,
                            EvidenceArtifact.id.in_(act["evidence_ids"]),
                        )
                    ],
                }
            )

    def populate_integrity_table(self):
        artifacts = (
            self.scoped_query(EvidenceArtifact)
            .order_by(EvidenceArtifact.collection_timestamp.desc())
            .limit(500)
        )
        self.fill_integrity(
            [
                dict(
                    evidence_id=a.id,
                    source=a.filename,
                    original_hash=a.sha256_hash,
                    current_hash="Run verification",
                    status=a.integrity_status,
                    time=str(a.collection_timestamp),
                )
                for a in artifacts
            ]
        )

    def show_custody(self):
        from PySide6.QtWidgets import QDialog, QPlainTextEdit, QVBoxLayout, QInputDialog
        from core.database.models import check_chain, EvidenceArtifact
        import getpass
        scope = self.evidence_id or self.current_case.id
        dialog = QDialog(self)
        dialog.setWindowTitle("Chain of custody")
        dialog.resize(820, 520)
        layout = QVBoxLayout(dialog)
        view = QPlainTextEdit()
        view.setReadOnly(True)
        layout.addWidget(view)
        def refresh():
            ids = [scope]
            if not self.evidence_id:
                ids.extend(x.id for x in self.db.query(EvidenceArtifact).filter_by(case_id=scope))
            rows = self.db.query(AuditLog).filter(AuditLog.object_id.in_(ids)).order_by(AuditLog.timestamp.desc())
            view.setPlainText("Database-wide audit check · " + check_chain(self.db) +
                "\nSave the head separately to detect rollback. Unsealed entries cannot be authenticated.\n\n" +
                "\n\n".join(f"{x.timestamp} UTC | {x.actor} | {x.action} | {x.object_id}\n{x.description}" for x in rows))
        def record():
            note, ok = QInputDialog.getMultiLineText(dialog, "Record custody", "From, to, location and purpose of transfer")
            if ok and note.strip():
                self.db.add(AuditLog(actor=getpass.getuser(), action="CUSTODY_TRANSFER",
                                     object_id=scope, description=note.strip()))
                self.db.commit()
                refresh()
        button = QPushButton("Record transfer for selected evidence" if self.evidence_id else "Record case transfer")
        button.clicked.connect(record)
        layout.addWidget(button)
        issue = QPushButton("Save database-wide custody receipt")
        verify = QPushButton("Verify against trusted receipt")
        layout.addWidget(issue)
        layout.addWidget(verify)

        def receipt(verify_only):
            from concurrent.futures import Future
            from core.services.custody import receipt_file
            from core.database import SessionLocal
            choose = QFileDialog.getOpenFileName if verify_only else QFileDialog.getSaveFileName
            path, _ = choose(dialog, "Select an external custody receipt", "", "Receipt (*.json)")
            if not path:
                return
            future = Future()
            def work():
                try:
                    with SessionLocal() as session:
                        session.connection().exec_driver_sql("BEGIN")
                        message = receipt_file(session, path, verify_only)
                    future.set_result(message)
                except Exception as exc:
                    future.set_exception(exc)
            timer = QTimer(dialog)
            def poll():
                if not future.done():
                    return
                timer.stop()
                for control in (button, issue, verify):
                    control.setEnabled(True)
                refresh()
                if future.exception():
                    QMessageBox.warning(dialog, "Custody check failed", str(future.exception()))
                else:
                    QMessageBox.information(dialog, "Chain of custody", future.result())
                timer.deleteLater()
            for control in (button, issue, verify):
                control.setEnabled(False)
            view.setPlainText("Checking the audit chain and hashing all preserved files…")
            timer.timeout.connect(poll)
            timer.start(150)
            QThreadPool.globalInstance().start(work)
        issue.clicked.connect(lambda: receipt(False))
        verify.clicked.connect(lambda: receipt(True))
        refresh()
        dialog.exec()

    def verify_integrity(self):
        self.run_check()

    def fill_integrity(self, results):
        self.integrity_table.setRowCount(len(results))
        for row, res in enumerate(results):
            for col, key in enumerate(
                (
                    "evidence_id",
                    "source",
                    "original_hash",
                    "current_hash",
                    "status",
                    "time",
                )
            ):
                item = QTableWidgetItem(str(res[key]))
                item.setToolTip(str(res[key]))
                if key == "status":
                    item.setForeground(
                        QColor("#168365" if res[key] == "VALID" else "#d64545")
                    )
                self.integrity_table.setItem(row, col, item)

    def on_offline_evidence_clicked(self):
        paths, _ = QFileDialog.getOpenFileNames(
            self,
            "Select one or more evidence files",
            "",
            "Supported Files (*.json *.jsonl *.ndjson *.pcap *.pcapng *.tsv *.csv *.txt *.log *.evtx *.sqlite *.db History);;All Files (*.*)",
        )
        if not paths:
            return
        if len(paths)>1:
            self.import_batch(paths)
            return
        file_path = paths[0]

        if not os.path.exists(file_path):
            QMessageBox.critical(self, "Error", f"File not found: {file_path}")
            return

        dialog = OfflineAnalysisDialog(
            case_id=self.current_case.id,
            source_file_path=file_path,
            graph_db=self.graph_db,
            actor="investigator",
            parent=self,
        )
        dialog.analysis_complete.connect(self.on_offline_analysis_complete)
        self.busy = True
        dialog.start_analysis()
        dialog.exec()
        self.busy = False
        result = dialog._result
        dialog.deleteLater()
        if result and result.evidence:
            self.search.clear()
            self.event_filter_combo.setCurrentIndex(0)
            self.navigate(0)
            self.reload_case(result.evidence.id)
        else:
            self.reload_case()

    @Slot(object)
    def on_offline_analysis_complete(self, result):
        self.statusBar().showMessage(
            f"Imported {result.events_stored} events"
            if result.success
            else result.error_message
        )
