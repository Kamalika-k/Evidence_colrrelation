"""Standalone dataset inspection without case ingestion."""
import json
from pathlib import Path
from PySide6.QtCore import Qt, QTimer, Slot
from PySide6.QtWidgets import (QWidget, QHBoxLayout, QVBoxLayout, QPushButton, QComboBox,
    QFileDialog, QLineEdit, QTableWidget, QTableWidgetItem, QHeaderView, QLabel,
    QSplitter, QTabWidget, QPlainTextEdit, QTextEdit, QAbstractItemView)
from core.database import EvidenceArtifact
from core.services.dataset_viewer import BrowseJob, PAGE_SIZE
from gui.workspace import summary_html, add_transition

FORMATS = "*.json *.jsonl *.ndjson *.csv *.tsv *.log *.txt *.evtx *.pcap *.pcapng *.db *.sqlite History"


class DatasetViewer(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window = window
        self.job = None
        self.jobs = set()
        self.offset = 0
        self.records = []
        self.external = {}
        self.hashes = {}
        box = QVBoxLayout(self)
        box.setContentsMargins(0,0,0,0)
        box.setSpacing(10)
        top = QHBoxLayout()
        self.files = QComboBox()
        self.files.setAccessibleName("Choose a dataset")
        self.files.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.files.activated.connect(self.choose)
        top.addWidget(self.files,1)
        browse = QPushButton("Open file…", objectName="primary")
        browse.clicked.connect(self.browse)
        top.addWidget(browse)
        self.close_file = QPushButton("Close file")
        self.close_file.clicked.connect(self.clear)
        top.addWidget(self.close_file)
        box.addLayout(top)
        self.info = QLabel(objectName="hint")
        self.info.setTextFormat(Qt.PlainText)
        self.info.setWordWrap(True)
        self.info.setTextInteractionFlags(Qt.TextSelectableByMouse)
        box.addWidget(self.info)
        tools = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search all fields by terms or \"exact phrase\"   ·   Ctrl+F")
        self.search.setClearButtonEnabled(True)
        self.filter = QComboBox()
        self.filter.setMaximumWidth(260)
        self.filter.setMinimumWidth(145)
        self.order = QComboBox()
        self.order.addItems(["File order","Newest first"])
        for control in (self.search,self.filter,self.order):
            tools.addWidget(control, int(control is self.search))
        box.addLayout(tools)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.setInterval(260)
        self.timer.timeout.connect(self.reset_page)
        self.search.textChanged.connect(lambda: self.timer.start())
        self.search.returnPressed.connect(self.reset_page)
        self.filter.activated.connect(self.reset_page)
        self.order.activated.connect(self.reset_page)

        self.library = QTableWidget(0,3)
        self.library.setHorizontalHeaderLabels(["Dataset","Location","Size"])
        self.library.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.library.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.library.setSelectionMode(QAbstractItemView.SingleSelection)
        self.library.verticalHeader().hide()
        self.library.verticalHeader().setDefaultSectionSize(40)
        self.library.setShowGrid(False)
        self.library.horizontalHeader().setSectionResizeMode(0,QHeaderView.Stretch)
        self.library.setColumnWidth(1,200)
        self.library.setColumnWidth(2,110)
        self.library.cellClicked.connect(self.open_library)
        self.library.cellActivated.connect(self.open_library)
        box.addWidget(self.library,1)
        split = self.split = QSplitter(Qt.Horizontal)
        self.table = QTableWidget(0,4)
        self.table.setHorizontalHeaderLabels(["Row","Time (UTC)","Activity","Entity"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(36)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        for i,width in enumerate((60,155,155,155)):
            self.table.setColumnWidth(i,width)
        self.table.currentCellChanged.connect(self.inspect)
        split.addWidget(self.table)
        tabs = QTabWidget()
        self.details = QTextEdit(readOnly=True)
        self.source = QPlainTextEdit(readOnly=True)
        self.source.setStyleSheet("background:white;color:#153451;font-family:Consolas;padding:8px;")
        self.properties = QPlainTextEdit(readOnly=True)
        self.properties.setStyleSheet("background:white;color:#153451;padding:8px;")
        tabs.addTab(self.details,"Fields")
        tabs.addTab(self.source,"Source")
        tabs.addTab(self.properties,"File info")
        add_transition(tabs)
        split.addWidget(tabs)
        split.setSizes([610,350])
        split.setChildrenCollapsible(False)
        box.addWidget(split,1)
        foot = QHBoxLayout()
        self.position = QLabel(objectName="hint")
        foot.addWidget(self.position,1)
        self.prev = QPushButton("Previous")
        self.next = QPushButton("Next")
        self.prev.clicked.connect(lambda:self.move_page(-1))
        self.next.clicked.connect(lambda:self.move_page(1))
        foot.addWidget(self.prev)
        foot.addWidget(self.next)
        box.addLayout(foot)
        self.clear()

    def refresh(self):
        current = self.files.currentData()
        self.files.clear()
        self.files.addItem("Choose a dataset or preserved case file…",None)
        items = {}
        base = Path.cwd()
        if base.name=="Conference-Source" and not (base/"datasets").exists():
            base=base.parent
        for folder in ("Conference-Datasets","EVTX-Conference-Samples","NIST-CFReDS","evaluation/inputs","Windows-Labeled"):
            for path in sorted((base/folder if folder=="evaluation/inputs" else base/"datasets"/folder).glob("*")):
                if path.suffix.lower() in (".evtx",".pcap",".pcapng",".jsonl",".csv",".json"):
                    items[str(path.resolve())]=f"{folder}   /   {path.name}"
        for folder, pattern in (("evaluation/inputs/windows-review","*.evtx"),
                                ("datasets/Windows-Labeled/Source","process-test-*.jsonl"),
                                ("evaluation/ntfs_trial","*/launch.evtx"),
                                ("evaluation/ntfs_trial","*/ntfs.csv")):
            for path in sorted((base/folder).glob(pattern)):
                items[str(path.resolve())]=f"{folder} / {path.parent.name}   /   {path.name}"
        for filename in ("Demo-Evidence.json","demo_windows.csv","test_sysmon.json"):
            filename = str(base/"datasets"/"demo"/filename)
            if Path(filename).is_file():
                items[str(Path(filename).resolve())]="Practice   /   "+Path(filename).name
        self.hashes.clear()
        for artifact in self.window.db.query(EvidenceArtifact).filter_by(
                case_id=self.window.current_case.id).filter(EvidenceArtifact.created_by!="system_monitor"):
            items[artifact.storage_path]=f"Case copy   /   {artifact.filename}   /   {artifact.id[:8]}"
            self.hashes[artifact.storage_path]=artifact.sha256_hash
        for path,name in self.external.items():
            items.setdefault(path,name)
        self.library.setRowCount(len(items))
        for i,(path,name) in enumerate(items.items()):
            location,_,filename=name.partition("   /   ")
            try:
                size=Path(path).stat().st_size
                size_label=f"{size/1048576:.1f} MiB" if size>=1048576 else f"{size/1024:.1f} KiB"
            except OSError:
                size_label="Unavailable"
            for j,value in enumerate([filename,location,size_label]):
                item=QTableWidgetItem(value)
                item.setData(Qt.UserRole,path)
                item.setToolTip(path)
                self.library.setItem(i,j,item)
            self.files.addItem(name,path)
            self.files.setItemData(self.files.count()-1,path,Qt.ToolTipRole)
        self.files.setCurrentIndex(max(0,self.files.findData(current)) if current else 0)

    def open_library(self,row,column):
        if self.job is None:
            self.open_path(self.library.item(row,0).data(Qt.UserRole))

    def browse(self):
        path,_=QFileDialog.getOpenFileName(self,"Open dataset for read-only review","",
                                         f"Supported datasets ({FORMATS});;All files (*.*)")
        if path:
            self.open_path(path)

    def choose(self,index):
        path=self.files.itemData(index)
        if path:
            self.open_path(path)
        else:
            self.clear()

    def open_path(self,path):
        self.clear()
        path=str(Path(path).resolve())
        self.external[path]="Local file   /   "+Path(path).name
        self.refresh()
        self.files.setCurrentIndex(self.files.findData(path))
        self.files.setToolTip(path)
        self.library.hide()
        self.split.show()
        self.close_file.setEnabled(True)
        self.info.setText("Opening read-only preview…")
        self.position.setText("Reading dataset…")
        job = self.job = BrowseJob(path)
        self.jobs.add(job)
        job.page.connect(self.display)
        job.error.connect(self.failed)
        job.finished.connect(self.release_job)
        job.start()

    @Slot()
    def release_job(self):
        job=self.sender()
        self.jobs.discard(job)
        job.deleteLater()

    def shutdown(self):
        for job in list(self.jobs):
            job.stop()
        for job in list(self.jobs):
            job.wait()

    def clear(self):
        if self.job:
            self.job.stop()
            self.job=None
        self.split.hide()
        self.library.show()
        self.files.setCurrentIndex(0)
        self.files.setToolTip("")
        self.search.clear()
        self.timer.stop()
        self.filter.clear()
        self.filter.addItem("All activities","")
        self.order.setCurrentIndex(0)
        self.offset=0
        self.records=[]
        self.complete=False
        self.table.setRowCount(0)
        for field in (self.source,self.details,self.properties):
            field.clear()
        for ctrl in (self.next,self.prev,self.close_file,self.search,self.filter,self.order):
            ctrl.setEnabled(False)
        self.info.setText("Select a dataset below or open a local file. Read-only preview keeps your case unchanged.")
        self.position.setText("CSV, JSON, JSONL, EVTX, text logs, PCAP, PCAPNG and browser snapshots")

    def reset_page(self):
        self.timer.stop()
        self.offset=0
        self.move_page(0)

    def move_page(self,step):
        if self.job:
            self.offset=max(0,self.offset+step*PAGE_SIZE)
            self.job.requests.put(self.query())
            self.position.setText("Searching…")
            self.next.setEnabled(False)
            self.prev.setEnabled(False)

    def query(self):
        return (self.search.text().strip(),self.filter.currentData() or "",self.offset,self.order.currentIndex()==1)

    @Slot(str)
    def failed(self,message):
        if self.sender() is self.job:
            self.clear()
            self.info.setText("Cannot preview this dataset. "+message)

    @Slot(object)
    def display(self,data):
        if self.sender() is not self.job or data["query"]!=self.query():
            return
        n,valid,first,last=data["summary"]
        valid=valid or 0
        path=str(self.job.path)
        expected=self.hashes.get(path)
        state="Read only" if data["complete"] else "Indexing…"
        if expected and data["complete"]:
            state="SHA-256 matches" if data["digest"]==expected else "WARNING: SHA-256 mismatch"
        self.info.setText(f"{state}    /    {data['fmt']}    /    {n:,} records    /    {valid:,} normalized    /    {n-valid:,} unmapped")
        self.properties.setPlainText(
            f"{path}\n\nSize    {data['size']:,} bytes\n\nSHA-256\n{data['digest']}\n\n"
            f"First UTC    {first or 'Unavailable'}\nLast UTC    {last or 'Unavailable'}\n\n"
            "Activity counts (top 250)\n"+"\n".join(f"{count:,}   {title}" for title,count in data["actions"]))
        current=self.filter.currentData()
        if not self.filter.view().isVisible():
            self.filter.clear()
            self.filter.addItem("All activities","")
            if n>valid:
                self.filter.addItem(f"Unmapped rows ({n-valid:,})","__unmapped__")
            for label,count in data["actions"]:
                self.filter.addItem(f"{label}  ({count:,})",label)
            if current and self.filter.findData(current)<0:
                self.filter.addItem(current,current)
            self.filter.setCurrentIndex(max(0,self.filter.findData(current)))
        for ctrl in (self.search,self.filter,self.order):
            ctrl.setEnabled(True)
        selected=self.table.currentRow()
        self.records=data["records"]
        self.complete=data["complete"]
        self.table.blockSignals(True)
        self.table.setRowCount(len(self.records))
        for i,row in enumerate(self.records):
            for j,value in enumerate(row[:4]):
                item=QTableWidgetItem(str(value or "—"))
                item.setToolTip(item.text())
                self.table.setItem(i,j,item)
        self.table.blockSignals(False)
        count=data["count"]
        self.prev.setEnabled(self.offset>0)
        self.next.setEnabled(self.offset+PAGE_SIZE<count)
        if self.records:
            i=max(0,min(selected,len(self.records)-1)) if getattr(self,"last_query",None)==self.query() else 0
            self.table.setCurrentCell(i,0)
            self.inspect(i)
            self.position.setText(f"{self.offset+1:,}–{self.offset+len(self.records):,} of {count:,}   ·   Select a row to inspect it")
        else:
            self.details.clear()
            self.source.clear()
            self.position.setText("No matching records" if n else "No records decoded")
        self.last_query=self.query()

    def inspect(self,index,*args):
        if 0<=index<len(self.records):
            n,_,_,_,raw,fields,valid=self.records[index]
            self.details.setHtml(summary_html({f"Record {n:,}":json.loads(fields)}).replace("width='25%'", "width='38%'"))
            self.source.setPlainText(raw)
