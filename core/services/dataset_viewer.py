"""Read-only record browsing. The SQLite scratch database lives only for this job."""
from collections import Counter
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from queue import Queue, Empty
from threading import Event
from time import monotonic
from PySide6.QtCore import QThread, Signal
from core.services.readers import rows, adapt
from core.services.report_parser import detect_format, _parse_text_line
from core.services.normalization import normalize_records
from core.services.browser import read_visits
from core.services.integrity import calculate_sha256

PAGE_SIZE = 100


def source_rows(path, fmt):
    if fmt == "UNKNOWN":
        raise ValueError("Unsupported format. Extract archives before opening the dataset.")
    if fmt == "BROWSER":
        visits, rejected = read_visits(path)
        for record in visits:
            yield record, record
        for _ in range(rejected):
            yield None, None
    elif fmt in ("TXT","JSONL"):
        with open(path, encoding="utf-8-sig", errors="replace") as stream:
            for number, line in enumerate(stream,1):
                if not line.strip():
                    continue
                try:
                    parsed = json.loads(line) if fmt=="JSONL" else _parse_text_line(line, number)
                except ValueError:
                    parsed = None
                yield line.rstrip(), parsed
    else:
        for record in rows(path,fmt):
            source = record.get("raw_xml") if fmt=="EVTX" and record else record
            yield source, record


def describe(source, record, fmt):
    raw = source if isinstance(source,str) else json.dumps(source,indent=2,ensure_ascii=False)
    if source is None:
        raw = "This record could not be decoded by the reader."
    try:
        mapped = adapt(record) or {}
    except (TypeError,ValueError,OverflowError,OSError):
        mapped = {}
    event = next(normalize_records([mapped],"filesystem","preview","preview"),None)
    fields = {}
    if event:
        fields = {k:str(getattr(event,k)) for k in (
            "timestamp","event_type","source_type","host","user","process","pid","parent_process",
            "path","file","file_hash","ip","port","device_id","domain") if getattr(event,k) is not None}
    for k in ("event_id","source_ip","source_port","protocol","captured_bytes","process_guid"):
        if k in mapped:
            fields[k]=str(mapped[k])
    if not event:
        fields["status"]="Not normalized. Check the timestamp and field types."
    action = fields.get("event_type","Not normalized").replace("_"," ").capitalize()
    if event and fmt=="PCAP":
        action = fields.get("protocol","IP")+" packet"
    if "event_id" in fields:
        action = fields["event_id"]+"  /  "+action
    entity = next((fields[k] for k in ("process","file","user","ip","path","domain","host") if fields.get(k)),"")
    if "source_ip" in fields:
        entity = fields["source_ip"]+" → "+fields.get("ip","")
    normalized = json.dumps(fields,ensure_ascii=False)
    return (fields.get("timestamp",""),action,entity,raw,normalized,int(event is not None),
            (raw+" "+normalized+" "+action+" "+entity).casefold())


class BrowseJob(QThread):
    page = Signal(object)
    error = Signal(str)

    def __init__(self,path):
        super().__init__()
        self.path = Path(path)
        self.cancel = Event()
        self.requests = Queue()
        self.query = ("","",0,False)
        self.requests.put(self.query)

    def stop(self):
        self.cancel.set()
        self.requests.put(None)

    def run(self):
        try:
            with closing(sqlite3.connect("")) as db:
                db.execute("PRAGMA cache_size=-8192")
                db.execute("PRAGMA journal_mode=OFF")
                db.execute("CREATE TABLE records(n INTEGER PRIMARY KEY, stamp, action, entity, raw, fields, valid, searchable)")
                db.set_progress_handler(lambda: int(self.cancel.is_set()),10000)
                fmt = detect_format(str(self.path))
                before = self.path.stat()
                digest = calculate_sha256(self.path)
                self.info = dict(fmt=fmt,digest=digest,size=before.st_size,complete=False)
                last = monotonic()
                pending = []
                self.types=Counter()
                self.valid=0
                self.first=self.last=None
                for n,(source,record) in enumerate(source_rows(self.path,fmt),1):
                    if self.cancel.is_set():
                        return
                    values=describe(source,record,fmt)
                    pending.append((n,*values))
                    self.types[values[1]]+=1
                    self.valid+=values[5]
                    if values[0]:
                        self.first=min(self.first or values[0],values[0])
                        self.last=max(self.last or values[0],values[0])
                    if len(pending)>=500 or monotonic()-last>0.65:
                        db.executemany("INSERT INTO records VALUES(?,?,?,?,?,?,?,?)",pending)
                        pending.clear()
                        if monotonic()-last>0.65:
                            self.send(db)
                            last = monotonic()
                if self.cancel.is_set():
                    return
                db.executemany("INSERT INTO records VALUES(?,?,?,?,?,?,?,?)",pending)
                db.commit()
                if self.path.stat().st_mtime_ns != before.st_mtime_ns or calculate_sha256(self.path)!=digest:
                    raise ValueError("File changed during review. Reopen a stable copy.")
                self.info["complete"]=True
                self.send(db)
                while not self.cancel.is_set():
                    request=self.requests.get()
                    if request is None:
                        return
                    self.query=request
                    self.send(db)
        except Exception as exc:
            if not self.cancel.is_set():
                self.error.emit(str(exc))

    def send(self,db):
        while True:
            try:
                new=self.requests.get_nowait()
            except Empty:
                break
            if new is None:
                return
            self.query=new
        text,action,offset,newest=self.query
        filters,params=[],[]
        if text:
            import re
            for term in re.findall(r'(?:[^\s"]|"[^"]*")+', text.casefold())[:24]:
                filters.append("instr(searchable,?)>0")
                params.append(term.replace('"',''))
        if action=="__unmapped__":
            filters.append("valid=0")
        elif action:
            filters.append("action=?")
            params.append(action)
        clause=" WHERE "+" AND ".join(filters) if filters else ""
        total=sum(self.types.values())
        self.info["summary"]=(total,self.valid,self.first,self.last)
        self.info["actions"]=self.types.most_common(250)
        count=db.execute("SELECT count(*) FROM records"+clause,params).fetchone()[0] if clause else total
        order="stamp DESC,n DESC" if newest else "n"
        records=db.execute("SELECT n,stamp,action,entity,raw,fields,valid FROM records"+clause+
                           " ORDER BY "+order+" LIMIT ? OFFSET ?",[*params,PAGE_SIZE,offset]).fetchall()
        self.page.emit(dict(self.info,records=records,count=count,query=self.query))
