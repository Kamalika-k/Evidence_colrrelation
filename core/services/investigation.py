"""Bounded, case-local joins. No evidence filename or scenario-specific indicators."""
from collections import deque, defaultdict
from datetime import timedelta, datetime
import ntpath
import re
from sqlalchemy import func
from core.database import ForensicEvent as Event, EvidenceArtifact

WINDOW = 300
ACTIVITY = {"module_loaded","connection","connection_allowed","file_created","process_stopped"}
KINDS = ACTIVITY | {"script_invoked","object_access","task_created","task_registered","process_started","process_terminated"}


def norm(value):
    return str(value or "").strip().casefold()


def guid(e):
    value = norm((e.metadata_json or {}).get("process_guid")).strip("{}")
    return value if value.strip("0-") and value not in {"unknown","unavailable","none","null","nan"} else ""


def image(e):
    return ntpath.basename(norm(e.process or (e.path if e.event_type=="process_started" else "")))


def process_match(start, action, use_guid=True):
    """Host, PID, bounded direction, compatible image and optional identity veto."""
    seconds = (action.timestamp-start.timestamp).total_seconds()
    if not (0 <= seconds <= WINDOW and start.pid and start.pid == action.pid and
            norm(start.host) and norm(start.host)==norm(action.host)):
        return False
    if use_guid and guid(start) and guid(action):
        return guid(start)==guid(action)
    return image(start) not in ("","unavailable","<unknown process>","-","unknown") and image(start)==image(action)


def request(e):
    if image(e) not in {"schtasks","schtasks.exe"}:
        return
    command = str((e.metadata_json or {}).get("command_line",""))
    def arg(name):
        m = re.search(r'(?:^|\s)/'+name+r'\s+(?:"([^"]+)"|(\S+))',command,re.I)
        return norm(m.group(1) or m.group(2)) if m else ""
    if re.search(r'(?:^|\s)/create(?:\s|$)',command,re.I) and arg("tn"):
        return arg("s") or norm(e.host), arg("tn").lstrip("\\")


def fullpath(e):
    path = norm(e.path or (e.process if e.event_type=="process_started" else ""))
    return ntpath.normpath(path) if ntpath.isabs(path) and ntpath.splitdrive(path)[0] else ""


def keys(e):
    host = norm(e.host)
    if host in {"","unknown","unavailable","-","localhost"}:
        return
    if e.pid:
        yield ("pid",host,e.pid)
    if guid(e):
        yield ("identity",host,guid(e))
    if e.event_type=="process_started":
        parent = norm((e.metadata_json or {}).get("parent_process_guid")).strip("{}")
        if parent.strip("0-") and parent!=guid(e):
            yield ("parent",host,parent)
    if e.event_type in {"process_started","file_created","object_access","script_invoked"} and fullpath(e):
        yield ("path",host,fullpath(e))
    if e.event_type=="process_started":
        task = request(e)
        if task:
            yield ("task",task[0].split(".")[0],task[1])
    elif e.event_type in ("task_created","task_registered"):
        name = norm(e.metadata_json.get("taskname")).lstrip("\\")
        if name:
            yield ("task",host.split(".")[0],name)


def link(a,b,kind,left,right,reason,confidence):
    return dict(source=dict(type=left[0],id=left[1]),target=dict(type=right[0],id=right[1]),
        type=kind, origin="Inferred", reasons=[reason], confidence=confidence,
        start_time=min(a.timestamp,b.timestamp).isoformat(),end_time=max(a.timestamp,b.timestamp).isoformat(),
        event_ids=[a.id,b.id],evidence_ids=list(dict.fromkeys([a.evidence_id,b.evidence_id])))


def proc(e):
    return "Process", f"{e.host}_{e.pid}_{e.process}"


def pair(a,b,key):
    if key[0]=="parent":
        if (a.event_type=="process_started" and a.pid and b.pid and a.pid!=b.pid
                and guid(a)==key[2] and image(a)
                and (not b.parent_process or ntpath.basename(norm(b.parent_process))==image(a))):
            return link(a,b,"SPAWNED",proc(a),proc(b),
                        "Child parent GUID matches the earlier process on this host within five minutes.",0.98)
        return
    if key[0]=="task":
        if a.event_type=="task_created":
            a,b=b,a
        if b.event_type!="task_created":
            return
        task = ("Task",f"{b.host} / {key[2]}")
        if a.event_type=="task_registered" and norm(a.host)==norm(b.host) and abs((a.timestamp-b.timestamp).total_seconds())<=5:
            return link(a,b,"REGISTERED_TASK",("Host",b.host),task,
                "Task Scheduler 106 and Security 4698 agree on host and task path within five seconds.",0.99)
        if a.event_type=="process_started" and 0 <= (b.timestamp-a.timestamp).total_seconds() <= 60:
            target,_ = request(a)
            if target==norm(b.host) or ("." not in target and target==norm(b.host).split(".")[0] and
                    norm(a.host).partition(".")[2]==norm(b.host).partition(".")[2]):
                return link(a,b,"REQUESTED_TASK",proc(a),task,
                    "Creation request matches the registered task path and destination within one minute. Execution is unconfirmed.",0.93)
        return
    if key[0]=="path":
        if (a.event_type=="file_created" and b.event_type=="script_invoked" and b.pid
                and a.evidence_id!=b.evidence_id and a.source_type=="filesystem"):
            return link(a,b,"SCRIPT_INVOCATION",("File",f"{a.host}_{fullpath(a)}"),proc(b),
                        "A PowerShell engine start references this exact newly created path on the same host. Completion is unconfirmed.",0.91)
        if (a.event_type==b.event_type=="file_created" and a.evidence_id!=b.evidence_id
                and a.source_type!=b.source_type and "filesystem" in (a.source_type,b.source_type)
                and (b.timestamp-a.timestamp).total_seconds()<=5
                and not (a.file_hash and b.file_hash and norm(a.file_hash)!=norm(b.file_hash))):
            return link(a,b,"CORROBORATES_FILE",("File",f"{a.host}_{fullpath(a)}"),("Event",b.id),
                        "Filesystem and event telemetry agree on full path, host and creation time within five seconds.",0.94)
        if a.event_type=="file_created" and b.event_type=="object_access" and a.evidence_id!=b.evidence_id:
            return link(a,b,"ACCESS_RECORDED",("File",f"{a.host}_{fullpath(a)}"),("Event",f"4663 / {b.id}"),
                        "Security file access follows a matching full path on this host within five minutes.",0.85)
        if a.event_type=="file_created" and b.event_type=="process_started" and a.evidence_id!=b.evidence_id:
            if a.file_hash and b.file_hash and norm(a.file_hash)!=norm(b.file_hash):
                return
            return link(a,b,"EXECUTED_AS",("File",f"{a.host}_{fullpath(a)}"),proc(b),
                        f"Matching exact path {a.path} and host within five minutes. File creation precedes process start.",0.87)
        return
    if a.event_type!="process_started":
        return
    if b.event_type=="process_started":
        if key[0]=="identity":
            return
        if (a.source_type!=b.source_type and "windows_log" in (a.source_type,b.source_type)
                and (b.timestamp-a.timestamp).total_seconds()<=2 and image(a)==image(b) and process_match(a,b)):
            security,other=(a,b) if a.source_type=="windows_log" else (b,a)
            if str(security.metadata_json.get("event_id"))=="4688":
                return link(security,other,"CORROBORATES",("Event",f"4688 / {security.id}"),proc(other),
                            "Security process creation and process telemetry agree on host, PID and image within two seconds.",0.98)
        return
    if key[0]=="identity":
        if (b.pid or not a.pid or not image(a) or
                (image(b) and image(a)!=image(b)) or guid(a)!=guid(b)):
            return
    elif not process_match(a,b):
        return
    if b.event_type not in ACTIVITY | {"object_access"}:
        return
    if b.event_type in ("connection","connection_allowed") and b.ip:
        kind,target="CONNECTED_TO",("IP",b.ip)
    elif b.event_type=="object_access" and fullpath(b):
        kind,target="ACCESSED_FILE",("File",f"{b.host}_{fullpath(b)}")
    elif b.event_type in ("module_loaded","file_created") and b.path:
        kind,target=("LOADED_MODULE" if b.event_type=="module_loaded" else "CREATED_FILE"),("File",f"{b.host}_{ntpath.normcase(b.path)}")
    else:
        return
    strong=bool(guid(a) and guid(b))
    reason="Same host and PID within five minutes with matching " + ("process GUID." if strong else "image basename. PID reuse remains possible.")
    return link(a,b,kind,proc(a),target,reason,0.98 if strong else 0.78)


def contextual_links(db, artifact):
    lo,hi=db.query(func.min(Event.timestamp),func.max(Event.timestamp)).filter_by(evidence_id=artifact.id).one()
    if not lo:
        return
    pad=timedelta(seconds=WINDOW)
    query=db.query(Event).join(EvidenceArtifact).filter(Event.case_id==artifact.case_id,
        EvidenceArtifact.case_id==artifact.case_id, EvidenceArtifact.created_by!="system_monitor",
        Event.event_type.in_(KINDS), Event.host.isnot(None),
        Event.timestamp.between(max(lo,datetime.min+pad)-pad,min(hi,datetime.max-pad)+pad))
    history=deque()
    index=defaultdict(deque)
    for event in query.order_by(Event.timestamp,Event.event_type.desc(),Event.id).yield_per(500):
        while history and (event.timestamp-history[0][0]).total_seconds()>WINDOW:
            _,old=history.popleft()
            index[old].popleft()
            if not index[old]:
                del index[old]
        for key in keys(event):
            lookup = ("identity",*key[1:]) if key[0]=="parent" else key
            if key[0]=="identity" and event.pid and event.event_type not in ("process_started","process_stopped","process_terminated"):
                continue
            bucket=index.get(lookup,())
            for prev in reversed(bucket):
                if key[0] in ("identity","parent") and prev.event_type in ("process_stopped","process_terminated"):
                    break
                if artifact.id in (event.evidence_id,prev.evidence_id):
                    match=pair(prev,event,key)
                    if match:
                        yield match
                        if key[0] in ("parent","identity"):
                            break
                        if (key[0]=="pid" and event.event_type!="process_started") or key[0]=="path":
                            break
                if key[0]=="pid" and prev.event_type in ("process_stopped","process_terminated"):
                    break
                if key[0]=="pid" and prev.event_type=="process_started" and event.event_type!="process_started":
                    # Do not walk past a newer, different process with this PID.
                    if guid(prev) and guid(event) and guid(prev)!=guid(event):
                        break
                    if image(prev) and image(event) and image(prev)!=image(event):
                        break
            if key[0]=="pid" and event.event_type not in ("process_started","process_stopped","process_terminated"):
                continue
            if key[0]=="path" and event.event_type!="file_created":
                continue
            if key[0]=="parent" or (key[0]=="identity" and event.event_type not in ("process_started","process_stopped","process_terminated")):
                continue
            index[key].append(event)
            history.append((event.timestamp,key))
