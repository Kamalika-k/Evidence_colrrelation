"""Read-only dashboards for the current desktop selection."""
from collections import defaultdict, Counter
from datetime import timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread, Lock
from urllib.parse import urlsplit, parse_qs
import json
import secrets
import time
import psutil
from sqlalchemy import func

from core.database import SessionLocal, ForensicEvent as Event, AuditLog, EvidenceArtifact
from core.services.evaluation import score_labels
from core.services.investigation import guid
from evaluation.investigation_study import classify, METHODS
from evaluation.benchmark import predict

PAGE = 40
MAX_PAIRS = 200000


def measured(name, fn, labels):
    start = time.perf_counter()
    cpu = time.thread_time()
    predictions = fn()
    cpu = time.thread_time()-cpu
    wall = time.perf_counter()-start
    return dict(method=name, predicted=len(predictions),
                wall_ms=round(wall*1000,3), cpu_ms=round(cpu*1000,3),
                rss=round(psutil.Process().memory_info().rss/1048576,2),
                **score_labels(labels,predictions))


def embedded(meta):
    for key in ("ground_truth","groundtruth","is_malicious","is_anomaly","label"):
        value = str(meta.get(key,"")).strip().lower()
        if value in {"1","true","attack","malicious","suspicious","anomaly","abnormal"}:
            return 1
        if value in {"0","false","normal","benign","non-alert"}:
            return 0
    return None


def expand(seeds, graph, stamps, temporal):
    from bisect import bisect_left
    groups=defaultdict(set)
    for u,v,edge in graph.edges(data=True):
        for node in (u,v):
            groups[node].update(i for i in edge.get("event_ids",[]) if i in stamps)
    result=seeds.copy()
    for group in groups.values():
        hits=group & seeds
        if not hits:
            continue
        if not temporal:
            result.update(group)
            continue
        times=sorted(stamps[i] for i in hits)
        for key in group:
            t=stamps[key]
            pos=bisect_left(times,t)
            if any(abs((t-x).total_seconds())<=300 for x in times[max(0,pos-1):pos+1]):
                result.add(key)
    return result


class Selection:
    def __init__(self, case, name, evidence, graph, findings, incidents):
        self.case,self.name,self.evidence=case,name,evidence
        self.graph,self.findings,self.incidents=graph,findings,incidents
        self.revision=secrets.token_hex(12)
        self.lock=Lock()
        self.cache=None

    def query(self,db):
        q=db.query(Event).filter_by(case_id=self.case)
        return q.filter_by(evidence_id=self.evidence) if self.evidence else q

    def build(self):
        with self.lock:
            if self.cache is None:
                with SessionLocal() as db:
                    self.cache=self.analyze(db)
            return self.cache

    def analyze(self,db):
        q=self.query(db)
        graph=self.graph
        labels,stamps,features={}, {}, []
        starts,acts=[],[]
        counts=Counter()
        series=Counter()
        count=0
        first,last=q.with_entities(func.min(Event.timestamp),func.max(Event.timestamp)).one()
        width=max(1, int((last-first).total_seconds()/24)+1) if first else 1
        relevant={key for _,_,edge in graph.edges(data=True) for key in edge.get("event_ids",[])}
        relevant.update(i for f in self.findings for i in f.get("event_ids",[]))
        for e in q.yield_per(500):
            count+=1
            m=e.metadata_json or {}
            counts[e.event_type]+=1
            series[int((e.timestamp-first).total_seconds()/width)]+=1
            label=embedded(m)
            if e.id in relevant:
                stamps[e.id]=e.timestamp
            if "component" in m and "content" in m and ("node" in m or "location" in m):
                if "label" in m and str(m["label"]).strip() and "lineid" in m and "eventtemplate" in m:
                    label=int(m["label"]!="-")
                features.append((e.id,e.timestamp.replace(tzinfo=timezone.utc).timestamp(),
                                 m.get("node") or m.get("location"),m["component"],
                                 str(m.get("level","")),str(m["content"])))
            if label is not None:
                labels[e.id]=label
            if guid(e) and e.host and e.pid and len(starts)*len(acts)<=MAX_PAIRS:
                if e.event_type=="process_started":
                    starts.append(e)
                elif e.event_type in ("file_created","module_loaded","connection"):
                    acts.append(e)
        def rule_hits():
            return {i for f in graph.graph.get("record_findings",[]) for i in f.get("event_ids",[]) if i in stamps}
        seeds=rule_hits()
        is_log=bool(features) and len(features)==count
        if is_log:
            methods=[measured(k,lambda:predict(features,k),labels) for k in ("Rules","Graph","Temporal graph")]
        else:
            methods=[measured("Record rules",rule_hits,labels),
                     measured("Graph",lambda:expand(seeds,graph,stamps,False),labels),
                     measured("Temporal graph",lambda:expand(seeds,graph,stamps,True),labels)]
        alerts={i for f in self.findings for i in f.get("event_ids",[]) if i in stamps}
        linked={i for inc in self.incidents if inc["suspicious_activities"] for i in inc["event_ids"]}
        direct=[dict(method=k,predicted=len(ids),**score_labels(labels,ids)) for k,ids in
                (("Direct findings",alerts),("Finding-linked coverage",linked))]
        pair_count=len(starts)*len(acts)
        pairs=[]
        if 0<pair_count<=MAX_PAIRS:
            reference={(a.id,b.id):int(guid(a)==guid(b) and a.host.casefold()==b.host.casefold())
                       for a in starts for b in acts}
            for method in METHODS:
                pairs.append(measured(method,lambda:{(a.id,b.id) for a in starts for b in acts
                    if classify(method,a,b)},reference))
        files=db.query(EvidenceArtifact).filter_by(case_id=self.case)
        if self.evidence:
            files=files.filter_by(id=self.evidence)
        sources={a.id:a.filename for a in files}
        imports=[]
        for row in db.query(AuditLog).filter(AuditLog.action=="IMPORT_METRICS",
                AuditLog.object_id.in_(files.with_entities(EvidenceArtifact.id))).order_by(AuditLog.timestamp.desc()):
            imports.append(dict(file=sources[row.object_id],**json.loads(row.description)))
        def saved(action):
            row=db.query(AuditLog).filter_by(object_id=self.evidence or self.case,action=action).order_by(AuditLog.timestamp.desc()).first()
            if not row:
                return
            values=json.loads(row.description)
            if values.get("total")!=count or files.filter(EvidenceArtifact.collection_timestamp>row.timestamp).first():
                return
            return values
        manual=saved("LABEL_SCORE")
        if manual:
            direct=[dict(method="Direct findings",predicted=len(alerts),**manual)]
            if manual.get("comparison") and not is_log:
                for row in methods:
                    row.update(manual["comparison"].get(row["method"],{}))
        manual_pairs=saved("RELATIONSHIP_SCORE")
        return dict(version=self.revision,name=self.name,total=count,first=first,last=last,
            labels=len(labels),manual=bool(manual),is_log=is_log,
            activity=counts.most_common(12),series=[series[i] for i in range(max(series,default=-1)+1)],
            width=width,files=len(sources),imports=imports,methods=methods,direct=direct,pairs=pairs,
            manual_pairs=manual_pairs,pair_count=pair_count,limit=MAX_PAIRS,
            links=graph.number_of_edges(),findings=len(self.findings),
            incidents=[dict(id=x["incident_id"],status=x["status"],start=x["start_time"],
                            events=len(x["event_ids"])) for x in self.incidents])

    def page(self,index,page):
        with SessionLocal() as db:
            q=self.query(db)
            if index>=0:
                incident=self.incidents[index]
                q=q.filter(Event.id.in_(incident["event_ids"]))
            events=q.order_by(Event.timestamp,Event.id).limit(PAGE).offset(page*PAGE).all()
            ids={e.id for e in events}
            edges=[]
            allowed=set(incident["event_ids"]) if index>=0 else None
            for u,v,edge in self.graph.edges(data=True):
                for support in edge.get("support") or [edge]:
                    refs=support.get("event_ids") or []
                    if not ids.intersection(refs):
                        continue
                    if index>=0 and not set(refs)<=allowed:
                        continue
                    edges.append(dict(source=u,target=v,kind=edge["relationship_type"],ids=refs,
                        origin=support.get("origin"),reason=support.get("reasons")))
            observed_only = not edges
            if observed_only:
                # This is a display projection of fields on one record, never a scored link.
                for e in events:
                    meta=e.metadata_json or {}
                    entity=e.host or meta.get("node") or meta.get("location") or e.process or e.ip or e.source_type
                    action=meta.get("component") or e.event_type
                    edges.append(dict(source=str(entity),target="Activity / "+str(action),
                        kind="observed",ids=[e.id],origin="Recorded fields",
                        reason=["These values occur on one record. No inferred relationship."]))
            rules=defaultdict(list)
            for f in self.findings:
                for i in f.get("event_ids",[]):
                    if i in ids:
                        rules[i].append(f["rule_name"])
            rows=[dict(id=e.id,stamp=e.timestamp,kind=e.event_type,host=e.host,source=e.source_type,
                     code=(e.metadata_json or {}).get("event_id"),rules=rules[e.id],
                     detail=" · ".join(str(v) for v in (e.process,e.path,e.user,e.ip,e.port,
                       (e.metadata_json or {}).get("content")) if v)[:500]) for e in events]
            return dict(rows=rows,edges=edges,observed_only=observed_only,version=self.revision,size=PAGE)


class Dashboard:
    def __init__(self):
        self.token=secrets.token_urlsafe(32)
        self.current=None
        self.server=None

    def publish(self,w):
        self.current=Selection(w.current_case.id,w.current_case.name+" / "+w.scope.currentText(),
            w.evidence_id,w.snapshot,w.cached_suspicious,w.cached_incidents)

    def url(self,view):
        if not self.server:
            owner=self
            class Handler(BaseHTTPRequestHandler):
                def log_message(self,*args):
                    pass

                def do_GET(self):
                    parts=urlsplit(self.path)
                    base="/"+owner.token+"/"
                    if (not parts.path.startswith(base) or self.headers.get("Host")!=owner.host
                            or self.headers.get("Sec-Fetch-Site")=="cross-site"):
                        return self.send_error(404)
                    route=parts.path[len(base):]
                    current=owner.current
                    mime="application/json"
                    try:
                        if route in ("study","experiments"):
                            body=Path(__file__).with_name("dashboard.html").read_bytes()
                            mime="text/html"
                        elif route=="version":
                            body=json.dumps(current.revision).encode()
                        elif route=="summary":
                            body=json.dumps(current.build(),default=str).encode()
                        elif route=="page":
                            args=parse_qs(parts.query)
                            idx=int(args["incident"][0])
                            page=int(args["page"][0])
                            if not (-1<=idx<len(current.incidents) and 0<=page<=10000000):
                                return self.send_error(400)
                            body=json.dumps(current.page(idx,page),default=str).encode()
                        else:
                            return self.send_error(404)
                    except (KeyError,ValueError,IndexError):
                        return self.send_error(400)
                    except Exception:
                        return self.send_error(500)
                    self.send_response(200)
                    self.send_header("Content-Type",mime+"; charset=utf-8")
                    self.send_header("Content-Length",str(len(body)))
                    self.send_header("Cache-Control","no-store")
                    self.send_header("Referrer-Policy","no-referrer")
                    self.send_header("Content-Security-Policy","default-src 'none'; connect-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
                    self.end_headers()
                    self.wfile.write(body)
            self.server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
            self.host="127.0.0.1:"+str(self.server.server_port)
            Thread(target=self.server.serve_forever,args=(0.1,),daemon=True).start()
        return f"http://{self.host}/{self.token}/{view}"

    def close(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server=None
