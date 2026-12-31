"""Event-level scoring, isolated from feature extraction and rule execution."""
from pathlib import Path
import csv
import json
from core.database import ForensicEvent, EvidenceArtifact, AuditLog
from core.services.integrity import calculate_sha256


def score_labels(labels, predicted):
    tp = fp = tn = fn = 0
    for key, actual in labels.items():
        if key in predicted:
            if actual:
                tp += 1
            else:
                fp += 1
        elif actual:
            fn += 1
        else:
            tn += 1

    def ratio(a, b):
        return round(a/b, 5) if b else None

    return dict(labeled=len(labels), TP=tp, FP=fp, TN=tn, FN=fn,
                accuracy=ratio(tp+tn,len(labels)),
                confusion_matrix=[[tn,fp],[fn,tp]],
                precision=ratio(tp,tp+fp), recall=ratio(tp,tp+fn),
                F1=ratio(2*tp,2*tp+fp+fn))


def event_query(db, case_id, evidence_id):
    query = db.query(ForensicEvent.id, ForensicEvent.timestamp, ForensicEvent.event_type,
                     EvidenceArtifact.sha256_hash).join(EvidenceArtifact).filter(
        ForensicEvent.case_id==case_id, EvidenceArtifact.case_id==case_id)
    return query.filter(ForensicEvent.evidence_id==evidence_id) if evidence_id else query


def template(db, case_id, evidence_id, path):
    if Path(path).resolve().is_relative_to(Path("data").resolve()):
        raise ValueError("Save outside the evidence directory.")
    with open(path,"x",newline="",encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["event_id","label","utc","action","artifact_sha256"])
        for key, stamp, action, digest in event_query(db,case_id,evidence_id).order_by(ForensicEvent.timestamp).yield_per(500):
            writer.writerow([key,"",stamp,action if action[:1].isalnum() else "'"+action,digest])


def compare_case(db, case_id, evidence_id, labels, snapshot):
    """Compare record-rule seeds with one-hop expansion on recorded entity links."""
    from collections import defaultdict
    from bisect import bisect_left
    candidates = set(labels)
    seeds = {i for finding in snapshot.graph.get("record_findings", [])
             for i in finding.get("event_ids", []) if i}
    candidates.update(seeds)
    stamps = {}
    query = event_query(db,case_id,evidence_id)
    keys = sorted(candidates)
    for offset in range(0,len(keys),500):
        for key, stamp, _, _ in query.filter(ForensicEvent.id.in_(keys[offset:offset+500])):
            stamps[key] = stamp
    seeds &= stamps.keys()
    by_entity = defaultdict(set)
    for u,v,edge in snapshot.edges(data=True):
        ids = set(edge.get("event_ids") or []) & candidates
        for node in (u,v):
            by_entity[node].update(ids)
    static, temporal = seeds.copy(), seeds.copy()
    for ids in by_entity.values():
        times = sorted(stamps[i] for i in ids & seeds)
        if not times:
            continue
        static.update(ids)
        for key in ids & labels.keys():
            stamp = stamps[key]
            pos = bisect_left(times,stamp)
            if any(abs((stamp-other).total_seconds()) <= 300
                   for other in times[max(0,pos-1):pos+1]):
                temporal.add(key)
    return {name:score_labels(labels, predicted) for name,predicted in
            (("Record rules", seeds), ("Graph",static), ("Temporal graph",temporal))}


def evaluate_relationships(db, case_id, evidence_id, snapshot, path):
    """Score an independently enumerated universe of directed event pairs."""
    if snapshot is None:
        raise ValueError("Load a graph before scoring pairs.")
    digest = calculate_sha256(path)
    labels = {}
    ids = set()
    with open(path, encoding="utf-8-sig", newline="") as stream:
        for i,row in enumerate(csv.DictReader(stream),2):
            left,right,kind,label = (str(row.get(k) or "").strip() for k in
                ("source_event_id","target_event_id","relationship_type","label"))
            if not label:
                continue
            key = (left,right,kind.upper())
            if label not in ("0","1") or not all(key) or left==right or key in labels:
                raise ValueError(f"Invalid or duplicate relationship on row {i}")
            ids.update([left,right])
            labels[key] = int(label)
    if not labels:
        raise ValueError("Supply labeled candidate event pairs, including nonlinks.")
    query = event_query(db,case_id,evidence_id)
    ids = sorted(ids)
    for start in range(0,len(ids),500):
        batch = ids[start:start+500]
        if query.filter(ForensicEvent.id.in_(batch)).count()!=len(batch):
            raise ValueError("Some event IDs fall outside the selected scope.")
    predicted = set()
    for _,_,edge in snapshot.edges(data=True):
        for match in edge.get("support") or [edge]:
            pair = match.get("event_ids") or []
            if len(pair)==2:
                predicted.add((*pair,edge["relationship_type"].upper()))
    if digest!=calculate_sha256(path):
        raise ValueError("Labels changed during evaluation.")
    scores=score_labels(labels,predicted)
    scores.update(total=query.count(),labels_sha256=digest, unscored_predictions=len(predicted-labels.keys()))
    db.add(AuditLog(actor="investigator",action="RELATIONSHIP_SCORE",object_id=evidence_id or case_id,
                    description=json.dumps(scores)))
    db.commit()
    return scores


def evaluate(db, case_id, evidence_id, findings, path, snapshot=None):
    labels = {}
    digest = calculate_sha256(path)
    with open(path, encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if "source_event_id" in (reader.fieldnames or []):
            return evaluate_relationships(db,case_id,evidence_id,snapshot,path)
        if not {"event_id","label"} <= set(reader.fieldnames or []):
            raise ValueError("Use event_id,label or source_event_id,target_event_id,relationship_type,label.")
        for i,row in enumerate(reader,2):
            label = row["label"].strip()
            if not label:
                continue
            key = row["event_id"].strip()
            if label not in ("0","1") or key in labels or not key:
                raise ValueError(f"Invalid or duplicate label on row {i}. Use one 0 or 1 per event.")
            labels[key] = int(label)
    if not labels:
        raise ValueError("No labels found. Fill the label column with 0 or 1.")
    query = event_query(db,case_id,evidence_id)
    keys = list(labels)
    for i in range(0,len(keys),500):
        chunk = keys[i:i+500]
        if query.filter(ForensicEvent.id.in_(chunk)).count()!=len(chunk):
            raise ValueError("Some labels refer to events outside this selection.")
    if calculate_sha256(path)!=digest:
        raise ValueError("Labels changed while scoring.")
    scores = score_labels(labels,{i for f in findings for i in f["event_ids"]})
    if snapshot is not None:
        scores["comparison"] = compare_case(db,case_id,evidence_id,labels,snapshot)
    scores.update(total=query.count(), labels_sha256=digest)
    db.add(AuditLog(actor="investigator", action="LABEL_SCORE", object_id=evidence_id or case_id,
                    description=json.dumps(scores)))
    db.commit()
    return scores
