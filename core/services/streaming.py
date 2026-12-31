"""Chunked ingestion and conservative cross-artifact process matching."""
from collections import deque, defaultdict
from itertools import islice
from core.database import ForensicEvent, AuditLog
from core.services.report_parser import detect_format, detect_source_type, ParseResult
from core.services.normalization import normalize_records
from core.services.readers import mapped_rows
from core.services.correlation import correlate_new_event
from core.services.behavior import behavior_findings
from core.services.suspicious import windows_findings

CHUNK = 500
LIMIT = 5000


def store_stream(db, result, actor, progress, override):
    artifact = result.evidence
    info = result.parse_result = ParseResult()
    info.format_detected = detect_format(artifact.storage_path)
    source = mapped_rows(artifact.storage_path, info.format_detected)
    while batch := list(islice(source, CHUNK)):
        result.records_read += len(batch)
        valid = [r for r in batch if r]
        if not info.records_parsed and valid:
            info.source_type_detected = override or detect_source_type(valid)
        events = list(normalize_records(valid, info.source_type_detected, artifact.case_id, artifact.id))
        # Stored events are queried back in time order. Avoid allocating ORM
        # identity-map entries for a batch that will never be reused.
        if events:
            db.bulk_save_objects(events)
        stored = len(events)
        del events
        info.records_parsed += stored
        info.records_failed += len(batch) - stored
        if progress and result.records_read % 5000 == 0:
            progress(f"Read {result.records_read:,} records")
    info.success = bool(info.records_parsed)
    artifact.source_type = info.source_type_detected
    db.add(AuditLog(actor=actor, action="EVIDENCE_NORMALIZED", object_id=artifact.id,
                    description=f"Normalized {info.records_parsed} events in chunks"))


def analyze_stream(db, result):
    query = db.query(ForensicEvent).filter_by(evidence_id=result.evidence.id)
    events = iter(query.order_by(ForensicEvent.timestamp, ForensicEvent.id).yield_per(CHUNK))
    history = deque(maxlen=128)
    findings, links, seen = [], [], set()
    behavior_state = {}
    failures = defaultdict(deque)
    while batch := list(islice(events, CHUNK)):
        if len(failures)>5000:
            failures = defaultdict(deque, {k:v for k,v in failures.items() if v and
                (batch[0].timestamp-v[-1].timestamp).total_seconds()<=300})
            if len(failures)>5000:
                result.limited = True
                failures.clear()
        for item in windows_findings(batch, failures) + behavior_findings(batch, behavior_state):
            if item["activity_id"] not in seen:
                if len(findings) >= LIMIT:
                    result.limited = True
                    break
                findings.append(item)
                seen.add(item["activity_id"])
        for e in batch:
            if e.event_type in {"connection","process_started","file_created","usb_connected","volume_mounted","file_copied"}:
                if len(links) < LIMIT:
                    links.extend(correlate_new_event(e,history,300))
                else:
                    result.limited = True
            if e.event_type == "packet":
                packet_link(e, links, result)
            history.append(e)
    if len(links)>LIMIT:
        result.limited = True
    return findings, links[:LIMIT]


def packet_link(e, links, result):
    if len(links) >= LIMIT:
        result.limited = True
        return
    src = e.metadata_json.get("source_ip")
    if not src or not e.ip:
        return
    links.append(dict(source=dict(id=src,type="IP"),target=dict(id=e.ip,type="IP"),
                      flow=[e.metadata_json.get("protocol"), sorted([
                          [src, e.metadata_json.get("source_port") or 0], [e.ip, e.port or 0]])],
                      type="PACKET_TO", confidence=1.0, origin="Recorded",
                      start_time=e.timestamp.isoformat(),end_time=e.timestamp.isoformat(),
                      event_ids=[e.id], evidence_ids=[e.evidence_id],
                      reasons=[f"Packet header: {e.metadata_json.get('protocol')} to port {e.port or 'unknown'}"]))
