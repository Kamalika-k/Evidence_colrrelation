import time
import json
from itertools import islice
from core.database import AuditLog
from core.services.report_parser import detect_format
from core.services.streaming import store_stream, analyze_stream, LIMIT
from core.services.investigation import contextual_links
from typing import Dict, Any, List, Optional, Callable
from sqlalchemy.orm import Session
from PySide6.QtCore import QObject, Signal, Slot

from core.database.models import ForensicEvent, EvidenceArtifact
from core.database import SessionLocal
from core.services.ingestion import ingest_preserved_evidence
from core.services.report_parser import parse_report, ParseResult
from core.services.normalization import normalize_records, bulk_store_events
from core.services.correlation import correlate_events
from core.services.graph import EvidenceGraph
from core.services.suspicious import detect_suspicious_activity, windows_findings
from core.services.integrity import verify_integrity
from core.services.behavior import behavior_findings
from core.services.reconstruction import reconstruct_incidents
from core.services.classification import ClassificationEngine


ProgressCallback = Optional[Callable[[str], None]]


class OfflineAnalysisWorker(QObject):
    progress = Signal(str)
    analysis_complete = Signal(object)
    analysis_error = Signal(str)

    def __init__(
        self,
        case_id: str,
        source_file_path: str,
        graph_db: EvidenceGraph,
        actor: str = "investigator",
        force_source_type: Optional[str] = None,
    ):
        super().__init__()
        self.case_id = case_id
        self.source_file_path = source_file_path
        self.graph_db = graph_db
        self.actor = actor
        self.force_source_type = force_source_type

    @Slot()
    def run(self):
        db = SessionLocal()
        try:
            result = run_offline_analysis(
                db=db,
                case_id=self.case_id,
                source_file_path=self.source_file_path,
                graph_db=self.graph_db,
                actor=self.actor,
                force_source_type=self.force_source_type,
                progress_cb=lambda msg: self.progress.emit(msg),
            )
            if result.evidence:
                db.refresh(result.evidence)
            db.expunge_all()
            self.analysis_complete.emit(result)
        except Exception as e:
            self.analysis_error.emit(str(e))
        finally:
            db.close()


class OfflineAnalysisResult:
    def __init__(self):
        self.limited = False
        self.streaming = False
        self.success: bool = False
        self.error_message: Optional[str] = None

        self.evidence: Optional[EvidenceArtifact] = None
        self.parse_result: Optional[ParseResult] = None

        self.verification = "Unchecked"
        self.current_hash = None
        self.records_read = 0
        self.file_graph = None
        self.events_extracted: int = 0
        self.events_stored: int = 0

        self.suspicious_activities: List[Dict[str, Any]] = []
        self.cross_matches = 0
        self.relationships: List[Dict[str, Any]] = []
        self.incidents: List[Dict[str, Any]] = []

        self.classification_counts: Dict[str, int] = {
            "USER_ACTIVITY": 0,
            "BACKGROUND_ACTIVITY": 0,
            "SUSPICIOUS_ACTIVITY": 0,
            "CORRELATED_ACTIVITY": 0,
            "UNKNOWN": 0,
        }

        self.events: List[ForensicEvent] = []

    def summary_dict(self) -> Dict[str, Any]:
        return {
            "records_read": self.records_read,
            "coverage": self.events_extracted / self.records_read if self.records_read else None,
            "verification": self.verification,
            "current_hash": self.current_hash,
            "success": self.success,
            "error_message": self.error_message,
            "evidence_id": self.evidence.id if self.evidence else None,
            "filename": self.evidence.filename if self.evidence else None,
            "sha256": self.evidence.sha256_hash if self.evidence else None,
            "format_detected": self.parse_result.format_detected
            if self.parse_result
            else None,
            "source_type_detected": self.parse_result.source_type_detected
            if self.parse_result
            else None,
            "records_parsed": self.parse_result.records_parsed
            if self.parse_result
            else 0,
            "records_failed": self.parse_result.records_failed
            if self.parse_result
            else 0,
            "events_extracted": self.events_extracted,
            "events_stored": self.events_stored,
            "suspicious_activities": len(self.suspicious_activities),
            "relationships": len(self.relationships),
            "cross_matches": self.cross_matches,
            "incidents": len(self.incidents),
            "classification_counts": dict(self.classification_counts),
        }


def _emit(progress_cb: ProgressCallback, msg: str) -> None:
    if progress_cb:
        try:
            progress_cb(msg)
        except Exception:
            pass


def run_offline_analysis(
    db: Session,
    case_id: str,
    source_file_path: str,
    graph_db: EvidenceGraph,
    actor: str = "investigator",
    force_source_type: Optional[str] = None,
    progress_cb: ProgressCallback = None,
) -> OfflineAnalysisResult:
    import psutil
    process = psutil.Process()
    started = time.perf_counter()
    cpu_start = time.process_time()
    result = OfflineAnalysisResult()

    try:
        if case_id != graph_db.case_id:
            raise ValueError("Graph belongs to another case")
        _emit(progress_cb, "Preserving evidence...")
        evidence = ingest_preserved_evidence(
            db, case_id, source_file_path, "offline_report", actor
        )
        result.evidence = evidence
        _emit(progress_cb, f"SHA-256 calculated: {evidence.sha256_hash[:16]}...")

        _emit(progress_cb, "Parsing report...")
        fmt = detect_format(evidence.storage_path)
        result.streaming = fmt in {"PCAP","JSONL"} or (fmt in {"CSV","JSON","EVTX"} and evidence.file_size >= 1048576)
        if result.streaming:
            store_stream(db,result,actor,progress_cb,force_source_type)
            parse_result = result.parse_result
        else:
            parse_result = parse_report(evidence.storage_path)
            result.parse_result = parse_result
            result.records_read = len(parse_result.records) + parse_result.records_failed
            if fmt in {"JSON","CSV","EVTX"} and result.records_read > 1000:
                result.streaming = True
                result.records_read = 0
                parse_result = result.parse_result = None
                store_stream(db,result,actor,progress_cb,force_source_type)
                parse_result = result.parse_result
        result.verification, result.current_hash = verify_integrity(
            evidence.storage_path, evidence.sha256_hash
        )
        if result.verification != "VALID":
            db.rollback()
            result.error_message = "Preserved copy failed verification. Analysis stopped."
            return result

        if not parse_result.success:
            db.rollback()
            result.success = False
            result.error_message = (
                parse_result.error_message
                or "Unsupported or unparseable evidence format"
            )
            _emit(progress_cb, f"Warning: {result.error_message}")
            return result

        source_type = force_source_type or parse_result.source_type_detected
        evidence.source_type = source_type
        db.commit()
        db.refresh(evidence)

        _emit(progress_cb, "Normalizing events...")
        if result.streaming:
            result.events_stored = result.events_extracted = parse_result.records_parsed
            _emit(progress_cb, "Correlating ordered chunks...")
            findings, rels = analyze_stream(db,result)
            events_sorted = []
        else:
            events_sorted = sorted(normalize_records(parse_result.records,source_type,case_id,evidence.id),
                                   key=lambda e:e.timestamp)
            parse_result.records_failed += len(parse_result.records)-len(events_sorted)
            parse_result.records_parsed = len(events_sorted)
            if not events_sorted:
                result.error_message = "Evidence preserved. No usable dated events."
                return result
            result.events = events_sorted
            result.events_extracted = len(events_sorted)
            result.events_stored = bulk_store_events(db,events_sorted,evidence.id,actor)
            findings = windows_findings(events_sorted) + behavior_findings(events_sorted)
            rels = correlate_events(events_sorted, max_window_seconds=300, limit=LIMIT+1)
            if len(rels)>LIMIT:
                result.limited = True
                rels = rels[:LIMIT]

        result.relationships = list(rels)
        for rel in rels:
            rel["fingerprints"] = {evidence.id:evidence.sha256_hash}
        _emit(progress_cb, "Joining case sources by host, identity, path and time...")
        existing = {(r["type"], tuple(r.get("event_ids",[]))) for r in rels}
        fresh = (r for r in contextual_links(db,evidence)
                 if (r["type"],tuple(r["event_ids"])) not in existing)
        joined = list(islice(fresh, LIMIT+1))
        if len(joined)>LIMIT:
            result.limited = True
            joined = joined[:LIMIT]
        result.cross_matches = sum(len(set(r["evidence_ids"]))>1 for r in joined)
        result.relationships.extend(r for r in joined if len(set(r["evidence_ids"]))==1)
        hashes = {evidence.id:evidence.sha256_hash}
        for rel in joined:
            for i in rel["evidence_ids"]:
                if i not in hashes:
                    hashes[i] = db.get(EvidenceArtifact,i).sha256_hash
            rel["fingerprints"] = {i:hashes[i] for i in rel["evidence_ids"]}
        if rels or findings or joined:
            with graph_db.lock:
                graph_db.graph.graph.setdefault("record_findings", []).extend(findings)
                graph_db.populate_from_correlations(rels + joined)
            graph_db.save()

        graph_snapshot = graph_db.snapshot(evidence.id)
        result.file_graph = graph_snapshot

        _emit(progress_cb, "Running suspicious detection engine...")
        suspicious = detect_suspicious_activity(graph_snapshot)
        result.suspicious_activities = suspicious
        _emit(progress_cb, f"Suspicious detection: {len(suspicious)} findings")

        _emit(progress_cb, "Reconstructing incidents...")
        incidents = reconstruct_incidents(graph_snapshot, suspicious)
        result.incidents = incidents
        _emit(
            progress_cb,
            f"Incident reconstruction: {len(incidents)} potential incidents",
        )

        cls_engine = ClassificationEngine()
        for ev in events_sorted:
            r = cls_engine.classify_event(ev, graph_snapshot, suspicious)
            cls = r["classification"]
            if cls in result.classification_counts:
                result.classification_counts[cls] += 1

        unknown = db.query(ForensicEvent).filter(
            ForensicEvent.evidence_id==evidence.id,
            ForensicEvent.event_type.in_(["unknown","unknown_sysmon"])).count()
        elapsed = time.perf_counter() - started
        cpu_seconds = time.process_time() - cpu_start
        summary = dict(cpu_seconds=round(cpu_seconds,5),cpu_percent=round(100*cpu_seconds/max(elapsed,1e-9),2),
                       unknown=unknown,rss_mib=round(process.memory_info().rss/1048576,1),read=result.records_read, stored=result.events_stored,
                       seconds=round(time.perf_counter()-started,4),streamed=result.streaming,
                       limited=result.limited, cross_matches=result.cross_matches)
        db.add(AuditLog(actor=actor, action="IMPORT_METRICS",object_id=evidence.id,
                        description=json.dumps(summary)))
        db.commit()
        result.success = True
        _emit(progress_cb, "Finalizing analysis...")
        _emit(progress_cb, "Analysis Complete")
        return result

    except Exception as e:
        db.rollback()
        result.success = False
        result.error_message = f"Analysis error: {e}"
        return result
