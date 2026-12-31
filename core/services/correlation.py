from typing import List, Dict, Any
from core.database.models import ForensicEvent
from PySide6.QtCore import QObject, Signal, Slot
import re
from core.database import SessionLocal

# Configurable weights for confidence scoring
WEIGHTS = {"time": 0.4, "entity": 0.4, "source": 0.2}


def calculate_temporal_score(
    event_a: ForensicEvent, event_b: ForensicEvent, max_window_seconds: int = 300
) -> float:
    """Calculates a temporal proximity score between 0.0 and 1.0."""
    time_diff = abs((event_a.timestamp - event_b.timestamp).total_seconds())
    if time_diff > max_window_seconds:
        return 0.0
    return 1.0 - (time_diff / max_window_seconds)


def correlate_events(
    events: List[ForensicEvent], max_window_seconds: int = 300, limit=None
) -> List[Dict[str, Any]]:
    """
    Applies deterministic rules to find relationships between events.
    Returns a list of relationship dictionaries ready for graph insertion.
    """
    ordered = sorted(events, key=lambda e: e.timestamp)
    relationships = []
    start = 0
    for i, event in enumerate(ordered):
        if limit and len(relationships)>=limit:
            break
        while (
            start < i
            and (event.timestamp - ordered[start].timestamp).total_seconds()
            > max_window_seconds
        ):
            start += 1
        if event.event_type not in {
            "connection",
            "process_started",
            "file_created",
            "usb_connected",
            "volume_mounted",
            "file_copied",
        }:
            continue
        relationships.extend(
            correlate_new_event(event, ordered[start:i], max_window_seconds)
        )
    return relationships


def correlate_new_event(
    new_event: ForensicEvent,
    history: List[ForensicEvent],
    max_window_seconds: int = 300,
) -> List[Dict[str, Any]]:
    """
    Correlates a single new event against a bounded history of past events.
    """
    relationships = []
    host_str_a = new_event.host or "localhost"

    # Intra-event Rule: Network -> Process (Live telemetry correlation)
    if (
        new_event.event_type == "connection"
        and new_event.pid
        and new_event.pid != "Unavailable"
        and new_event.process
        and new_event.process != "Unavailable"
        and new_event.ip
    ):
        relationships.append(
            {
                "source": {
                    "type": "Process",
                    "id": f"{host_str_a}_{new_event.pid}_{new_event.process}",
                },
                "target": {"type": "IP", "id": new_event.ip},
                "type": "CONNECTED_TO",
                "confidence": 1.0,
                "evidence_ids": [new_event.evidence_id],
                "reasons": [
                    f"Process {new_event.process} (PID {new_event.pid}) was recorded in a connection involving {new_event.ip}"
                ],
            }
        )

    for rel in relationships:
        rel.update(
            origin="Recorded",
            event_ids=[new_event.id],
            start_time=new_event.timestamp.isoformat(),
            end_time=new_event.timestamp.isoformat(),
        )
    # For a connection, only the latest process lifetime may own its PID.
    latest = None
    if new_event.event_type == "connection" and new_event.pid:
        latest = max((p for p in history if p.pid==new_event.pid and p.host==new_event.host
                      and p.case_id==new_event.case_id and p.timestamp<=new_event.timestamp
                      and p.event_type in {"process_started","process_stopped","process_terminated"}),
                     key=lambda p:p.timestamp, default=None)
    for past_event in history:
        if latest is not None and past_event.event_type=="process_started" and past_event is not latest:
            continue
        if past_event is new_event or (new_event.id and past_event.id == new_event.id):
            continue
        if past_event.case_id != new_event.case_id or past_event.host != new_event.host:
            continue
        if not new_event.host and past_event.evidence_id != new_event.evidence_id:
            continue
        before = len(relationships)
        host_str_b = past_event.host or "localhost"

        # Determine temporal order
        if past_event.timestamp <= new_event.timestamp:
            event_early, event_late = past_event, new_event
            host_early, host_late = host_str_b, host_str_a
        else:
            event_early, event_late = new_event, past_event
            host_early, host_late = host_str_a, host_str_b

        time_diff = abs((event_early.timestamp - event_late.timestamp).total_seconds())
        if time_diff > max_window_seconds:
            continue

        temp_score = calculate_temporal_score(
            event_early, event_late, max_window_seconds
        )

        early_meta = event_early.metadata_json or {}
        late_meta = event_late.metadata_json or {}
        guid = early_meta.get("process_guid")
        if (event_early.event_type == event_late.event_type == "process_started"
                and event_early.host and event_early.host == event_late.host
                and guid and str(guid).strip("{}0- ") and guid == late_meta.get("parent_process_guid")
                and guid != late_meta.get("process_guid")
                and all(e.process and e.pid for e in (event_early, event_late))):
            relationships.append({
                "source": {"type": "Process", "id": f"{host_early}_{event_early.pid}_{event_early.process}"},
                "target": {"type": "Process", "id": f"{host_late}_{event_late.pid}_{event_late.process}"},
                "type": "SPAWNED", "confidence": 1.0,
                "evidence_ids": [event_early.evidence_id, event_late.evidence_id],
                "reasons": ["Parent process GUID matches the earlier process on the same host."],
            })

        # Rule 1: Process -> Network
        if (
            event_early.event_type == "process_started"
            and event_late.event_type == "connection"
            and event_late.ip
        ):
            if (
                event_early.pid
                and event_early.pid != "Unavailable"
                and event_early.pid == event_late.pid
                and (not event_late.process or not event_early.process or
                     event_early.process.casefold() == event_late.process.casefold())
                and (not guid or not late_meta.get("process_guid") or guid == late_meta["process_guid"])
                and event_early.host == event_late.host
            ):
                conf = (
                    (WEIGHTS["time"] * temp_score)
                    + (WEIGHTS["entity"] * 1.0)
                    + (WEIGHTS["source"] * 0.9)
                )
                relationships.append(
                    {
                        "source": {
                            "type": "Process",
                            "id": f"{host_early}_{event_early.pid}_{event_early.process}",
                        },
                        "target": {"type": "IP", "id": event_late.ip},
                        "type": "CONNECTED_TO",
                        "confidence": round(min(conf, 1.0), 2),
                        "evidence_ids": [
                            event_early.evidence_id,
                            event_late.evidence_id,
                        ],
                        "reasons": [
                            f"Matching PID {event_early.pid} on host {host_early}",
                            f"Events occurred {time_diff} seconds apart",
                        ],
                    }
                )

        # Rule 2: File -> Process
        if (
            event_early.event_type == "file_created"
            and event_late.event_type == "process_started"
        ):
            if event_early.host == event_late.host:
                path_match = (
                    event_early.path
                    and event_late.path
                    and event_early.path.casefold() == event_late.path.casefold()
                )
                file_match = (
                    event_early.file
                    and event_late.process
                    and event_early.file == event_late.process
                )

                if path_match or (
                    file_match and not (event_early.path and event_late.path)
                ):
                    conf = (
                        (WEIGHTS["time"] * temp_score)
                        + (WEIGHTS["entity"] * (1.0 if path_match else 0.8))
                        + (WEIGHTS["source"] * 0.9)
                    )

                    reasons = []
                    if path_match:
                        reasons.append(
                            f"Matching exact path {event_early.path} on host {host_early}"
                        )
                    else:
                        reasons.append(
                            f"Matching filename {event_early.file} to process name on host {host_early}"
                        )
                    reasons.append(f"Events occurred {time_diff} seconds apart")

                    relationships.append(
                        {
                            "source": {
                                "type": "File",
                                "id": f"{host_early}_{event_early.file}",
                            },
                            "target": {
                                "type": "Process",
                                "id": f"{host_late}_{event_late.pid}_{event_late.process}",
                            },
                            "type": "EXECUTED_AS",
                            "confidence": round(min(conf, 1.0), 2),
                            "evidence_ids": [
                                event_early.evidence_id,
                                event_late.evidence_id,
                            ],
                            "reasons": reasons,
                        }
                    )

        # Rule 3: Browser Download -> File Created
        if (
            event_early.event_type == "download"
            and event_late.event_type == "file_created"
        ):
            if (
                event_early.file
                and event_early.file == event_late.file
                and event_early.host == event_late.host
            ):
                conf = (
                    (WEIGHTS["time"] * temp_score)
                    + (WEIGHTS["entity"] * 0.9)
                    + (WEIGHTS["source"] * 0.9)
                )
                relationships.append(
                    {
                        "source": {"type": "User", "id": event_early.user or "unknown"},
                        "target": {
                            "type": "File",
                            "id": f"{host_late}_{event_late.file}",
                        },
                        "type": "DOWNLOADED",
                        "confidence": round(min(conf, 1.0), 2),
                        "evidence_ids": [
                            event_early.evidence_id,
                            event_late.evidence_id,
                        ],
                        "reasons": [
                            f"User {event_early.user or 'unknown'} downloaded {event_early.file}",
                            f"Events occurred {time_diff} seconds apart",
                        ],
                    }
                )

        # Rule 4: User -> Process (Login)
        if (
            event_early.event_type == "login"
            and event_late.event_type == "process_started"
        ):
            if (
                event_early.user
                and event_early.user == event_late.user
                and event_early.host == event_late.host
            ):
                conf = (
                    (WEIGHTS["time"] * temp_score)
                    + (WEIGHTS["entity"] * 1.0)
                    + (WEIGHTS["source"] * 0.8)
                )
                relationships.append(
                    {
                        "source": {"type": "User", "id": event_early.user},
                        "target": {
                            "type": "Process",
                            "id": f"{host_late}_{event_late.pid}_{event_late.process}",
                        },
                        "type": "EXECUTED_BY",
                        "confidence": round(min(conf, 1.0), 2),
                        "evidence_ids": [
                            event_early.evidence_id,
                            event_late.evidence_id,
                        ],
                        "reasons": [
                            f"Process {event_late.process} started by user {event_early.user} shortly after login",
                            f"Events occurred {time_diff} seconds apart",
                        ],
                    }
                )

        # Rule 5: Process/File -> USB (Exfiltration)
        if event_early.event_type in [
            "file_accessed",
            "file_created",
            "process_started",
        ] and event_late.event_type in ["usb_connected", "volume_mounted"]:
            if event_early.host == event_late.host:
                conf = (
                    (WEIGHTS["time"] * temp_score)
                    + (WEIGHTS["entity"] * 0.7)
                    + (WEIGHTS["source"] * 0.9)
                )
                source_type = (
                    "Process" if event_early.event_type == "process_started" else "File"
                )
                source_id = (
                    f"{host_early}_{event_early.pid}_{event_early.process}"
                    if source_type == "Process"
                    else f"{host_early}_{event_early.file}"
                )
                relationships.append(
                    {
                        "source": {"type": source_type, "id": source_id},
                        "target": {
                            "type": "Device",
                            "id": f"{host_late}_USB_{event_late.device_id or 'unknown'}",
                        },
                        "type": "DEVICE_ACTIVITY_NEARBY",
                        "confidence": round(min(conf, 1.0), 2),
                        "evidence_ids": [
                            event_early.evidence_id,
                            event_late.evidence_id,
                        ],
                        "reasons": [
                            f"Temporal association only: {event_early.event_type} followed by {event_late.event_type}",
                            f"Events occurred {time_diff} seconds apart",
                        ],
                    }
                )

        if (
            event_early.event_type == "file_accessed"
            and event_late.event_type == "file_copied"
            and event_early.file
            and event_early.file == event_late.file
            and host_early == host_late
        ):
            relationships.append(
                {
                    "source": {
                        "type": "File",
                        "id": f"{host_early}_{event_early.file}",
                    },
                    "target": {
                        "type": "Copy event",
                        "id": f"copy_{event_late.id or event_late.evidence_id}",
                    },
                    "type": "POSSIBLE_COPY",
                    "confidence": round(0.6 * temp_score, 2),
                    "evidence_ids": [event_early.evidence_id, event_late.evidence_id],
                    "reasons": [
                        "File access and copy share a filename and host. Destination unconfirmed."
                    ],
                }
            )

        # Rule 6: Process Hash Matching
        if (
            event_early.event_type == "process_started"
            and event_late.event_type == "process_started"
        ):
            if (
                event_early.file_hash
                and event_late.file_hash
                and re.fullmatch(r"[0-9a-fA-F]{64}", event_early.file_hash)
            ):
                if (
                    event_early.file_hash == event_late.file_hash
                    and event_early.pid != event_late.pid
                ):
                    conf = 1.0  # Exact hash match is strong evidence
                    relationships.append(
                        {
                            "source": {
                                "type": "Process",
                                "id": f"{host_early}_{event_early.pid}_{event_early.process}",
                            },
                            "target": {
                                "type": "Process",
                                "id": f"{host_late}_{event_late.pid}_{event_late.process}",
                            },
                            "type": "SAME_HASH_AS",
                            "confidence": conf,
                            "evidence_ids": [
                                event_early.evidence_id,
                                event_late.evidence_id,
                            ],
                            "reasons": [
                                f"Identical SHA-256 hash: {event_early.file_hash}"
                            ],
                        }
                    )

        for rel in relationships[before:]:
            rel.update(
                origin="Inferred",
                event_ids=[event_early.id, event_late.id],
                start_time=event_early.timestamp.isoformat(),
                end_time=event_late.timestamp.isoformat(),
            )
    return relationships


class CorrelationWorker(QObject):
    correlations_found = Signal(list)
    graph_updated = Signal(object)  # emits nx_graph snapshot
    suspicious_updated = Signal(list)
    incidents_updated = Signal(list)
    analysis_error = Signal(str)

    def __init__(self, case_id: str, graph_db):
        super().__init__()
        self.case_id = case_id
        self.graph_db = graph_db
        # We will keep a reference to graph_db, but we should not do heavy modifications
        # unless synchronized. Actually, graph_db is thread-safe for simple adds, but networkx is not entirely.

    @Slot()
    def barrier(self):
        pass

    @Slot(list)
    def process_batch(self, events: List[ForensicEvent]):
        if not events:
            return

        db = SessionLocal()
        try:
            # Query history once for the batch
            history = (
                db.query(ForensicEvent)
                .filter(ForensicEvent.case_id == self.case_id)
                .order_by(ForensicEvent.timestamp.desc())
                .limit(100)
                .all()
            )

            ids = {ev.id for ev in events}
            history = [ev for ev in reversed(history) if ev.id not in ids]
            all_new_relationships = []

            for event in events:
                # We could optimize by correlating the whole batch against history, but correlate_new_event expects one
                rels = correlate_new_event(event, history, max_window_seconds=120)
                history.append(event)
                history = history[-100:]
                if rels:
                    all_new_relationships.extend(rels)

            if all_new_relationships:
                from core.database import EvidenceArtifact
                artifact_ids = {i for r in all_new_relationships for i in r["evidence_ids"]}
                hashes = dict(db.query(EvidenceArtifact.id, EvidenceArtifact.sha256_hash)
                              .filter(EvidenceArtifact.id.in_(artifact_ids),
                                      EvidenceArtifact.case_id == self.case_id).all())
                for rel in all_new_relationships:
                    rel["fingerprints"] = {i: hashes[i] for i in rel["evidence_ids"] if i in hashes}
                # Add to graph
                self.graph_db.populate_from_correlations(all_new_relationships)
                self.graph_db.save()

                # Snapshot graph for analysis
                graph_snapshot = self.graph_db.snapshot()

                # Run heavy analysis
                from core.services.suspicious import detect_suspicious_activity
                from core.services.reconstruction import reconstruct_incidents

                suspicious = detect_suspicious_activity(graph_snapshot)
                incidents = reconstruct_incidents(graph_snapshot, suspicious)

                self.correlations_found.emit(all_new_relationships)

                self.suspicious_updated.emit(suspicious)
                self.incidents_updated.emit(incidents)
                self.graph_updated.emit(graph_snapshot)

        except Exception as e:
            self.analysis_error.emit(str(e))
        finally:
            db.close()
