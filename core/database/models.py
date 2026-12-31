from core.clock import utc_now
import uuid
from sqlalchemy import Column, String, Integer, DateTime, ForeignKey, JSON
from sqlalchemy.orm import relationship
from .engine import Base


def generate_uuid():
    return str(uuid.uuid4())


class Case(Base):
    __tablename__ = "cases"

    id = Column(String, primary_key=True, default=generate_uuid)
    name = Column(String, nullable=False)
    description = Column(String, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    evidence = relationship("EvidenceArtifact", back_populates="case")
    events = relationship("ForensicEvent", back_populates="case")


class EvidenceArtifact(Base):
    __tablename__ = "evidence_artifacts"

    id = Column(String, primary_key=True, default=generate_uuid)
    case_id = Column(String, ForeignKey("cases.id"), nullable=False)
    filename = Column(String, nullable=False)
    source_type = Column(
        String, nullable=False
    )  # e.g., "windows_log", "browser", "network"
    original_path = Column(String, nullable=False)

    @property
    def storage_path(self):
        """Resolve managed copies after restoring a project without changing custody metadata."""
        from pathlib import Path
        path = Path(self.original_path)
        for parent in (path.parent, path.parent.parent):
            if (parent.name == self.case_id and parent.parent.name == "evidence"
                    and parent.parent.parent.name == "data"
                    and path.parent.name in (self.case_id, "preserved")):
                return str(Path.cwd() / path.relative_to(parent.parent.parent.parent))
        return self.original_path

    collection_timestamp = Column(DateTime, default=utc_now)
    file_size = Column(Integer, nullable=False)
    sha256_hash = Column(String, nullable=False)
    mime_type = Column(String, nullable=True)
    created_by = Column(String, nullable=False)
    integrity_status = Column(String, default="VALID")  # "VALID" or "MODIFIED"

    case = relationship("Case", back_populates="evidence")
    events = relationship("ForensicEvent", back_populates="evidence")


class ForensicEvent(Base):
    __tablename__ = "forensic_events"

    id = Column(String, primary_key=True, default=generate_uuid)
    case_id = Column(String, ForeignKey("cases.id"), nullable=False)
    evidence_id = Column(String, ForeignKey("evidence_artifacts.id"), nullable=False)

    timestamp = Column(DateTime, nullable=False)
    source_type = Column(String, nullable=False)
    event_type = Column(String, nullable=False)

    # Common extracted entities
    user = Column(String, nullable=True)
    host = Column(String, nullable=True)
    process = Column(String, nullable=True)
    pid = Column(Integer, nullable=True)
    parent_process = Column(String, nullable=True)
    file = Column(String, nullable=True)
    file_hash = Column(String, nullable=True)
    path = Column(String, nullable=True)
    ip = Column(String, nullable=True)
    domain = Column(String, nullable=True)
    port = Column(Integer, nullable=True)
    device_id = Column(String, nullable=True)

    metadata_json = Column(JSON, nullable=True)  # Store original unparsed fields

    case = relationship("Case", back_populates="events")
    evidence = relationship("EvidenceArtifact", back_populates="events")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String, primary_key=True, default=generate_uuid)
    timestamp = Column(DateTime, default=utc_now)
    actor = Column(String, nullable=False)
    action = Column(String, nullable=False)
    object_id = Column(String, nullable=False)
    description = Column(String, nullable=True)

from sqlalchemy import event, select
import hashlib
import json


class AuditSeal(Base):
    __tablename__ = "audit_seals"
    sequence = Column(Integer, primary_key=True)
    log_id = Column(String, nullable=False, unique=True)
    digest = Column(String, nullable=False)


def audit_digest(previous, row):
    fields = [previous, row.id, row.timestamp.isoformat(), row.actor,
              row.action, row.object_id, row.description]
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()


@event.listens_for(AuditLog, "after_insert")
def seal_entry(mapper, connection, row):
    # Same SQLite writer transaction as the audit entry.
    previous = connection.scalar(select(AuditSeal.digest).order_by(AuditSeal.sequence.desc()).limit(1))
    connection.execute(AuditSeal.__table__.insert().values(
        log_id=row.id, digest=audit_digest(previous or "0"*64, row)))


def check_chain(db):
    previous = "0"*64
    count = 0
    for seal, row in (db.query(AuditSeal, AuditLog).outerjoin(
            AuditLog, AuditSeal.log_id == AuditLog.id).populate_existing()
            .order_by(AuditSeal.sequence).yield_per(500)):
        count += 1
        if (row is None or seal.sequence != count or
                seal.digest != audit_digest(previous, row)):
            return f"Audit chain mismatch at entry {count}"
        previous = seal.digest
    legacy = db.query(AuditLog).count() - count
    return f"{count} verified entries | {legacy} unsealed entries | Head SHA-256 {previous}"
