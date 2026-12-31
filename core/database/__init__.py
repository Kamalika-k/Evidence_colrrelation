from .engine import engine, Base, SessionLocal, get_db
from .models import Case, EvidenceArtifact, ForensicEvent, AuditLog


def init_db():
    Base.metadata.create_all(bind=engine)
    # Also update existing SQLite workspaces without rewriting their records.
    with engine.begin() as connection:
        for name, table, keys in (
            ("evidence_order", "forensic_events", "evidence_id, timestamp, id"),
            ("case_time", "forensic_events", "case_id, timestamp, id"),
            ("file_time", "forensic_events", "case_id, evidence_id, timestamp, id"),
            ("artifact_time", "evidence_artifacts", "case_id, collection_timestamp"),
            ("audit_scope", "audit_logs", "object_id, timestamp"),
        ):
            connection.exec_driver_sql(f"CREATE INDEX IF NOT EXISTS ix_{name} ON {table} ({keys})")


__all__ = [
    "engine",
    "Base",
    "SessionLocal",
    "get_db",
    "Case",
    "EvidenceArtifact",
    "ForensicEvent",
    "AuditLog",
    "init_db",
]
