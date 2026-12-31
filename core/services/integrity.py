from core.clock import utc_now
import hashlib
import os
import hmac
import re


def calculate_sha256(file_path: str, chunk_size: int = 8192) -> str:
    """Calculates the SHA-256 hash of a file."""
    if chunk_size <= 0:
        raise ValueError("Invalid block size")
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        before = os.fstat(f.fileno())
        for byte_block in iter(lambda: f.read(chunk_size), b""):
            sha256_hash.update(byte_block)
        with open(file_path, "rb") as reopened:
            final = os.fstat(reopened.fileno())
        for state in (os.fstat(f.fileno()), final):
            if any(getattr(before, k) != getattr(state, k)
                   for k in ("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns")):
                raise OSError("Evidence changed during hashing")
    return sha256_hash.hexdigest()


def verify_integrity(file_path: str, expected_hash: str):
    """Verifies if the file's current hash matches the expected hash."""
    if not os.path.exists(file_path):
        return "MISSING/UNVERIFIABLE", None

    try:
        current_hash = calculate_sha256(file_path)
        if not re.fullmatch("[a-fA-F0-9]{64}", expected_hash or ""):
            return "MISSING/UNVERIFIABLE", current_hash
        if hmac.compare_digest(current_hash, expected_hash.lower()):
            return "VALID", current_hash
        return "MODIFIED", current_hash
    except Exception:
        return "MISSING/UNVERIFIABLE", None


def verify_all_evidence(db, case_id: str, evidence_id=None):
    from core.database.models import EvidenceArtifact, AuditLog

    artifacts = db.query(EvidenceArtifact).filter_by(case_id=case_id)
    if evidence_id is not None:
        artifacts = artifacts.filter_by(id=evidence_id)
    results = []

    for artifact in artifacts:
        status, current_hash = verify_integrity(
            artifact.storage_path, artifact.sha256_hash
        )

        mapped_status = "VALID"
        if status == "MODIFIED":
            mapped_status = "MODIFIED"
        elif status == "MISSING/UNVERIFIABLE":
            mapped_status = "UNVERIFIABLE"

        if mapped_status != artifact.integrity_status:
            old_status = artifact.integrity_status
            artifact.integrity_status = mapped_status
            audit = AuditLog(
                actor="investigator",
                action="INTEGRITY_STATUS_CHANGED",
                object_id=artifact.id,
                description=f"Integrity status changed {old_status} -> {mapped_status} for {artifact.filename}",
            )
            db.add(audit)

        results.append(
            {
                "evidence_id": artifact.id,
                "source": f"{artifact.source_type} ({artifact.filename})"
                if artifact.filename
                else artifact.source_type,
                "original_hash": artifact.sha256_hash,
                "current_hash": current_hash or "N/A",
                "status": mapped_status,
                "time": utc_now().strftime("%Y-%m-%d %H:%M:%S"),
            }
        )

    db.add(
        AuditLog(
            actor="investigator",
            action="INTEGRITY_CHECK",
            object_id=evidence_id or case_id,
            description=f"Checked {len(results)} artifacts, {sum(r['status'] != 'VALID' for r in results)} exceptions",
        )
    )
    db.commit()
    return results
