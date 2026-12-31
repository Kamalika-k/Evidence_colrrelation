"""Independent, append-compatible checkpoints. Keep the receipt off the workstation."""
import hashlib
import json
from pathlib import Path
from core.database.models import AuditLog, AuditSeal, EvidenceArtifact, check_chain
from core.services.integrity import verify_integrity


def checkpoint(db, prior=None):
    status = check_chain(db)
    count = db.query(AuditSeal).count()
    if "mismatch" in status or db.query(AuditLog).count() != count:
        raise ValueError("Broken chain or unsealed entries. Investigate before issuing a receipt.")
    if prior is not None:
        if not isinstance(prior, dict) or prior.get("version") != 1:
            raise ValueError("Unknown receipt format")
        length = prior.get("entries")
        if type(length) is not int or length < 0 or length > count:
            raise ValueError("Invalid checkpoint or database rollback")
        seal = db.get(AuditSeal, length, populate_existing=True) if length else None
        if prior.get("head") != (seal.digest if seal else "0"*64):
            raise ValueError("Historical chain head differs from the external receipt")
        if not isinstance(prior.get("artifacts"), dict):
            raise ValueError("Missing evidence manifest")
    manifest = {}
    for item in db.query(EvidenceArtifact).populate_existing().yield_per(128):
        fields = [item.id, item.case_id, item.filename, item.original_path, item.file_size,
                  item.sha256_hash, item.collection_timestamp.isoformat(), item.created_by]
        manifest[item.id] = hashlib.sha256(json.dumps(fields).encode()).hexdigest()
        if verify_integrity(item.storage_path, item.sha256_hash)[0] != "VALID":
            raise ValueError(f"Evidence missing or changed: {item.id}")
    if prior is not None and any(manifest.get(k) != v or k not in manifest
                                 for k,v in prior["artifacts"].items()):
        raise ValueError("An earlier evidence record was changed or removed")
    last = db.get(AuditSeal, count, populate_existing=True) if count else None
    return dict(version=1, entries=count, head=last.digest if last else "0"*64,
                artifacts=manifest)


def receipt_file(db, filename, verify):
    path = Path(filename)
    if verify:
        prior = json.loads(path.read_text(encoding="utf8"))
        checkpoint(db, prior)
        return "Historical chain, custody metadata and evidence hashes verified."
    receipt = checkpoint(db)
    with path.open("x", encoding="utf8") as output:
        json.dump(receipt, output, indent=2)
    return "Receipt saved. Protect it separately on trusted read-only storage."
