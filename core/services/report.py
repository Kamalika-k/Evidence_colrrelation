"""Case-scoped, non-overwriting PDF, text and JSON exports."""

import json
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy import select, or_
from core.database import AuditLog, Case, EvidenceArtifact, ForensicEvent
from core.services.integrity import calculate_sha256, verify_all_evidence
from core.services.reconstruction import reconstruct_incidents
from core.services.suspicious import detect_suspicious_activity


def fields(row):
    return {c.name: getattr(row, c.name) for c in row.__table__.columns}


def audit_rows(db, case_id, evidence_id=None):
    if evidence_id is not None:
        return db.query(AuditLog).join(
            EvidenceArtifact, EvidenceArtifact.id == AuditLog.object_id
        ).filter(EvidenceArtifact.case_id == case_id, EvidenceArtifact.id == evidence_id).order_by(AuditLog.timestamp.desc())
    ids = select(EvidenceArtifact.id).where(EvidenceArtifact.case_id == case_id)
    return (
        db.query(AuditLog)
        .filter(or_(AuditLog.object_id == case_id, AuditLog.object_id.in_(ids)))
        .order_by(AuditLog.timestamp.desc())
    )


def export_case(db, case_id, graph, destination, evidence_id=None):
    if case_id != graph.case_id:
        raise ValueError("Graph belongs to another case")
    path = Path(destination).resolve()
    if path.exists() or path.is_relative_to(Path("data").resolve()):
        raise ValueError("Choose a new filename outside the data folder.")
    artifacts = db.query(EvidenceArtifact).filter_by(case_id=case_id)
    events = db.query(ForensicEvent).filter_by(case_id=case_id)
    case = fields(db.get(Case, case_id))
    if evidence_id is not None:
        artifacts = artifacts.filter_by(id=evidence_id)
        artifact = artifacts.one()
        events = events.filter_by(evidence_id=evidence_id)
        case["name"] += " / " + artifact.filename
        case["description"] = "Single-file review"
    checks = verify_all_evidence(db, case_id, evidence_id)
    snapshot = graph.snapshot(evidence_id)
    findings = detect_suspicious_activity(snapshot)
    ordered = events.order_by(ForensicEvent.timestamp, ForensicEvent.id)
    total = events.count()
    machine = path.suffix.lower() == ".json"
    audit = [fields(a) for a in audit_rows(db, case_id, evidence_id)]
    metrics = [json.loads(a["description"]) for a in audit if a["action"]=="IMPORT_METRICS"]
    from core.database.models import check_chain
    notes = ['Database-wide audit chain: ' + check_chain(db)]
    scores = next((a for a in audit if a["action"]=="LABEL_SCORE"
                   and a["object_id"]==(evidence_id or case_id)), None)
    if scores:
        values = json.loads(scores["description"])
        notes.append(f"Last supplied-label evaluation ({scores['timestamp']} UTC), "
                     f"{values['labeled']} of {values['total']} events labeled. "
                     + " / ".join(f"{key} {values[key] if values.get(key) is not None else 'undefined'}"
                                  for key in ("accuracy","precision","recall","F1"))
                     + ". Re-score if evidence changed.")
    if metrics:
        read = sum(m["read"] for m in metrics)
        stored = sum(m["stored"] for m in metrics)
        notes.append(f"Measured imports: {stored:,} of {read:,} records accepted "
                     f"({stored/max(read,1):.2%}) in {sum(m['seconds'] for m in metrics):.2f} s.")
    if any(m.get("streamed") for m in metrics):
        notes.append("Chunked processing used bounded event history. Distant associations may be missed.")
    if any(m.get("limited") for m in metrics):
        notes.append("Analysis cap reached. Findings or relationships are incomplete.")
    if total > 500 and not machine:
        notes.append("Event index limited to the first 500 events. Other references use full event IDs. Export JSON for the complete timeline.")
    if notes:
        case["description"] = " ".join([case.get("description") or "", *notes])
    from sqlalchemy import func
    first, last = events.with_entities(func.min(ForensicEvent.timestamp), func.max(ForensicEvent.timestamp)).one()
    incidents = reconstruct_incidents(snapshot, findings)
    summary = {
        "scope": "Selected evidence" if evidence_id else "Entire case",
        "evidence_id": evidence_id,
        "first_event_utc": first.isoformat() if first else None,
        "last_event_utc": last.isoformat() if last else None,
        "timeline_records": total if machine else min(total,500),
        "integrity_exceptions": sum(c["status"] != "VALID" for c in checks),
        "findings": len(findings), "incidents": len(incidents),
        "relationships": snapshot.number_of_edges(),
        "techniques": sorted({f["technique"] for f in findings if f.get("technique")}),
    }
    report = {
        "schema_version": "2.0",
        "summary": summary,
        "review_notes": notes,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "case": case,
        "interpretation": "Relationships are investigative leads. Check integrity exceptions before relying on events.",
        "integrity": checks,
        "artifacts": [
            fields(a) for a in artifacts
        ],
        "event_count": total,
        "timeline": [] if machine else [fields(e) for e in ordered.limit(500)],
        "findings": findings,
        "incidents": incidents,
        "audit_before_export": audit,
    }
    if path.suffix.lower() == ".pdf":
        from core.services.pdf_report import render_pdf
        encoded = render_pdf(report, snapshot)
    elif path.suffix.lower() == ".txt":
        encoded = readable_report(report).encode("utf-8")
    elif path.suffix.lower() == ".json":
        report.pop("timeline")
        encoded = json.dumps(report, default=str, ensure_ascii=False, indent=2).encode()[:-1]
    else:
        raise ValueError("Choose a .pdf, .txt or .json report filename.")
    with path.open("xb") as out:
        out.write(encoded)
        if machine:
            out.write(b',\n  "timeline": [\n')
            for i, row in enumerate(ordered.yield_per(500)):
                if i:
                    out.write(b',\n')
                out.write(b"    " + json.dumps(fields(row),default=str,ensure_ascii=False).encode())
            out.write(b'\n  ]\n}\n')

    digest = calculate_sha256(path)
    db.add(
        AuditLog(
            actor="investigator",
            action="REPORT_EXPORTED",
            object_id=evidence_id or case_id,
            description=f"{path} SHA256 {digest}",
        )
    )
    db.commit()
    return digest


def readable_report(report):
    """Format verified case data without embedding active content."""
    def clean(value):
        return " ".join(str(value).split())

    events = report["timeline"]
    numbers = {e["id"]: f"E{i:03}" for i, e in enumerate(events, 1)}
    artifacts = {a["id"]: a["filename"] for a in report["artifacts"]}
    checks = report["integrity"]
    valid = sum(c["status"] == "VALID" for c in checks)
    lines = [
        "FORENSIC CASE REVIEW    /    All times UTC",
        clean(report["case"]["name"]),
        f"Case ID  {report['case']['id']}",
        f"Prepared {report['generated_utc'][:19].replace('T', ' ')}",
        "",
        clean(report["case"].get("description") or ""),
        f"{report.get('event_count', len(events))} events    |    {len(report['findings'])} findings    |    "
        f"{len(report['incidents'])} potential incidents",
        f"Integrity checks passed for {valid} of {len(checks)} artifacts.",
        "Rule matches require review. Shared entities and timing alone do not prove causation.",
    ]

    if summary := report.get("summary"):
        lines.extend([
            f"Scope  {summary['scope']}   |   {summary['evidence_id'] or report['case']['id']}",
            f"UTC coverage  {summary['first_event_utc'] or 'Unavailable'} to {summary['last_event_utc'] or 'Unavailable'}",
            f"Indexed events  {summary['timeline_records']:,} of {report['event_count']:,}",
            f"MITRE ATT&CK  {', '.join(summary['techniques']) or 'No mapped techniques'}",
        ])
    def section(title, rows):
        lines.extend(["", title, "-" * 68])
        if not rows:
            lines.append("No entries.")

    def refs(row):
        return ", ".join(numbers.get(i, str(i)) for i in row.get("event_ids") or []) or "Unavailable"

    section("01   Findings", report["findings"])
    for f in report["findings"]:
        lines.extend([f"{clean(f['rule_name'])}   |   Heuristic score {f['score']:.2f}",
                      f"Technique  {f.get('technique') or 'Unmapped'}   |   Host  {clean(f.get('host') or 'Unavailable')}",
                      clean(f["reason"]), f"Review events  {refs(f)}", ""])

    section("02   Incident reconstruction", report["incidents"])
    for inc in report["incidents"]:
        lines.extend([f"{inc['incident_id']}   /   {inc['status']}",
                      f"{inc['start_time']} to {inc['end_time']}"])
        lines.append(clean(inc.get("reconstruction_reason","")))
        steps = [(r, s) for r in inc["relationships"] for s in r.get("support") or [r]]
        for r, s in sorted(steps, key=lambda pair: pair[1].get("start_time") or "~"):
            action = r["relationship_type"].replace("_", " ").lower()
            lines.extend([f"  {s.get('start_time') or 'Undated'}   {s.get('origin') or 'Unknown origin'}   [{refs(s)}]",
                          f"  {clean(r['source'])}  {action}  {clean(r['target'])}"])
            lines.extend("  " + clean(reason) for reason in s.get("reasons") or [])
            lines.append("")

    section("03   Event timeline", events)
    for e in events:
        lines.append(f"{numbers[e['id']]}   {e['timestamp']}   {clean(e['event_type']).replace('_', ' ')}")
        details = [f"{k}={clean(e[k])}" for k in ("host","user","process","pid","path","file","ip","port","domain","device_id") if e.get(k) is not None]
        if details:
            lines.append("  " + "  |  ".join(details))
        lines.extend([f"  Source  {clean(artifacts.get(e['evidence_id'], e['evidence_id']))}   /   {e['id']}", ""])

    section("04   Evidence integrity   /   SHA-256", checks)
    for c in checks:
        lines.extend([f"{c['status']}   {clean(artifacts.get(c['evidence_id']) or c['source'])}", f"Artifact  {c['evidence_id']}",
                      f"Acquired  {c['original_hash']}", f"Current   {c['current_hash']}", ""])
    section("05   Audit history before export", report["audit_before_export"])
    for row in report["audit_before_export"]:
        lines.append(f"{row['timestamp']}  {clean(row['actor'])}  {row['action']}  {clean(row['description'])}")
    return "\n".join(lines) + "\n"
