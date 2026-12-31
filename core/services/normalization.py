from datetime import datetime, timezone
import uuid
from typing import List, Dict, Any, Generator
from sqlalchemy.orm import Session
from core.database.models import ForensicEvent, AuditLog

MAX_TIMESTAMP_FALLBACK_DATETIME = None


def parse_iso_datetime(dt_str: Any) -> datetime:
    if not dt_str:
        raise ValueError("Missing or invalid timestamp")
    if isinstance(dt_str, datetime):
        return (
            dt_str.astimezone(timezone.utc).replace(tzinfo=None)
            if dt_str.tzinfo
            else dt_str
        )
    s = str(dt_str).strip()
    try:
        cleaned = s.replace("Z", "+00:00").replace("/", "-")
        return parse_iso_datetime(datetime.fromisoformat(cleaned))
    except (ValueError, TypeError):
        pass
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%m/%d/%Y %H:%M:%S",
        "%d-%m-%Y %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%m/%d/%Y %I:%M:%S %p",
    ):
        try:
            return datetime.strptime(s, fmt)
        except ValueError:
            continue
    raise ValueError("Missing or invalid timestamp")


def _get(record: Dict[str, Any], *keys: str, default: Any = None) -> Any:
    for k in keys:
        if k in record and record[k] not in (None, ""):
            return record[k]
    return default


def _get_event_type(
    record: Dict[str, Any], *keys: str, default: str = "unknown"
) -> str:
    val = _get(record, *keys, default=default)
    if not val:
        return default
    return str(val).strip().lower().replace(" ", "_").replace("-", "_")


WINDOWS_ACTIONS = {
    "4624":"login", "4634":"logoff", "4647":"logoff", "4648":"explicit_credentials",
    "4672":"privileged_logon", "4688":"process_started", "4689":"process_terminated",
    "4699":"task_deleted", "4700":"task_enabled", "4701":"task_disabled",
    "4719":"audit_policy_changed", "4720":"account_created", "4722":"account_enabled",
    "4725":"account_disabled", "4726":"account_deleted", "4732":"local_group_member_added",
    "4740":"account_locked", "4768":"kerberos_ticket_requested", "4769":"kerberos_service_ticket",
    "4776":"credential_validation", "5140":"share_access", "5145":"share_access_check",
    "5156":"connection_allowed", "5157":"connection_blocked", "4663":"object_access",
    "4656":"handle_requested", "4658":"handle_closed", "4673":"privileged_service_call",
    "7036":"service_state_changed", "7040":"service_start_mode_changed",
    "6005":"event_log_started", "6006":"event_log_stopped", "6008":"unexpected_shutdown",
    "4698":"task_created", "4702":"task_updated",
    "4625": "failed_logon", "1102": "audit_log_cleared",
    "7045": "service_installed", "4697": "service_installed",
}


def normalize_windows_log(
    record: Dict[str, Any], case_id: str, evidence_id: str
) -> ForensicEvent:
    code = str(record.get("event_id") or record.get("eventid"))
    provider = str(record.get("provider") or record.get("provider_name") or "").lower()
    action = WINDOWS_ACTIONS.get(code)
    if provider and not any(x in provider for x in ("security-auditing","service control manager","eventlog")):
        action = None
    pid = _get(record, "pid", "newprocessid", "event_data_newprocessid")
    if isinstance(pid, str) and pid.lower().startswith("0x"):
        try:
            pid = int(pid, 16)
        except ValueError:
            pid = None
    return ForensicEvent(
        pid=pid,
        port=_get(record,"port","destport"),
        process=_get(record,"process_name","newprocessname","process"),
        ip=_get(record,"ip_address","ipaddress","source_ip"),
        path=_get(record,"newprocessname","new_process_name","event_data_newprocessname","objectname","path"),
        case_id=case_id,
        evidence_id=evidence_id,
        timestamp=parse_iso_datetime(_get(record, "timestamp", "time_created", "time", "timecreated", "date_and_time", "date/time")),
        source_type="windows_log",
        event_type=action or _get_event_type(
            record, "event_type", "event_id_name", "type", default=f"event_{code}" if code.isdigit() else "unknown"
        ),
        user=_get(record, "user", "username", "target_user_name", "targetusername"),
        host=_get(record, "host", "computer", "computer_name", "hostname"),
        metadata_json=record,
    )


def normalize_browser_log(
    record: Dict[str, Any], case_id: str, evidence_id: str
) -> ForensicEvent:
    return ForensicEvent(
        case_id=case_id,
        evidence_id=evidence_id,
        timestamp=parse_iso_datetime(
            _get(record, "timestamp", "time", "visit_time", "download_time")
        ),
        source_type="browser",
        event_type=_get_event_type(record, "event_type", "action", default="unknown"),
        user=_get(record, "user", "username"),
        host=_get(record, "host", "hostname"),
        file=_get(record, "file", "filename", "downloaded_file", "target_path"),
        domain=_get(record, "url", "domain", "host", "site"),
        metadata_json=record,
    )


def normalize_filesystem_log(
    record: Dict[str, Any], case_id: str, evidence_id: str
) -> ForensicEvent:
    return ForensicEvent(
        case_id=case_id,
        evidence_id=evidence_id,
        timestamp=parse_iso_datetime(
            _get(record, "timestamp", "time", "creation_time", "modification_time")
        ),
        source_type="filesystem",
        event_type=_get_event_type(
            record, "event_type", "action", "change_type", default="unknown"
        ),
        user=_get(record, "user", "username", "owner"),
        host=_get(record, "host", "hostname"),
        pid=_get(record,"pid","process_id"),
        process=_get(record,"process","image"),
        file=_get(record, "file", "filename", "name", "basename"),
        path=_get(record, "path", "full_path", "filepath", "new_path"),
        file_hash=_get(record, "file_hash", "sha256", "hash"),
        metadata_json=record,
    )


def normalize_process_log(
    record: Dict[str, Any], case_id: str, evidence_id: str
) -> ForensicEvent:
    return ForensicEvent(
        case_id=case_id,
        evidence_id=evidence_id,
        timestamp=parse_iso_datetime(
            _get(record, "timestamp", "time", "start_time", "creation_time")
        ),
        source_type="process",
        event_type=_get_event_type(record, "event_type", "action", default="unknown"),
        user=_get(record, "user", "username", "owner", "logon_user"),
        host=_get(record, "host", "hostname", "computer"),
        process=_get(record, "process", "process_name", "name", "executable", "image"),
        pid=_get(record, "pid", "process_id"),
        parent_process=_get(
            record, "parent_process", "parent", "parent_name", "parent_process_name"
        ),
        path=_get(record, "path", "command_line", "image_path", "exe_path"),
        file_hash=_get(record, "sha256", "file_hash", "hash", "md5"),
        metadata_json=record,
    )


def normalize_network_log(
    record: Dict[str, Any], case_id: str, evidence_id: str
) -> ForensicEvent:
    return ForensicEvent(
        case_id=case_id,
        evidence_id=evidence_id,
        timestamp=parse_iso_datetime(
            _get(record, "timestamp", "time", "connection_time")
        ),
        source_type="network",
        event_type=_get_event_type(record, "event_type", "action", default="unknown"),
        user=_get(record, "user", "username", "owner"),
        host=_get(record, "host", "hostname", "local_host"),
        process=_get(record, "process", "process_name", "image", "owning_process"),
        pid=_get(record, "pid", "process_id", "owning_pid"),
        ip=_get(record, "ip", "destination_ip", "dest_ip", "remote_ip", "dst_ip"),
        port=_get(
            record, "port", "destination_port", "dest_port", "remote_port", "dst_port"
        ),
        domain=_get(record, "domain", "remote_host", "hostname"),
        metadata_json=record,
    )


def normalize_usb_log(
    record: Dict[str, Any], case_id: str, evidence_id: str
) -> ForensicEvent:
    return ForensicEvent(
        case_id=case_id,
        evidence_id=evidence_id,
        timestamp=parse_iso_datetime(
            _get(record, "timestamp", "time", "insertion_time", "connection_time")
        ),
        source_type="usb",
        event_type=_get_event_type(record, "event_type", "action", default="unknown"),
        user=_get(record, "user", "username", "last_user"),
        host=_get(record, "host", "hostname", "computer"),
        device_id=_get(record, "device_id", "serial_number", "device", "instance_id"),
        path=_get(record, "drive_letter", "volume", "mount_point"),
        metadata_json=record,
    )


NORMALIZERS = {
    "windows_log": normalize_windows_log,
    "browser": normalize_browser_log,
    "filesystem": normalize_filesystem_log,
    "process": normalize_process_log,
    "network": normalize_network_log,
    "usb": normalize_usb_log,
}


def normalize_record(
    record: Dict[str, Any], source_type: str, case_id: str, evidence_id: str
) -> ForensicEvent:
    normalizer = NORMALIZERS.get(source_type)
    if normalizer is None:
        normalizer = normalize_filesystem_log
    return normalizer(record, case_id, evidence_id)


def _has_value(record: Dict[str, Any], *keys: str) -> bool:
    for k in keys:
        v = record.get(k)
        if v is not None and str(v) != "":
            return True
    return False


def _infer_record_source_type(record: Dict[str, Any]) -> str:
    et = (
        str(record.get("event_type", "")).lower()
        if _has_value(record, "event_type")
        else ""
    )

    if str(record.get("event_id") or record.get("eventid")) in WINDOWS_ACTIONS:
        return "windows_log"

    if et in ("connection", "disconnection") or _has_value(
        record, "destination_ip", "remote_ip", "dst_ip", "ip"
    ):
        return "network"

    if et in ("download", "visited", "url_visited") or _has_value(
        record, "url", "browser", "tab"
    ):
        return "browser"

    if et in ("usb_connected", "usb_disconnected", "device_connected") or _has_value(
        record, "device_id", "usb", "serial_number", "drive_letter"
    ):
        return "usb"

    if et in ("failed_logon", "audit_log_cleared", "service_installed", "login", "logoff", "logon", "security_event") or _has_value(
        record, "task_category", "security_id", "logon_id"
    ):
        return "windows_log"

    if et in (
        "process_started",
        "process_stopped",
        "process_terminated",
        "process_created",
    ) or _has_value(record, "parent_process", "command_line", "executable"):
        return "process"

    if et in (
        "file_created",
        "file_deleted",
        "file_modified",
        "file_accessed",
        "file_moved",
    ) or (
        et == "download" and (_has_value(record, "file") or _has_value(record, "path"))
    ):
        return "filesystem"

    if _has_value(record, "process", "pid"):
        return "process"

    if _has_value(record, "file", "path"):
        return "filesystem"

    return "filesystem"


def normalize_records(
    records: List[Dict[str, Any]], source_type: str, case_id: str, evidence_id: str
) -> Generator[ForensicEvent, None, None]:
    for rec in records:
        if not isinstance(rec, dict):
            continue
        try:
            per_record_source = rec.get("source_type") or _infer_record_source_type(rec)
            use_source = (
                per_record_source if per_record_source in NORMALIZERS else source_type
            )
            event = normalize_record(rec, use_source, case_id, evidence_id)
            for column in (
                "user",
                "host",
                "process",
                "file",
                "file_hash",
                "path",
                "ip",
                "domain",
                "device_id",
                "parent_process",
            ):
                value = getattr(event, column)
                if isinstance(value, (dict, list)):
                    raise ValueError("Expected scalar field")
                if value is not None:
                    setattr(event, column, str(value))
            for column in ("pid", "port"):
                value = getattr(event, column)
                if value is not None:
                    setattr(
                        event,
                        column,
                        int(value)
                        if str(value).isdigit() and len(str(value)) <= 10
                        else None,
                    )
            event.id = str(uuid.uuid4())
            yield event
        except Exception:
            continue


def bulk_store_events(
    db: Session, events: List[ForensicEvent], evidence_id: str, actor: str
) -> int:
    if not events:
        return 0
    for event in events:
        event.id = event.id or str(uuid.uuid4())
    db.add_all(events)
    audit = AuditLog(
        actor=actor,
        action="EVIDENCE_NORMALIZED",
        object_id=evidence_id,
        description=f"Normalized {len(events)} events from offline evidence {evidence_id}",
    )
    db.add(audit)
    db.commit()
    return len(events)
