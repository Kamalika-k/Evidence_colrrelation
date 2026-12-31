from datetime import datetime, timedelta
from core.database.models import ForensicEvent
from core.services.behavior import behavior_findings


def event(t, kind, **kwargs):
    metadata = dict(protocol="tcp", initiated=True, process_guid="guid-A")
    metadata.update(kwargs.pop("metadata", {}))
    fields = dict(case_id="case", evidence_id="artifact", host="node", pid=84,
                  process="pwsh.exe", ip="192.0.2.88", port=52080)
    fields.update(kwargs)
    return ForensicEvent(id=str(t), timestamp=datetime(2025,1,1)+timedelta(seconds=t),
                         event_type=kind, metadata_json=metadata, **fields)


def test_rpc_sequence():
    module = event(0, "module_loaded", path=r"D:\Windows\System32\taskschd.dll")
    endpoint = event(6, "connection", port=135)
    high = event(8, "connection")
    lead, = behavior_findings([module, endpoint, high])
    assert lead["event_ids"] == ["0", "6", "8"]
    assert not behavior_findings([endpoint, high])
    assert not behavior_findings([module, endpoint, event(40, "connection")])
    for changes in [dict(ip="192.0.2.59"), dict(evidence_id="other"), dict(host="beta"),
                    dict(pid=999), dict(metadata={"process_guid":"guid-B"}),
                    dict(metadata={"initiated":False}), dict(metadata={"protocol":"udp"})]:
        assert not behavior_findings([module, endpoint, event(7, "connection", **changes)])


def test_script_context():
    command = "pwsh.exe -NoProfile -WindowStyle Hidden"
    start = event(0, "process_started", metadata={"command_line":command})
    assert not behavior_findings([start])
    assert not behavior_findings([start, event(1,"connection", ip="127.0.0.1")])
    assert len(behavior_findings([start, event(8,"connection"), event(9,"connection")])) == 1
    start.metadata_json["command_line"] = "pwsh.exe -NoProfile"
    assert not behavior_findings([start,event(8,"connection")])
    reg = event(1,"registry_modified",path=r"HKLM\System\ControlSet001\Services\example\ImagePath",
                metadata={"details":command})
    assert len(behavior_findings([reg])) == 1
    reg.metadata_json["details"] = r"C:\Program Files\Example\agent.exe"
    assert not behavior_findings([reg])


def test_remote_admin_review_ignores_labels():
    for parent,child in (("services.exe","PSEXESVC.exe"), ("winrshost.exe","cmd.exe")):
        for label in (0,1):
            observed = event(0, "process_started", process=child, parent_process=parent, metadata={"ground_truth":label})
            assert len(behavior_findings([observed]))==1
            observed.parent_process = "explorer.exe"
            assert not behavior_findings([observed])
    assert not behavior_findings([event(1,"process_started",parent_process="services.exe",process="svchost.exe")])
