"""Behavioral leads from ordered records within one evidence acquisition."""
import ipaddress
import ntpath
import re
from core.clock import utc_now


def _script_flags(command):
    text = str(command or "").casefold()
    shell = re.search(r"\b(?:powershell|pwsh)(?:\.exe)?\b", text)
    if not shell:
        return False
    hidden = re.search(r"-(?:w|windowstyle)\s+hidden\b", text)
    unattended = re.search(r"-(?:nop|noprofile|noni|noninteractive)\b", text)
    encoded = re.search(r"-(?:enc|encodedcommand)\s+\S+", text)
    return bool((hidden and unattended) or encoded)


def _remote_tcp(event):
    data = event.metadata_json or {}
    if str(data.get("initiated")).lower() != "true" or str(data.get("protocol")).lower() != "tcp":
        return False
    try:
        ip = ipaddress.ip_address(event.ip)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast)


def proxy_execution(image, command):
    """Require both an interpreter and an anomalous argument combination."""
    text = command.casefold()
    remote = re.search(r"(?:https?://|\\\\[^\\\s]+\\)", text)
    inline = re.search(r"\b(?:vbscript|javascript|script):",text)
    if image=="mshta.exe" and (remote or inline or "getobject(" in text):
        return "Active content via HTML application host"
    if image=="rundll32.exe" and (inline or
            (remote and re.search(r",\s*(?:openurl|fileprotocolhandler|routethecall|shellexec_rundll)\b",text))
            or re.search(r"(?:^|[\\\s])(?:pcwutl(?:\.dll)?,\s*launchapplication|advpack(?:\.dll)?,\s*registerocx)\b",text)
            or re.search(r'\\(?:temp|downloads|appdata)\\[^,]+\.(?:dll|cpl|ocx)"?\s*,',text)):
        return "Unusual DLL proxy execution"
    if image=="regsvr32.exe" and remote and "scrobj" in text and "/i:" in text:
        return "Remote scriptlet registration"
    if image in {"wscript.exe","cscript.exe"} and remote and re.search(r"\.(?:vbs|js|wsf)\b",text):
        return "Remote script host invocation"


def behavior_findings(events, state=None, *, include_proxy=True):
    # A bounded working set persists across ordered import chunks.
    state = {} if state is None else state
    starts, modules, endpoints, leads = (state.setdefault(k, {}) for k in
                                          ("starts","modules","endpoints","leads"))
    for table in (starts, modules, endpoints, leads):
        if events:
            for key, prior in list(table.items()):
                if (events[0].timestamp-prior.timestamp).total_seconds() > 120:
                    del table[key]
            if len(table)>8192:
                for key in list(table)[:-8192]:
                    del table[key]
    results = []
    seen = state.setdefault("seen", set())
    if len(seen) > 8192:
        seen.clear()

    def emit(name, score, reason, group):
        last = group[-1]
        nodes = list(dict.fromkeys(f"{e.host}_{e.pid}_{e.process}" for e in group
                                   if e.host and e.pid and e.process))
        results.append(dict(
            activity_id=f"BEHAVIOR-{last.id}-{name}", rule_name=name, reason=reason,
            timestamp=utc_now().isoformat()+"Z", event_time=last.timestamp.isoformat(),
            event_ids=[e.id for e in group], evidence_ids=[last.evidence_id],
            nodes=nodes, relationships=[], score=score, host=last.host, user=last.user,
        ))

    for event in events:
        data = event.metadata_json or {}
        kind = event.event_type
        before = len(results)
        host = str(event.host or "").casefold()
        scope = (event.case_id, event.evidence_id, host)
        identity = str(data.get("process_guid") or "").strip("{} ").casefold()
        usable = bool(identity.strip("0-") and identity not in {"unknown","unavailable","none","null","nan"}
                      and host not in ("", "unknown", "-", "unavailable"))
        if usable and kind in ("process_stopped", "process_terminated"):
            for table in (starts, modules, leads):
                table.pop((*scope,identity), None)
        if kind == "process_started":
            parent = ntpath.basename(event.parent_process or "").casefold()
            image = ntpath.basename(event.process or "").casefold()
            command = str(data.get("command_line") or "")
            lead = proxy_execution(image, command) if include_proxy else None
            if lead:
                emit(lead, 0.75, f"{image} invoked with proxy or remote content arguments. Verify the target and authorization.", [event])
            shells = {"powershell.exe","pwsh.exe","cmd.exe","cscript.exe","wscript.exe"}
            if include_proxy and parent=="svchost.exe" and image=="winrshost.exe":
                emit("Remote shell host activation", 0.55,
                     "The service host started the Windows remote shell host. Verify the maintenance window and associated logon. This may be authorized.", [event])
            if parent in {"wmiprvse.exe","psexesvc.exe","paexec.exe","remcomsvc.exe","services.exe"} and image in shells:
                emit("Service or WMI shell", 0.72,
                     f"{parent} launched {image}. Confirm the service or management job was authorized.", [event])
            if ((image=="winrs.exe" and re.search(r"(?i)(?:^|\s)[-/]r(?:emote)?:\S+",command))
                    or (image in {"pwsh.exe","powershell.exe"} and
                        re.search(r"(?i)\b(?:invoke-command|enter-pssession|new-pssession)\b.*-computername\s+\S+",command))):
                emit("Remote shell request", 0.7,
                     "A management client explicitly targeted a remote shell. Check authorization and destination logs.", [event])
            if image in {"powershell.exe","pwsh.exe"} and re.search(
                    r"(?i)(?:^|\s)-(?:enc|encodedcommand)\s+[A-Za-z0-9+/]{16,}={0,2}(?:\s|$)", command):
                emit("Encoded PowerShell payload", 0.78,
                     "The shell received an encoded command argument. Review its origin and administrative purpose.", [event])
            parent_id = str(data.get("parent_process_guid") or "").strip("{} ").casefold()
            prior = leads.get((*scope,parent_id))
            if (prior and usable and identity != parent_id and
                    ntpath.basename(prior.process or "").casefold()==parent and
                    0 <= (event.timestamp-prior.timestamp).total_seconds() <= 120 and
                    image in {"whoami.exe","ipconfig.exe","netstat.exe","systeminfo.exe","nltest.exe","quser.exe","net.exe","net1.exe"}):
                emit("Discovery under a flagged process", 0.8,
                     f"{image} followed a flagged parent on the same host within two minutes. Parent GUID and image agree.", [prior,event])
            if parent=="services.exe" and image in {"psexesvc.exe","paexec.exe","remcomsvc.exe"}:
                emit("Remote administration service started", 0.65,
                     f"The service manager started {image}. Check the operator, maintenance window and source host. Administrative use may be authorized.", [event])
            if parent in {"winrshost.exe","wsmprovhost.exe"} and image in {"cmd.exe","powershell.exe","pwsh.exe","cscript.exe","wscript.exe"}:
                emit("Remote management host launched a shell", 0.65,
                     f"{parent} launched {image}. Verify the remote session and operator against authorized administration.", [event])
            if (parent in {"winword.exe","excel.exe","powerpnt.exe","outlook.exe"}
                    and image in {"pwsh.exe","powershell.exe","wscript.exe","cscript.exe","cmd.exe"}):
                emit("Office application launched a command interpreter", 0.7,
                     f"{parent} spawned {image}. Check the originating document and approved automation.", [event])
            if usable and len(results)>before:
                leads[(*scope,identity)] = event
        if kind == "registry_modified" and re.search(
                r"\\currentversion\\run(?:once)?\\[^\\]+$", event.path or "", re.I):
            emit("Logon startup entry changed", 0.6,
                 "A Run or RunOnce registry value changed. Check the target and software installation history.", [event])
        if event.source_type=="windows_log" and str(data.get("event_id")) in {"4698","4702"}:
            emit("Scheduled task registered or modified", 0.5,
                 "Windows recorded task registration or modification. Verify the task owner and approved schedule.", [event])
            if usable and len(results)>before:
                leads[(*scope,identity)] = event
        if kind == "registry_modified":
            if (re.search(r"\\services\\[^\\]+\\imagepath$", event.path or "", re.I)
                    and _script_flags(data.get("details"))):
                emit("Script configured as a service", 0.8,
                     "A service executable path specifies hidden unattended or encoded PowerShell. Verify the service configuration change.",
                     [event])
            continue
        if kind not in ("process_started", "module_loaded", "connection"):
            continue
        guid = str(data.get("process_guid") or "").strip().casefold()
        if not guid.strip("{}0-") or not event.host or not event.process or not event.pid:
            continue
        scope = (event.case_id, event.evidence_id, event.host.casefold())
        key = (*scope, guid)
        image = ntpath.basename(event.process).casefold()
        if kind == "process_started":
            starts[key] = event
            continue
        if kind == "module_loaded":
            if ntpath.basename(event.path or "").casefold() == "taskschd.dll":
                modules[key] = event
            continue
        if not _remote_tcp(event):
            continue

        def recent(other, seconds):
            return (other is not None and other.pid == event.pid
                    and other.process.casefold() == event.process.casefold()
                    and 0 <= (event.timestamp-other.timestamp).total_seconds() <= seconds)

        target = (*key, event.ip)
        start = starts.get(key)
        if (recent(start, 120) and image in {"powershell.exe", "pwsh.exe"}
                and _script_flags((start.metadata_json or {}).get("command_line"))
                and ("script", target) not in seen):
            seen.add(("script", target))
            emit("Unattended script with outbound traffic", 0.8,
                 f"{image} started with hidden unattended or encoded options and initiated TCP to {event.ip} within two minutes. Check the script and destination.",
                 [start, event])
        if event.port == 135:
            endpoints[target] = event
            continue
        endpoint = endpoints.get(target)
        module = modules.get(key)
        if (49152 <= (event.port or 0) <= 65535 and recent(endpoint, 30)
                and recent(module, 120) and module.timestamp <= endpoint.timestamp
                and ("scheduler", target) not in seen):
            seen.add(("scheduler", target))
            emit("Possible remote task administration", 0.65,
                 f"{image} loaded the Task Scheduler library and contacted TCP 135 then a dynamic port on {event.ip}. Check authorized administration and destination task logs. Task creation is unconfirmed.",
                 [module, endpoint, event])
    return results
