"""Readers yield one dictionary per input record, or None for a rejected row."""
import csv
import json
import ipaddress
import re
from datetime import datetime, timezone
from core.services import sysmon_adapter

ALIASES = {
    "timestamp": "timestamp systemtime systemtimecreatedsystemtime eventsystemtimecreatedsystemtime @timestamp eventtime timecreated datetime eventtimestamp utctime dateandtime starttime observedat processcreatetime ts time",
    "event_type": "eventtype eventaction activity operation action eventname",
    "event_id": "eventid eventcode wineventid systemeventid eventsystemeventid",
    "process": "processname processimage imagename executable processexecutable image",
    "pid": "processid processpid newprocessid eventdatanewprocessid eventeventdatanewprocessid",
    "host": "sourcehost hostname systemcomputer eventsystemcomputer computername computer devicename machinename workstation",
    "user": "username eventdatatargetusername eventeventdatatargetusername accountname targetusername subjectusername",
    "ip_address": "ipaddress eventdataipaddress eventeventdataipaddress",
    "provider": "providername systemprovidername eventsystemprovidername",
    "process_name": "newprocessname eventdatanewprocessname eventeventdatanewprocessname",
    "ip": "destinationip destip dstip remoteaddress remoteip",
    "port": "destinationport destport dstport remoteport",
    "path": "filepath targetfilename fullpath objectpath",
    "command_line": "commandline processcommandline eventdatacommandline eventeventdatacommandline",
    "parent_process": "parentprocessname parentimage processparentname",
    "process_guid": "processguid", "parent_process_guid": "parentprocessguid processparentguid",
}
ACTIONS = {"process_creation":"process_started","process_created":"process_started",
           "process_start":"process_started","network_connection":"connection",
           "file_create":"file_created","logon_failure":"failed_logon"}


def adapt(row):
    if not isinstance(row, dict):
        return None
    import ntpath
    code = str(row.get("EventID", row.get("EventId", "")))
    channel = str(row.get("Channel","")).lower()
    if "sysmon" in channel and code:
        # Keep the collector timestamp common to all channels. Payload UtcTime
        # may be on a different clock in multi-host exports.
        stamp = row.get("@timestamp") or row.get("TimeCreated")
        mapped = sysmon_adapter.flatten_winlog_record(
            {"@timestamp":stamp,"winlog":{"event_id":code,
             "computer_name":row.get("Hostname") or row.get("Computer"),"event_data":row}})
        if stamp:
            mapped["timestamp"] = stamp
        row = {**row, **mapped}
    elif sysmon_adapter.is_winlog_record(row):
        row = sysmon_adapter.flatten_winlog_record(row)
    out = {}
    def flatten(data, prefix=""):
        for raw, value in data.items():
            if raw is None:
                continue
            key = prefix + re.sub(r"[\s.-]+","_",str(raw).strip().lower().lstrip("#").replace("@", ""))
            if isinstance(value,dict):
                flatten(value, key+"_")
            else:
                out[key] = value
    flatten(row)
    lookup = {key.replace("_",""):key for key in out}
    for target, aliases in ALIASES.items():
        if out.get(target) not in (None,""):
            continue
        for alias in aliases.split():
            key = lookup.get(alias)
            if key and out[key] not in (None,""):
                out[target] = out[key]
                break
    code = str(out.get("event_id",""))
    if code=="4688" and not any(name in lookup for name in ("newprocessid","eventdatanewprocessid","eventeventdatanewprocessid")):
        # An explicit PID from an already normalized record is still usable.
        if "processid" in out and "pid" not in row:
            out.pop("pid",None)
    if code == "4688":
        for name in ("newprocessid","eventdatanewprocessid","eventeventdatanewprocessid"):
            if name in lookup:
                out["pid"]=out[lookup[name]]
                break
        out["process_name"] = out.get("newprocessname") or out.get("process_name")
        if out["process_name"]:
            out["path"]=out["process_name"]
    if code=="4663":
        out["path"]=out.get("objectname") or out.get("event_data_objectname") or out.get("path")
    if code == "106" and "taskscheduler" in str(out.get("channel","")).lower():
        out.update(source_type="windows_log", event_type="task_registered")
    if code == "5156" and out.get("application"):
        out.update(source_type="windows_log", process_name=ntpath.basename(str(out["application"])),
                   ip_address=out.get("destaddress") or out.get("destinationip"), port=out.get("destport"))
    if "event_data_taskname" in out:
        out["taskname"] = out["event_data_taskname"]
    if "task_name" in out and not out.get("taskname"):
        out["taskname"]=out["task_name"]
    if not out.get("source_type") and ("parentpath" in lookup or "entrynumber" in lookup or
            str(out.get("source","")).lower() in {"ntfs","mft","$mft"} or "created0x10" in lookup):
        out["source_type"]="filesystem"
    if str(out.get("source_type","")).lower() in {"ntfs","mft","$mft"}:
        out["source_type"]="filesystem"
    if out.get("source_type")=="filesystem":
        for key in ("created0x10","creationtime","created","creationdate","createdutc"):
            if key in lookup and out.get(lookup[key]):
                if not out.get("timestamp"):
                    out["timestamp"]=out[lookup[key]]
                out.setdefault("event_type","file_created")
                break
        if not out.get("path") and "parentpath" in lookup and "filename" in lookup:
            out["file"]=out[lookup["filename"]]
            parent = str(out[lookup["parentpath"]])
            drive = str(out.get(lookup.get("driveletter")) or out.get("drive") or "").strip(":")
            if re.fullmatch("[A-Za-z]", drive) and not ntpath.splitdrive(parent)[0]:
                parent = drive + ":\\" + parent.lstrip("\\/")
            out["path"]=ntpath.join(parent,str(out["file"]))
    if out.get("event_type") in ("process_started","process_start","process_created","process_creation"):
        out.setdefault("path",out.get("image") or out.get("executable") or out.get("process_executable") or out.get("process"))
    if not out.get("event_type") and not out.get("event_id"):
        if out.get("ip") and (out.get("process_guid") or (out.get("pid") and out.get("process"))):
            out.update(event_type="connection",source_type="network")
        elif out.get("pid") and out.get("process") and ("starttime" in lookup or "processcreatetime" in lookup):
            out.update(event_type="process_started",source_type="process")
            out.setdefault("path",out.get("image") or out.get("process"))
    stamp = str(out.get("timestamp","")).strip()
    if re.fullmatch(r"\d{10}(\.\d+)?|\d{13}|\d{16}|\d{19}",stamp):
        divisor = 10 ** max(0,len(stamp.split(".")[0])-10)
        out["timestamp"] = datetime.fromtimestamp(float(stamp)/divisor,timezone.utc).isoformat()
    action = str(out.get("event_type","")).lower().replace(" ","_").replace("-","_")
    if action in ACTIONS:
        out["event_type"] = ACTIONS[action]
    return out


def packets(path):
    import dpkt
    with open(path,"rb") as stream:
        magic = stream.read(4)
        stream.seek(0)
        reader = (dpkt.pcapng.Reader if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader)(stream)
        link = reader.datalink()
        if link not in (1,101,12,113):
            raise ValueError(f"Unsupported packet link type {link}")
        for stamp, buf in reader:
            try:
                if link == 1:
                    ip = dpkt.ethernet.Ethernet(buf).data
                elif link == 113:
                    ip = dpkt.sll.SLL(buf).data
                else:
                    ip = (dpkt.ip6.IP6 if buf[0] >> 4 == 6 else dpkt.ip.IP)(buf)
                if not isinstance(ip,(dpkt.ip.IP,dpkt.ip6.IP6)):
                    yield None
                    continue
                layer = ip.data
                yield dict(timestamp=datetime.fromtimestamp(float(stamp),timezone.utc).isoformat(),
                           source_type="network",event_type="packet",
                           source_ip=str(ipaddress.ip_address(ip.src)),ip=str(ipaddress.ip_address(ip.dst)),
                           source_port=getattr(layer,"sport",None),port=getattr(layer,"dport",None),
                           protocol=type(layer).__name__,captured_bytes=len(buf))
            except (ValueError,IndexError,dpkt.UnpackError,OverflowError,OSError):
                yield None


def rows(path, fmt):
    if fmt == "PCAP":
        yield from packets(path)
    elif fmt == "EVTX":
        from core.services.report_parser import iter_evtx
        yield from iter_evtx(path)
    elif fmt == "CSV":
        with open(path,"rb") as stream:
            encoding = "utf-16" if stream.read(2) in (b"\xff\xfe",b"\xfe\xff") else "utf-8-sig"
        with open(path,encoding=encoding,newline="",errors="replace") as f:
            sample=f.read(8192)
            f.seek(0)
            try:
                dialect=csv.Sniffer().sniff(sample.splitlines()[0],delimiters=",;\t|")
            except (csv.Error, IndexError):
                dialect="excel"
            for row in csv.DictReader(f,dialect=dialect):
                yield row if None not in row else None
    elif fmt=="JSONL":
        with open(path,encoding="utf-8-sig") as f:
            for line in f:
                if line.strip():
                    try:
                        yield json.loads(line)
                    except ValueError:
                        yield None
    else:
        import ijson
        with open(path,"rb") as f:
            offset = 3 if f.read(3) == bytes.fromhex("efbbbf") else 0
            f.seek(offset)
            prefix=None
            for key,kind,value in ijson.parse(f,multiple_values=True):
                if kind=="start_array" and key in ("","events","records","data"):
                    prefix=(key+"." if key else "")+"item"
                    break
                if kind=="end_map" and not key:
                    break
            f.seek(offset)
            yield from ijson.items(f,prefix or "",multiple_values=True,use_float=True)


def mapped_rows(path, fmt):
    for raw in rows(path,fmt):
        try:
            yield adapt(raw)
        except (ValueError,OverflowError,TypeError,OSError):
            yield None
