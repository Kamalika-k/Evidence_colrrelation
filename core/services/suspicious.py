from core.clock import utc_now
import networkx as nx
from typing import List, Dict, Any


def detect_suspicious_activity(graph: nx.MultiDiGraph) -> List[Dict[str, Any]]:
    """
    Evaluates the graph (nodes and relationships) against suspicious activity rules.
    Returns a list of suspicious activities with deterministically calculated scores.
    """
    import re
    suspicious_activities = list(graph.graph.get("record_findings", []))
    seen_activities = set()

    # We iterate over edges to find pattern matches
    for u, v, key, data in graph.edges(keys=True, data=True):
        # Rule 1 & 2: Unusual Directory Execution & Rapid Execution
        if key == "EXECUTED_AS":
            file_node_id = u
            process_node_id = v

            # The correlation engine currently just uses basename for File ID,
            # but we can check if reasons contain path info or if node data has it.
            reasons = data.get("reasons", [])
            reasons_str = " ".join(reasons).lower()

            is_unusual_dir = (
                re.search(r"[\\/](?:appdata|temp|downloads)[\\/]", reasons_str)
            )

            if is_unusual_dir:
                act_id = f"SUSP-DIR-{process_node_id}"
                if act_id not in seen_activities:
                    suspicious_activities.append(
                        {
                            "activity_id": act_id,
                            "score": 0.70,
                            "rule_name": "Unusual Directory Execution",
                            "reason": "Process executed from a user-writable or temporary directory.",
                            "timestamp": utc_now().isoformat() + "Z",
                            "event_ids": list(data.get("event_ids", [])),
                            "evidence_ids": list(data.get("evidence_ids", [])),
                            "relationships": [
                                {
                                    "source": u,
                                    "target": v,
                                    "type": key,
                                    "confidence": data.get("confidence", 0.0),
                                }
                            ],
                            "nodes": [u, v],
                        }
                    )
                    seen_activities.add(act_id)
            else:
                # Standard rapid execution (created and executed)
                act_id = f"SUSP-EXEC-{process_node_id}"
                if act_id not in seen_activities:
                    suspicious_activities.append(
                        {
                            "activity_id": act_id,
                            "score": 0.40,
                            "rule_name": "Rapid Execution",
                            "reason": "Executable file was created and executed shortly afterward.",
                            "timestamp": utc_now().isoformat() + "Z",
                            "event_ids": list(data.get("event_ids", [])),
                            "evidence_ids": list(data.get("evidence_ids", [])),
                            "relationships": [
                                {
                                    "source": u,
                                    "target": v,
                                    "type": key,
                                    "confidence": data.get("confidence", 0.0),
                                }
                            ],
                            "nodes": [u, v],
                        }
                    )
                    seen_activities.add(act_id)

        # Rule 3: Network Execution
        if key == "CONNECTED_TO":
            process_node_id = u
            ip_node_id = v

            # Check if this process was recently executed from a file (has incoming EXECUTED_AS)
            executed_edges = [
                edge
                for edge in graph.in_edges(process_node_id, keys=True, data=True)
                if edge[2] == "EXECUTED_AS" and set(edge[3].get("event_ids", [])) & set(data.get("event_ids", []))
            ]

            if executed_edges:
                file_node_id = executed_edges[0][0]
                exec_data = executed_edges[0][3]

                # Combine evidence
                evidence = list(
                    set(
                        data.get("evidence_ids", []) + exec_data.get("evidence_ids", [])
                    )
                )

                act_id = f"SUSP-NET-{process_node_id}-{ip_node_id}"
                if act_id not in seen_activities:
                    suspicious_activities.append(
                        {
                            "activity_id": act_id,
                            "score": 0.85,
                            "rule_name": "Network Execution",
                            "reason": "A newly created or dropped file was executed and was associated with a network connection.",
                            "timestamp": utc_now().isoformat() + "Z",
                            "event_ids": sorted(
                                set(
                                    data.get("event_ids", [])
                                    + exec_data.get("event_ids", [])
                                )
                            ),
                            "evidence_ids": evidence,
                            "relationships": [
                                {
                                    "source": file_node_id,
                                    "target": process_node_id,
                                    "type": "EXECUTED_AS",
                                    "confidence": exec_data.get("confidence", 0.0),
                                },
                                {
                                    "source": process_node_id,
                                    "target": ip_node_id,
                                    "type": key,
                                    "confidence": data.get("confidence", 0.0),
                                },
                            ],
                            "nodes": [file_node_id, process_node_id, ip_node_id],
                        }
                    )
                    seen_activities.add(act_id)

    mappings = {
        "Unusual DLL proxy execution":"T1218.011",
        "Active content via HTML application host":"T1218.005",
        "Remote scriptlet registration":"T1218.010",
        "Remote administration service started":"T1569.002",
        "Remote shell host activation":"T1021.006",
        "Remote shell request":"T1021.006",
        "Encoded PowerShell payload":"T1059.001",
        "Remote management host launched a shell":"T1021.006",
        "Repeated failed logons":"T1110",
        "Audit log cleared":"T1070.001",
        "Logon startup entry changed":"T1547.001",
        "Scheduled task registered or modified":"T1053.005",
        "Possible remote task administration":"T1053.005",
        "Service installed":"T1543.003",
        "Script configured as a service":"T1543.003",
        "Unattended script with outbound traffic":"T1059.001",
    }
    for finding in suspicious_activities:
        finding["technique"] = mappings.get(finding["rule_name"])
    # Sort by score descending
    suspicious_activities.sort(key=lambda x: x["score"], reverse=True)
    return suspicious_activities


def windows_findings(events, failures=None):
    """Evaluate a chronologically sorted import, without requiring graph edges."""
    from collections import defaultdict, deque

    if failures is None:
        failures = defaultdict(deque)
    findings = []
    for event in events:
        if event.source_type != "windows_log":
            continue
        group = [event]
        if event.event_type == "failed_logon":
            if not event.host or not event.user or event.user.strip() in ("", "-"):
                continue
            meta = event.metadata_json or {}
            queue = failures[event.case_id, event.evidence_id, event.host.casefold(),
                             event.user.casefold(), event.ip, meta.get("event_data_logontype")]
            if any(e.id and e.id == event.id or meta.get("record_number") and
                   meta["record_number"] == (e.metadata_json or {}).get("record_number")
                   for e in queue):
                continue
            while queue and (event.timestamp - queue[0].timestamp).total_seconds() > 300:
                queue.popleft()
            queue.append(event)
            if len(queue) < 3:
                continue
            group = list(queue)
            queue.clear()
            name, score = "Repeated failed logons", 0.7
            reason = f"Three failures within five minutes for {event.user} on {event.host}."
        elif event.event_type == "audit_log_cleared":
            name, score = "Audit log cleared", 0.9
            reason = "Check the log clear against authorized maintenance."
        elif event.event_type == "service_installed":
            name, score = "Service installed", 0.55
            reason = "Compare the new service with approved software changes."
        else:
            continue
        findings.append(dict(
            activity_id=f"WIN-{event.id}", rule_name=name, reason=reason,
            timestamp=utc_now().isoformat() + "Z", event_time=event.timestamp.isoformat(),
            score=score, event_ids=[e.id for e in group], evidence_ids=[event.evidence_id],
            nodes=[], relationships=[], host=event.host, user=event.user,
        ))
    return findings
