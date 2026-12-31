import networkx as nx
from typing import List, Dict, Any

from core.services.suspicious import detect_suspicious_activity


class IncidentReconstructionEngine:
    def __init__(
        self, graph: nx.MultiDiGraph, all_suspicious: List[Dict[str, Any]] = None
    ):
        self.graph = graph
        self.all_suspicious = (
            all_suspicious
            if all_suspicious is not None
            else detect_suspicious_activity(graph)
        )

    def _sort_events_causally(self, subgraph: nx.MultiDiGraph) -> List[Dict[str, Any]]:
        """
        Attempts to sort events causally based on edge direction and time.
        Uses topological sort if acyclic, otherwise falls back to a time-based heuristic.
        """
        # Try topological sort first (ideal causal chain)
        try:
            nodes_sorted = list(nx.topological_sort(subgraph))
            return [
                {"id": node_id, **subgraph.nodes[node_id]} for node_id in nodes_sorted
            ]
        except nx.NetworkXUnfeasible:
            # Graph has cycles, fallback to a heuristic scoring (degree-based or temporal if available)
            # Since our nodes are entities (Process, File) rather than raw events,
            # we sort by in-degree (root causes have lower in-degree).
            nodes_with_degrees = list(subgraph.in_degree())
            nodes_with_degrees.sort(key=lambda x: x[1])
            return [
                {"id": node_id, **subgraph.nodes[node_id]}
                for node_id, _ in nodes_with_degrees
            ]

    def _generate_human_timeline(
        self, ordered_nodes: List[Dict[str, Any]], subgraph: nx.MultiDiGraph
    ) -> str:
        steps = []
        for source, target, data in subgraph.edges(data=True):
            for support in data.get("support") or [data]:
                when = support.get("start_time") or "Time unavailable"
                basis = support.get("origin") or "Unknown origin"
                reason = " · ".join(support.get("reasons") or [])
                ids = ", ".join(filter(None, support.get("event_ids") or []))
                steps.append((when, f"{when}  [{basis}]  {source} → {data.get('relationship_type')} → {target}\n  {reason}\n  Events: {ids or 'unavailable'}"))
        return "\n\n".join(text for _, text in sorted(steps))

    def query_related(self, node_id: str) -> Dict[str, Any]:
        """
        Given a specific node, traverse the graph and return the connected subgraph
        with the same causal ordering and timeline.
        """
        if node_id not in self.graph:
            return None

        undirected_graph = self.graph.to_undirected(as_view=True)
        component = nx.node_connected_component(undirected_graph, node_id)
        subgraph = self.graph.subgraph(component)

        ordered_nodes = self._sort_events_causally(subgraph)
        timeline_text = self._generate_human_timeline(ordered_nodes, subgraph)

        return {"root_node": node_id, "nodes": ordered_nodes, "timeline": timeline_text}

    def episodes(self):
        # Correlations are already time bounded. Join only on a shared
        # source record, never on an IP, filename or recycled PID alone.
        groups = nx.utils.UnionFind()
        records = []
        owners = {}
        flows = {}
        for u, v, edge in self.graph.edges(data=True):
            for support in edge.get("support") or [edge]:
                index = len(records)
                groups[index]
                records.append((u, v, edge, support))
                if support.get("flow") and support.get("start_time"):
                    key = (tuple(support["evidence_ids"]), repr(support["flow"]))
                    flows.setdefault(key, []).append((support["start_time"], index))
                for identity in support.get("event_ids") or []:
                    if identity:
                        groups.union(index, owners.setdefault(identity, index))
        from datetime import datetime
        for packets in flows.values():
            start = None
            for stamp, index in sorted(packets):
                when = datetime.fromisoformat(stamp)
                if start is None or (when-start).total_seconds() > 300 or (when-last).total_seconds() > 30:
                    start, anchor = when, index
                groups.union(anchor, index)
                last = when
        for indices in groups.to_sets():
            graph = nx.MultiDiGraph()
            for index in sorted(indices):
                u, v, edge, support = records[index]
                graph.add_node(u, **self.graph.nodes[u])
                graph.add_node(v, **self.graph.nodes[v])
                fields = dict(edge, **support)
                fields["support"] = [support]
                fields["event_ids"] = list(filter(None, support.get("event_ids") or []))
                graph.add_edge(u, v, **fields)
            yield graph

    def reconstruct_all(self) -> List[Dict[str, Any]]:
        incidents = []
        from collections import defaultdict
        by_event = defaultdict(list)
        unscoped = []
        for index, finding in enumerate(self.all_suspicious):
            if not finding.get("event_ids"):
                unscoped.append(index)
            for identity in finding.get("event_ids") or []:
                by_event[identity].append(index)
        for subgraph in self.episodes():
            idx = len(incidents)
            component = set(subgraph)
            if len(component) < 2:
                continue

            incident = {
                "incident_id": f"INC-{idx + 1:03d}",
                "nodes": [],
                "relationships": [],
                "suspicious_activities": [],
                "status": "No matching rules",
                "evidence_ids": set(),
                "timeline": "",
                "start_time": "Available in Event Details",
                "end_time": "Available in Event Details",
                "reconstruction_reason": "Grouped by shared event IDs or matching packet flows within one capture (30 s idle, 5 min maximum). Times show recorded order, not proof of causation.",
            }

            supporting_ids = {i for _, _, edge in subgraph.edges(data=True)
                              for i in edge.get("event_ids", [])}
            candidates = set(unscoped)
            for identity in supporting_ids:
                candidates.update(by_event.get(identity, ()))
            for index in sorted(candidates):
                act = self.all_suspicious[index]
                if ((act.get("nodes") or act.get("event_ids"))
                        and (not act.get("nodes") or any(n in component for n in act["nodes"]))
                        and (not act.get("event_ids") or supporting_ids.intersection(act["event_ids"]))):
                    incident["suspicious_activities"].append(act)
                    incident["status"] = "Requires Investigation"
                    for eid in act.get("evidence_ids", []):
                        incident["evidence_ids"].add(eid)

            # A single connection observation remains in Events and the evidence graph.
            if (len(supporting_ids)==1 and not incident["suspicious_activities"]
                    and all(d.get("origin")=="Recorded" and d.get("relationship_type")=="CONNECTED_TO"
                            for _,_,d in subgraph.edges(data=True))):
                continue
            # Causal Ordering
            ordered_nodes = self._sort_events_causally(subgraph)
            incident["nodes"] = ordered_nodes

            # Generate Timeline Text
            incident["timeline"] = self._generate_human_timeline(
                ordered_nodes, subgraph
            )

            # Retrieve edges within this component
            for u, v, data in subgraph.edges(data=True):
                incident["relationships"].append({"source": u, "target": v, **data})
                for eid in data.get("evidence_ids", []):
                    incident["evidence_ids"].add(eid)

            incident["evidence_ids"] = list(incident["evidence_ids"])
            for key, fn in (("start_time", min), ("end_time", max)):
                times = [r[key] for r in incident["relationships"] if r.get(key)]
                incident[key] = fn(times) if times else "Unknown"
            incident["event_ids"] = sorted(
                {i for r in incident["relationships"] for i in r.get("event_ids", [])}
            )
            incidents.append(incident)

        return incidents


# For backward compatibility with existing code that calls this function directly:
def reconstruct_incidents(
    graph: nx.MultiDiGraph, all_suspicious: List[Dict[str, Any]] = None
) -> List[Dict[str, Any]]:
    engine = IncidentReconstructionEngine(graph, all_suspicious)
    return engine.reconstruct_all()
