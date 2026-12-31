import networkx as nx
from typing import List, Dict, Any
import json
import os
import copy
import threading
import tempfile


class EvidenceGraph:
    def __init__(self, case_id: str, storage_dir: str = "data"):
        self.case_id = case_id
        self.graph = nx.MultiDiGraph()
        self.storage_dir = storage_dir
        os.makedirs(self.storage_dir, exist_ok=True)
        self.file_path = os.path.join(self.storage_dir, f"{case_id}_graph.json")
        self.lock = threading.RLock()
        self.load()

    def snapshot(self, evidence_id=None):
        with self.lock:
            if evidence_id is None:
                return copy.deepcopy(self.graph)
            # Rebuild individual matches, since one merged edge can span files.
            selected = nx.MultiDiGraph()
            selected.graph["record_findings"] = [
                copy.deepcopy(f) for f in self.graph.graph.get("record_findings", [])
                if set(f.get("evidence_ids") or []) == {evidence_id}
            ]
            for u, v, data in self.graph.edges(data=True):
                for match in data.get("support") or [data]:
                    if set(match.get("evidence_ids") or []) != {evidence_id}:
                        continue
                    self._merge(selected, dict(
                        copy.deepcopy(match),
                        source={"id": u, "type": self.graph.nodes[u]["type"]},
                        target={"id": v, "type": self.graph.nodes[v]["type"]},
                        type=data["relationship_type"],
                    ))
            return selected

    def add_relationship(self, rel):
        with self.lock:
            self._merge(self.graph, rel)

    @staticmethod
    def _merge(graph, rel):
        source = rel["source"]
        target = rel["target"]

        # Ensure nodes exist
        graph.add_node(source["id"], type=source["type"], label=source["id"])
        graph.add_node(target["id"], type=target["type"], label=target["id"])

        # Deduplicate edges using relationship_type as the MultiDiGraph edge key
        edge_key = rel["type"]
        support = {k: rel.get(k) for k in (
            "origin", "event_ids", "evidence_ids", "start_time", "end_time",
            "reasons", "confidence", "fingerprints", "flow"
        )}
        if graph.has_edge(source["id"], target["id"], key=edge_key):
            edge_data = graph[source["id"]][target["id"]][edge_key]

            records = edge_data.setdefault("support", [])
            if support not in records:
                records.append(support)
            # Preserve provenance by extending evidence_ids without duplicating within the list
            existing_evidence = set(edge_data.get("evidence_ids", []))
            new_evidence = set(rel.get("evidence_ids", []))

            existing_reasons = set(edge_data.get("reasons", []))
            new_reasons = set(rel.get("reasons", []))

            edge_data["event_ids"] = sorted(
                set(edge_data.get("event_ids", []))
                | set(filter(None, rel.get("event_ids", [])))
            )
            for field, choose in (("start_time", min), ("end_time", max)):
                if rel.get(field):
                    edge_data[field] = choose(
                        edge_data.get(field) or rel[field], rel[field]
                    )
            # Safety-net deduplication: skip if no new info
            if (
                new_evidence.issubset(existing_evidence)
                and new_reasons.issubset(existing_reasons)
                and rel.get("confidence", 0.0) <= edge_data.get("confidence", 0.0)
            ):
                return

            for eid in new_evidence:
                if eid not in existing_evidence:
                    edge_data.setdefault("evidence_ids", []).append(eid)

            # Extend reasons
            for reason in new_reasons:
                if reason not in existing_reasons:
                    edge_data.setdefault("reasons", []).append(reason)

            # Update confidence to the maximum seen
            edge_data["confidence"] = max(
                edge_data.get("confidence", 0.0), rel.get("confidence", 0.0)
            )
        else:
            graph.add_edge(
                source["id"],
                target["id"],
                key=edge_key,
                support=[support],
                relationship_type=rel["type"],
                confidence=rel["confidence"],
                event_ids=list(filter(None, rel.get("event_ids", []))),
                start_time=rel.get("start_time"),
                end_time=rel.get("end_time"),
                evidence_ids=list(dict.fromkeys(rel.get("evidence_ids", []))),
                reasons=list(rel.get("reasons", [])),
            )

    def populate_from_correlations(self, relationships: List[Dict[str, Any]]):
        with self.lock:
            for rel in relationships:
                self.add_relationship(rel)

    def get_all_nodes(self) -> List[Dict[str, Any]]:
        return [{"id": n, **d} for n, d in self.graph.nodes(data=True)]

    def get_all_edges(self) -> List[Dict[str, Any]]:
        return [
            {"source": u, "target": v, **d} for u, v, d in self.graph.edges(data=True)
        ]

    def save(self):
        """Persists the in-memory graph to disk (zero-cost DB alternative)."""
        with self.lock:
            with tempfile.NamedTemporaryFile(
                mode="w", dir=self.storage_dir, delete=False
            ) as f:
                json.dump(nx.node_link_data(self.graph, edges="edges"), f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(f.name, self.file_path)

    def load(self):
        """Loads the graph from disk if it exists."""
        if os.path.exists(self.file_path):
            try:
                with open(self.file_path, "r") as f:
                    data = json.load(f)
                    self.graph = nx.node_link_graph(
                        data, edges="edges" if "edges" in data else "links"
                    )
            except Exception as e:
                raise ValueError(
                    f"Cannot load {self.file_path}. Original left intact."
                ) from e
