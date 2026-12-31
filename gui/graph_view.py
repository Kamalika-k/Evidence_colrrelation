from html import escape
from PySide6.QtCore import QThreadPool, QRunnable
import networkx as nx
from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QGraphicsView,
    QGraphicsScene,
    QGraphicsEllipseItem,
    QGraphicsLineItem,
    QGraphicsTextItem,
    QGraphicsItem,
    QTextEdit,
    QLabel,
    QSplitter,
    QComboBox,
)
from PySide6.QtCore import Qt, QLineF, Signal, QObject
from PySide6.QtGui import QColor, QPen, QBrush, QFont, QPainter

# Colors for nodes
NODE_COLORS = {
    "Process": QColor("#e74c3c"),
    "File": QColor("#f1c40f"),
    "IP": QColor("#3498db"),
    "User": QColor("#2ecc71"),
    "Device": QColor("#9b59b6"),
    "unknown": QColor("#95a5a6"),
}


class GraphNodeItem(QGraphicsEllipseItem):
    def __init__(self, node_id, node_data, widget_ref):
        radius = 15
        super().__init__(-radius, -radius, radius * 2, radius * 2)
        self.node_id = node_id
        self.node_data = node_data
        self.widget_ref = widget_ref

        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsMovable, True)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemSendsGeometryChanges, True)
        self.setZValue(1)  # Render on top of edges

        node_type = node_data.get("type", "unknown")
        color = NODE_COLORS.get(node_type, NODE_COLORS["unknown"])

        self.setBrush(QBrush(color))
        self.setPen(QPen(QColor("#ffffff"), 2))

        # Label
        label_text = str(self.node_id)
        # Truncate label if it's too long
        if len(label_text) > 25:
            label_text = label_text[:22] + "..."

        self.label = QGraphicsTextItem(label_text, self)
        font = QFont("Segoe UI", 10, QFont.Weight.Bold)
        self.label.setFont(font)
        self.label.setDefaultTextColor(QColor("#17354c"))
        # Center the label below the node
        br = self.label.boundingRect()
        self.label.setPos(-br.width() / 2, radius + 2)

        self.edges = []

    def add_edge(self, edge):
        self.edges.append(edge)

    def itemChange(self, change, value):
        if change == QGraphicsItem.GraphicsItemChange.ItemPositionHasChanged:
            for edge in self.edges:
                edge.update_position()
        return super().itemChange(change, value)

    def mousePressEvent(self, event):
        super().mousePressEvent(event)
        self.widget_ref.show_node_details(self.node_id, self.node_data)


class GraphEdgeItem(QGraphicsLineItem):
    def __init__(self, source_item, target_item, edge_data, widget_ref):
        super().__init__()
        self.source_item = source_item
        self.target_item = target_item
        self.edge_data = edge_data
        self.widget_ref = widget_ref

        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable, True)
        self.setZValue(0)  # Render below nodes

        support = edge_data.get("support") or [edge_data]
        origins = sorted({s.get("origin") or "Unknown" for s in support})
        inferred = origins == ["Inferred"]
        self.setPen(QPen(QColor("#97651c" if inferred else "#398594"), 2,
                         Qt.PenStyle.DashLine if inferred else Qt.PenStyle.SolidLine))
        self.setToolTip(f"{', '.join(origins)} · {len(support)} observations\n"
                        f"{edge_data.get('start_time')} – {edge_data.get('end_time')} UTC")

        self.label = QGraphicsTextItem(
            f"{edge_data.get('relationship_type', '')}\nConf: {edge_data.get('confidence', '')}",
            self,
        )
        self.label.setFont(QFont("Segoe UI", 9))
        self.label.setDefaultTextColor(QColor("#395c76"))

        self.source_item.add_edge(self)
        self.target_item.add_edge(self)

        self.update_position()

    def update_position(self):
        line = QLineF(self.source_item.scenePos(), self.target_item.scenePos())
        self.setLine(line)

        # Move label to center of the line
        center = line.center()
        br = self.label.boundingRect()
        self.label.setPos(center.x() - br.width() / 2, center.y() - br.height() / 2)

    def mousePressEvent(self, event):
        super().mousePressEvent(event)
        self.widget_ref.show_edge_details(
            self.source_item.node_id, self.target_item.node_id, self.edge_data
        )


class ZoomableView(QGraphicsView):
    def __init__(self, scene):
        super().__init__(scene)
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setTransformationAnchor(QGraphicsView.ViewportAnchor.AnchorUnderMouse)

    def wheelEvent(self, event):
        zoom_in_factor = 1.15
        zoom_out_factor = 1 / zoom_in_factor
        if event.angleDelta().y() > 0:
            zoom_factor = zoom_in_factor
        else:
            zoom_factor = zoom_out_factor
        self.scale(zoom_factor, zoom_factor)


class LayoutSignals(QObject):
    finished = Signal(object)


class GraphLayoutWorker(QRunnable):
    def __init__(self, nx_graph):
        super().__init__()
        self.signals = LayoutSignals()
        self.nx_graph = nx_graph.copy()

    def run(self):
        try:
            pos = nx.spring_layout(self.nx_graph, seed=42, iterations=30)
            self.signals.finished.emit(pos)
        except Exception as e:
            print(f"Error in layout thread: {e}")
            self.signals.finished.emit(None)


class InteractiveGraphWidget(QWidget):
    def __init__(self):
        super().__init__()
        self.setup_ui()

    def setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left: Graph View and Filter
        left_widget = QWidget()
        left_layout = QVBoxLayout(left_widget)
        left_layout.setContentsMargins(0, 0, 0, 0)

        self.filter_combo = QComboBox()
        self.filter_combo.addItems(
            [
                "ALL",
                "USER ACTIVITY",
                "BACKGROUND",
                "SUSPICIOUS",
                "CORRELATED",
                "UNKNOWN",
                "INCIDENT RELATED",
            ]
        )
        self.filter_combo.setCurrentText("ALL")
        self.filter_combo.currentTextChanged.connect(self.on_filter_changed)

        self.diagnostic_label = QLabel(
            "Graph Nodes: 0 | Graph Relationships: 0 | Current Filter: ALL"
        )
        self.diagnostic_label.setStyleSheet(
            "color: #888; font-size: 11px; padding: 2px;"
        )

        self.scene = QGraphicsScene()
        self.view = ZoomableView(self.scene)
        self.view.setBackgroundBrush(QBrush(QColor("#f9fbfd")))

        left_layout.addWidget(self.filter_combo)
        left_layout.addWidget(self.diagnostic_label)
        left_layout.addWidget(self.view)

        # Empty state label inside view
        self.empty_label = QLabel(
            "Waiting for correlations... (No relationships found yet)", self.view
        )
        self.empty_label.setStyleSheet(
            "color: gray; font-size: 16px; font-weight: bold;"
        )
        self.empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)

        # Right: Details Pane
        self.details_pane = QTextEdit()
        self.details_pane.setReadOnly(True)
        self.details_pane.setHtml(
            "<p style='color: gray;'>Select a node or edge to view details.</p>"
        )

        splitter.addWidget(left_widget)
        splitter.addWidget(self.details_pane)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)

        layout.addWidget(splitter)

    def on_filter_changed(self, text):
        if (
            hasattr(self, "full_graph")
            and hasattr(self, "cached_suspicious")
            and hasattr(self, "cached_incidents")
        ):
            evidence_class = getattr(self, "evidence_classifications", {})
            self.update_graph(
                self.full_graph,
                self.cached_suspicious,
                self.cached_incidents,
                evidence_class,
            )

    def filter_graph(
        self,
        nx_graph,
        cached_suspicious,
        cached_incidents,
        evidence_classifications=None,
    ):
        if evidence_classifications is None:
            evidence_classifications = {}

        filter_text = self.filter_combo.currentText()
        if filter_text == "ALL":
            return nx_graph

        nodes_to_keep = set()

        if filter_text == "SUSPICIOUS":
            for act in cached_suspicious:
                nodes_to_keep.update(act["nodes"])
        elif filter_text == "INCIDENT RELATED":
            for inc in cached_incidents:
                for node in inc["nodes"]:
                    nodes_to_keep.add(node["id"])
        elif filter_text in ("USER ACTIVITY", "BACKGROUND", "CORRELATED", "UNKNOWN"):
            target = {
                "USER ACTIVITY": "USER_ACTIVITY",
                "BACKGROUND": "BACKGROUND_ACTIVITY",
                "CORRELATED": "CORRELATED_ACTIVITY",
                "UNKNOWN": "UNKNOWN",
            }[filter_text]
            for u, v, data in nx_graph.edges(data=True):
                ev_ids = data.get("event_ids", [])
                if any(evidence_classifications.get(eid) == target for eid in ev_ids):
                    nodes_to_keep.add(u)
                    nodes_to_keep.add(v)
        elif filter_text == "PROCESSES":
            nodes_to_keep = {
                n for n, d in nx_graph.nodes(data=True) if d.get("type") == "Process"
            }
        elif filter_text == "FILES":
            nodes_to_keep = {
                n for n, d in nx_graph.nodes(data=True) if d.get("type") == "File"
            }
        elif filter_text == "NETWORK":
            nodes_to_keep = {
                n for n, d in nx_graph.nodes(data=True) if d.get("type") == "IP"
            }
        elif filter_text == "USERS":
            nodes_to_keep = {
                n for n, d in nx_graph.nodes(data=True) if d.get("type") == "User"
            }
        elif filter_text == "DEVICES":
            nodes_to_keep = {
                n for n, d in nx_graph.nodes(data=True) if d.get("type") == "Device"
            }

        if filter_text in ("PROCESSES", "FILES", "NETWORK", "USERS", "DEVICES"):
            return nx_graph.edge_subgraph(
                [
                    (u, v, k)
                    for u, v, k in nx_graph.edges(keys=True)
                    if u in nodes_to_keep or v in nodes_to_keep
                ]
            )
        return nx_graph.subgraph(nodes_to_keep)

    def update_graph(
        self,
        nx_graph,
        cached_suspicious=[],
        cached_incidents=[],
        evidence_classifications=None,
    ):
        if evidence_classifications is None:
            evidence_classifications = {}
        self.full_graph = nx_graph
        self.cached_suspicious = cached_suspicious
        self.cached_incidents = cached_incidents
        self.evidence_classifications = evidence_classifications
        filtered_graph = self.filter_graph(
            nx_graph, cached_suspicious, cached_incidents, evidence_classifications
        )

        self.diagnostic_label.setText(
            f"Graph Nodes: {nx_graph.number_of_nodes()} | Graph Relationships: {nx_graph.number_of_edges()} | Current Filter: {self.filter_combo.currentText()}"
        )

        if getattr(self, "_is_layout_running", False):
            self.pending_graph = nx_graph
            return
        if len(filtered_graph) > 180:
            filtered_graph = filtered_graph.subgraph(list(filtered_graph)[:180])
            self.diagnostic_label.setText(
                self.diagnostic_label.text() + " • preview limited to 180 nodes"
            )
        if nx_graph.number_of_edges() == 0:
            self.scene.clear()
            self.empty_label.setText(
                "No relationships have been generated from the available evidence."
            )
            self.empty_label.show()
            self.empty_label.resize(self.view.size())
            return

        if (
            filtered_graph.number_of_edges() == 0
            or filtered_graph.number_of_nodes() == 0
        ):
            self.scene.clear()
            self.empty_label.setText("No relationships match the current filter.")
            self.empty_label.show()
            self.empty_label.resize(self.view.size())
            return

        self.empty_label.setText("Calculating Graph Layout...")
        self.empty_label.show()
        self.empty_label.resize(self.view.size())

        self._is_layout_running = True
        self.pending_graph = None
        self._current_graph = filtered_graph
        self.layout_worker = GraphLayoutWorker(filtered_graph)
        self.layout_worker.signals.finished.connect(
            self.on_layout_finished, Qt.QueuedConnection
        )
        QThreadPool.globalInstance().start(self.layout_worker)

    def on_layout_finished(self, pos):
        self._is_layout_running = False
        if self.pending_graph is not None:
            self.update_graph(
                self.pending_graph,
                self.cached_suspicious,
                self.cached_incidents,
                self.evidence_classifications,
            )
            return
        if pos is None:
            self.empty_label.setText("Error computing layout.")
            return

        self.scene.clear()
        self.empty_label.hide()

        node_items = {}
        scale_factor = 400

        for node, data in self._current_graph.nodes(data=True):
            item = GraphNodeItem(node, data, self)
            if node in pos:
                x, y = pos[node]
                item.setPos(x * scale_factor, y * scale_factor)
            self.scene.addItem(item)
            node_items[node] = item

        for u, v, data in self._current_graph.edges(data=True):
            if u in node_items and v in node_items:
                item = GraphEdgeItem(node_items[u], node_items[v], data, self)
                self.scene.addItem(item)

        self.view.fitInView(self.scene.itemsBoundingRect(), Qt.KeepAspectRatio)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self.empty_label.isVisible():
            self.empty_label.resize(self.view.size())

    def show_node_details(self, node_id, node_data):
        html = "<h3>Entity Node</h3>"
        html += f"<b>ID:</b> {escape(str(node_id))}<br/>"
        html += f"<b>Type:</b> {node_data.get('type', 'unknown')}<br/><br/>"
        for k, v in node_data.items():
            if k not in ["id", "type", "label"]:
                html += f"<b>{str(k).capitalize()}:</b> {v}<br/>"

        incident_links = []
        incidents_cache = getattr(self, "cached_incidents", [])
        for inc in incidents_cache:
            for n in inc.get("nodes", []):
                if isinstance(n, dict) and n.get("id") == node_id:
                    incident_links.append(inc)
                    break
        if incident_links:
            html += "<hr style='border: 1px dashed #555;'>"
            html += "<h4>Involved in Potential Incidents</h4>"
            for inc in incident_links:
                html += "<div style='padding: 4px; background-color: #edf5f9; margin-bottom: 4px;'>"
                html += (
                    f"<b>{inc.get('incident_id')}</b> - {inc.get('status', '')}<br/>"
                )
                ev_ids = inc.get("evidence_ids", [])
                if ev_ids:
                    html += f"Evidence IDs: {', '.join(ev_ids)}<br/>"
                html += "</div>"

        self.details_pane.setHtml(html)

    def show_edge_details(self, source_id, target_id, edge_data):
        html = "<h3>Relationship (Edge)</h3>"
        html += f"<b>Source Entity:</b> {escape(str(source_id))}<br/>"
        html += f"<b>Target Entity:</b> {escape(str(target_id))}<br/>"
        html += f"<b>Relationship Type:</b> {edge_data.get('relationship_type', edge_data.get('type', 'Unknown'))}<br/>"
        html += f"<b>Confidence:</b> {edge_data.get('confidence', 'N/A')}<br/><br/>"

        html += "Event IDs: " + ", ".join(edge_data.get("event_ids", [])) + "<br/>"
        reasons = edge_data.get("reasons", [])
        if reasons:
            html += "<b>Correlation Reasons:</b><ul>"
            for r in reasons:
                html += f"<li>{escape(str(r))}</li>"
            html += "</ul><br/>"

        ev_ids = edge_data.get("evidence_ids", [])
        if ev_ids:
            html += "<hr style='border: 1px dashed #555;'>"
            html += "<h4>Evidence Provenance</h4>"
            html += "<b>Supporting Evidence IDs:</b><ul>"
            for eid in ev_ids:
                html += f"<li>{eid}</li>"
            html += "</ul>"

        incidents_cache = getattr(self, "cached_incidents", [])
        incident_matches = []
        for inc in incidents_cache:
            inc_evs = set(inc.get("evidence_ids", []))
            if inc_evs & set(ev_ids):
                incident_matches.append(inc)
        if incident_matches:
            html += "<br/><b>Incident(s) Supported by This Evidence:</b><ul>"
            for inc in incident_matches:
                html += f"<li>{inc.get('incident_id')} - {inc.get('status', '')}</li>"
            html += "</ul>"

        self.details_pane.setHtml(html)
