"""Reusable workspace components. Animation never delays a page switch."""
from html import escape
from PySide6.QtCore import Qt, QSize, QRect, QPropertyAnimation, QEasingCurve, QSettings
from PySide6.QtGui import QColor, QPainter, QFont
from PySide6.QtWidgets import (
    QGraphicsOpacityEffect, QStyledItemDelegate, QStyle, QWidget, QVBoxLayout,
    QListWidget, QAbstractItemView, QPushButton, QLabel, QHBoxLayout,
)
from gui.navigation import nav_icon

settings = QSettings("ForensicMonitor", "Desktop")


def add_transition(stack):
    fade = QGraphicsOpacityEffect(stack)
    stack.setGraphicsEffect(fade)
    fade.setOpacity(1)
    fade.setEnabled(False)
    animation = QPropertyAnimation(fade, b"opacity", stack)
    animation.setStartValue(0.38)
    animation.setEndValue(1.0)
    animation.setDuration(165)
    animation.setEasingCurve(QEasingCurve.OutCubic)
    animation.finished.connect(lambda: fade.setEnabled(False))

    def changed(index):
        animation.stop()
        fade.setEnabled(False)
        if stack.isVisible() and not settings.value("reduceMotion", False, type=bool):
            fade.setEnabled(True)
            animation.start()

    stack.currentChanged.connect(changed)


def metric(title, value, parent, index, navigate):
    tile = QPushButton(objectName="metric")
    tile.setAccessibleName(title)
    tile.setToolTip("Open " + title.lower())
    tile.setCursor(Qt.PointingHandCursor)
    tile.clicked.connect(lambda: navigate(index))
    box = QVBoxLayout(tile)
    box.setContentsMargins(14, 11, 14, 11)
    box.setSpacing(4)
    row = QHBoxLayout()
    label = QLabel(title, objectName="metricTitle")
    label.setAttribute(Qt.WA_TransparentForMouseEvents)
    row.addWidget(label)
    row.addStretch()
    color = {2:"#b46416", 4:"#7059b3", 1:"#326ac0"}.get(index,"#08776e")
    icon = QLabel()
    icon.setPixmap(nav_icon(index,color).pixmap(18,18))
    icon.setAttribute(Qt.WA_TransparentForMouseEvents)
    row.addWidget(icon)
    box.addLayout(row)
    count = QLabel(value,objectName="metricValue")
    count.setAttribute(Qt.WA_TransparentForMouseEvents)
    box.addWidget(count)
    tile.setMinimumHeight(86)
    tile.setMinimumWidth(105)
    parent.addWidget(tile,1)
    return count


def columns(rect):
    width = rect.width()-32
    left = 16
    for size in (int(width*.24),int(width*.25),int(width*.31),int(width*.20)):
        yield QRect(left,rect.y(),size-9,rect.height())
        left += size


def cell(painter, rect, text, bold=False, color="#36526b", size=13):
    font = QFont("Segoe UI")
    font.setPixelSize(size)
    font.setWeight(QFont.DemiBold if bold else QFont.Normal)
    painter.setFont(font)
    painter.setPen(QColor(color))
    painter.drawText(rect,Qt.AlignVCenter | Qt.AlignLeft,
                     painter.fontMetrics().elidedText(str(text),Qt.ElideRight,rect.width()))


class Header(QWidget):
    def paintEvent(self,event):
        painter = QPainter(self)
        painter.fillRect(self.rect(), QColor("#eef3f8"))
        for rect,title in zip(columns(self.rect()),("Time (UTC)","Activity","Entity","Source")):
            cell(painter,rect,title,True,"#4f647c",12)
        painter.end()


class EventRow(QStyledItemDelegate):
    def sizeHint(self,option,index):
        return QSize(0,49)

    def paint(self,painter,option,index):
        event = index.data(Qt.UserRole)
        if not event:
            return super().paint(painter,option,index)
        painter.save()
        rect = option.rect
        selected = option.state & QStyle.State_Selected
        hover = option.state & QStyle.State_MouseOver
        painter.fillRect(rect,QColor("#dff3ef" if selected else "#f1f8fb" if hover else "#ffffff"))
        painter.setPen(QColor("#ebf0f5"))
        painter.drawLine(rect.bottomLeft(),rect.bottomRight())
        time,action,entity,source = columns(rect)
        cell(painter,time.adjusted(0,3,0,-18),event.timestamp.strftime("%H:%M:%S"),True)
        cell(painter,time.adjusted(0,21,0,-3),event.timestamp.strftime("%d %b %Y"),False,"#62768e",11)
        cell(painter,action,event.event_type.replace("_"," ").capitalize(),True,"#16334d")
        detail = event.process or event.file or event.ip or event.device_id or event.domain or event.user or event.path or event.host or "—"
        cell(painter,entity,detail)
        label = {"windows_log":"Windows","filesystem":"File system","network":"Network"}.get(
            event.source_type,event.source_type.replace("_"," ").title())
        color,fill = {"Network":("#53459a","#f0edfc"),"Process":("#245ca0","#eaf2fe"),
                      "Windows":("#365878","#edf3fa")}.get(label,("#066c62","#e4f6ef"))
        badge = QRect(source.x(),source.center().y()-11,min(source.width(),len(label)*8+20),23)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(fill))
        painter.drawRoundedRect(badge,7,7)
        cell(painter,badge.adjusted(9,0,-3,0),label,True,color,11)
        painter.restore()


def event_panel(callback):
    panel = QWidget()
    box = QVBoxLayout(panel)
    box.setContentsMargins(0,0,0,0)
    box.setSpacing(0)
    header = Header()
    header.setFixedHeight(36)
    box.addWidget(header)
    view = QListWidget(objectName="records")
    view.setMouseTracking(True)
    view.setUniformItemSizes(True)
    view.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
    view.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
    view.setItemDelegate(EventRow(view))
    view.itemClicked.connect(callback)
    view.itemActivated.connect(callback)
    box.addWidget(view)
    return panel,view


def summary_html(data):
    html = []
    for section,values in data.items():
        html.append(f"<h3 style='color:#086e68'>{escape(section.title())}</h3>")
        for row in (values if isinstance(values,list) else [values]):
            if not isinstance(row,dict):
                html.append(escape(str(row)))
                continue
            html.append("<table width='100%' cellspacing='2' cellpadding='7'>")
            priority = ("rule_name","reason","timestamp","event_type","source_type","host","user","process","path","ip")
            for key in sorted(row,key=lambda k:priority.index(k) if k in priority else len(priority)):
                val = row[key]
                if val is None or val == "" or key=="metadata_json" or isinstance(val,dict):
                    continue
                if isinstance(val,list):
                    val = ", ".join(str(v) for v in val if not isinstance(v,dict))
                    if not val:
                        continue
                title = key.replace("_"," ").capitalize().replace(" id"," ID")
                if key == "id":
                    title = "ID"
                if key in ("event_type","classification","source_type"):
                    val = str(val).replace("_"," ").capitalize()
                html.append(f"<tr><td width='25%' bgcolor='#edf3f7'><b>{escape(title)}</b></td>"
                            f"<td bgcolor='#f8fafc'>{escape(str(val))}</td></tr>")
            html.append("</table><br>")
    return "".join(html)


class FindingRow(QStyledItemDelegate):
    def sizeHint(self,option,index):
        return QSize(0,86 if index.data(Qt.UserRole) else 52)

    def paint(self,painter,option,index):
        finding = index.data(Qt.UserRole)
        if not finding:
            return super().paint(painter,option,index)
        painter.save()
        rect = option.rect
        active = option.state & (QStyle.State_Selected | QStyle.State_MouseOver)
        painter.fillRect(rect,QColor("#edf7f6" if active else "#ffffff"))
        score = finding.get("score",0)
        color,fill = ("#963a22","#fceae6") if score >= .8 else ("#8d510b","#fff2d9") if score >= .5 else ("#325d80","#e8f2fd")
        painter.setPen(QColor("#e8eef4"))
        painter.drawLine(rect.bottomLeft(),rect.bottomRight())
        x, y = rect.left()+15, rect.top()
        badge = QRect(rect.right()-102,y+12,90,24)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(fill))
        painter.drawRoundedRect(badge,7,7)
        cell(painter,badge.adjusted(10,0,0,0),f"Score  {score:.2f}",True,color,12)
        cell(painter,QRect(x,y+7,rect.width()-130,23),finding["rule_name"],True,"#153451",14)
        stamp = finding.get("event_time") or finding.get("timestamp","")
        details = ["Event" if finding.get("event_time") else "Analyzed",
                   stamp[:19].replace("T"," ")+" UTC",finding.get("host"),finding.get("technique")]
        cell(painter,QRect(x,y+31,rect.width()-130,20),"   ·   ".join(filter(None,details)),False,"#58718b",12)
        cell(painter,QRect(x,y+52,rect.width()-30,23),finding.get("reason",""))
        painter.restore()
