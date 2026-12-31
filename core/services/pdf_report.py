"""Paginated case review with vector relationships and traceable event references."""
from io import BytesIO
from pathlib import Path
from html import escape
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, PageBreak,
                                Table, TableStyle, KeepTogether, Flowable)

INK, TEAL, MUTED = "#142F49", "#00776F", "#496179"
PALE, SAND, AMBER = "#EDF4F8", "#FFF2DF", "#9F480E"
REG, BOLD = "Helvetica", "Helvetica-Bold"
fonts = Path("C:/Windows/Fonts")
if (fonts / "arial.ttf").exists() and (fonts / "arialbd.ttf").exists():
    REG, BOLD = "Review", "ReviewBold"
    pdfmetrics.registerFont(TTFont(REG, str(fonts / "arial.ttf")))
    pdfmetrics.registerFont(TTFont(BOLD, str(fonts / "arialbd.ttf")))


def para(text, size=10, color=INK, bold=False, **options):
    style = ParagraphStyle("review", fontName=BOLD if bold else REG, fontSize=size,
                           leading=size*1.32, textColor=HexColor(color), **options)
    return Paragraph(escape(" ".join(str(text).split())), style)


def grid(rows, widths, header=True, pad=7):
    table = Table(rows, colWidths=widths, repeatRows=int(header), splitInRow=1)
    table.setStyle(TableStyle([
        ("VALIGN", (0,0), (-1,-1), "MIDDLE"),
        ("ROWBACKGROUNDS", (0,0), (-1,-1), [HexColor(PALE), HexColor("#F8FAFC")]),
        ("BACKGROUND", (0,0), (-1,0), HexColor(INK if header else PALE)),
        ("TOPPADDING", (0,0), (-1,-1), pad),
        ("BOTTOMPADDING", (0,0), (-1,-1), pad),
    ]))
    return table


class Arrow(Flowable):
    def __init__(self):
        super().__init__()
        self.width, self.height = 126, 16

    def draw(self):
        c = self.canv
        c.setStrokeColor(HexColor(TEAL))
        c.setLineWidth(1.5)
        c.line(1,6,124,6)
        c.line(118,11,124,6)
        c.line(118,1,124,6)


def render_pdf(report, graph):
    stream = BytesIO()
    case = report["case"]
    doc = SimpleDocTemplate(stream, pagesize=A4, leftMargin=36, rightMargin=36,
                            topMargin=65, bottomMargin=56, title=str(case["name"]),
                            author="Forensic Monitor")
    story = []
    events, checks = report["timeline"], report["integrity"]
    findings, incidents = report["findings"], report["incidents"]
    numbers = {e["id"]: f"E{i:03}" for i,e in enumerate(events,1)}
    files = {c["evidence_id"]: f"A{i:02}" for i,c in enumerate(checks,1)}
    names = {a["id"]: a["filename"] for a in report["artifacts"]}

    def refs(row):
        ids = row.get("event_ids") or []
        labels = [numbers.get(i, str(i)) for i in ids[:8]]
        if len(ids) > 8:
            labels.append(f"+{len(ids)-8} more · see JSON")
        return ", ".join(labels) or "No event reference"

    def frame(c, doc):
        c.saveState()
        c.setFillColor(HexColor(INK))
        c.rect(0, 795, A4[0], 47, fill=1, stroke=0)
        c.setFillColor(HexColor("#FFFFFF"))
        c.setFont(BOLD, 10)
        c.drawString(42,812,"FORENSIC MONITOR    /    CASE REVIEW")
        c.setFont(REG, 9)
        c.drawRightString(553,812, report["generated_utc"][:19].replace("T"," ")+" UTC")
        c.setFillColor(HexColor(MUTED))
        c.setFont(REG,8)
        c.drawString(42,29,"CASE   "+str(case["id"]))
        c.drawRightString(553,29,f"ALL TIMES UTC     /     {doc.page:02}")
        c.restoreState()

    def heading(text):
        story.append(para(text,17,INK,True,spaceBefore=14,spaceAfter=7,keepWithNext=True))

    def header(*labels):
        return [para(label,9,"#FFFFFF",True) for label in labels]

    valid = sum(c["status"]=="VALID" for c in checks)
    story.append(para(case["name"],23,INK,True,spaceAfter=8))
    if case.get("description"):
        story.append(para(case["description"],10,MUTED,spaceAfter=10))
    stats = [(report.get("event_count",len(events)),"Events"),(graph.number_of_edges(),"Links"),
             (len(findings),"Findings"),(len(incidents),"Incidents")]
    story.append(grid([[[para(v,19,TEAL,True),para(k,9,MUTED)] for v,k in stats]],
                      [127]*4,False,10))
    story.append(para(f"Integrity verification  /  {valid} of {len(checks)} files matched their acquired SHA-256."
                      if checks else "No evidence files to verify.",11,
                      TEAL if valid==len(checks) else AMBER,True,spaceBefore=12))
    if summary := report.get("summary"):
        story.append(para(f"{summary['scope']}   /   {summary['evidence_id'] or case['id']}",10,INK,True,spaceBefore=8))
        story.append(para(f"UTC coverage   {summary['first_event_utc'] or 'Unavailable'} to {summary['last_event_utc'] or 'Unavailable'}",10,MUTED))
        if summary["techniques"]:
            story.append(para("MITRE ATT&CK   " + "  ·  ".join(summary["techniques"]),10,TEAL,True))
        if summary["integrity_exceptions"]:
            story.append(para(f"Review {summary['integrity_exceptions']} integrity exceptions before relying on the findings.",10,AMBER,True))
    heading("01   Evidence graph")
    story.append(para("Follow the arrows from source to target. Recorded links come from one event. Inferred links combine records using correlation rules. Event numbers refer to the index at the end.",10,MUTED,spaceAfter=10))
    nodes = {n: f"N{i:02}" for i,n in enumerate(graph,1)}

    def node(n):
        return [para(f"{nodes[n]}   /   {graph.nodes[n].get('type','Entity')}",9,TEAL,True),
                para(n,9,INK,True,spaceBefore=4)]

    for u,v,key,r in graph.edges(keys=True,data=True):
        origins = sorted({s.get("origin") or "Unknown" for s in r.get("support",[])})
        mid = [para(str(r.get("relationship_type",key)).replace("_"," ").lower(),10,INK,True,alignment=1),
               Arrow(),para(" + ".join(origins) or "Unknown origin",8,MUTED,alignment=1)]
        edge = grid([[node(u), mid, node(v)]],[185,138,185],False,11)
        edge.setStyle(TableStyle([("BACKGROUND",(1,0),(1,0),HexColor("#FFFFFF"))]))
        story.append(KeepTogether([edge,para("Supporting events   "+refs(r),9,MUTED,spaceBefore=4,spaceAfter=12)]))
    if not graph.number_of_edges():
        story.append(para("No relationships found. Individual records may still trigger findings."))
    story.append(PageBreak())
    heading("02   Suspicious activities")
    story.append(para("Scores help prioritize review. They do not measure the probability of an attack.",10,MUTED,spaceAfter=8))
    rows = [header("Rule and review context","Score","Events")]
    by_id = {e["id"]: e for e in events}
    for f in findings:
        matched = [by_id[i] for i in f.get("event_ids", []) if i in by_id]
        hosts = sorted({str(e["host"]) for e in matched if e.get("host")})
        context = "   /   ".join([str(min(e["timestamp"] for e in matched)), *hosts]) if matched else str(f.get("event_time") or "Outside event index")
        rows.append([[para("  /  ".join(filter(None,[f["rule_name"], f.get("technique")])),11,INK,True),para(context,9,TEAL,spaceBefore=3),
                      para(f["reason"],10,MUTED,spaceBefore=4)],
                     para(f"{f['score']:.2f}",11,AMBER,True),para(refs(f),9)])
    story.append(grid(rows,[330,57,121],pad=10) if findings else para("No rule matches."))
    story.append(PageBreak())
    heading("03   Incident reconstruction")
    story.append(para("Groups share source records or time-bounded packet flows. The sequence below follows supporting timestamps. A shared entity alone does not establish causation.",10,MUTED,spaceAfter=8))
    if not incidents:
        story.append(para("No connected incident groups were identified."))
    for inc in incidents:
        story.append(para(f"{inc['incident_id']}    /    {inc['status']}",13,TEAL,True,
                          spaceBefore=12,spaceAfter=4,keepWithNext=True))
        story.append(para(f"{inc['start_time']}   to   {inc['end_time']}",9,MUTED,spaceAfter=6,keepWithNext=True))
        steps = [(r,s) for r in inc["relationships"] for s in r.get("support") or [r]]
        rows = [header("Time / basis","Relationship and rationale","Events")]
        for r,s in sorted(steps,key=lambda item:item[1].get("start_time") or "~"):
            action = r["relationship_type"].replace("_"," ").lower()
            label = f"{nodes[r['source']]}  {action}  {nodes[r['target']]}"
            rows.append([[para(str(s.get("start_time") or "Unknown").replace("T"," "),9),
                          para(s.get("origin") or "Unknown origin",9,TEAL,True)],
                         [para(label,10,INK,True)]+[para(t,9,MUTED) for t in s.get("reasons") or []],
                         para(refs(s),9)])
        story.append(grid(rows,[116,292,100],pad=5))
    heading("04   Integrity verification")
    story.append(para("A match means the preserved bytes matched the acquisition digest at check time. Review any missing or changed copy before relying on its events.",10,MUTED,spaceAfter=9))
    if not checks:
        story.append(para("No artifacts available."))
    for c in checks:
        aid = c["evidence_id"]
        color = TEAL if c["status"]=="VALID" else AMBER
        story.append(KeepTogether([
            para(f"{files[aid]}    /    {names.get(aid) or c['source']}    /    {c['status']}",11,color,True,spaceAfter=4),
            para(f"Checked {c['time']}    |    {aid}",8,MUTED,spaceAfter=4),
            grid([[para(label,9,INK,True),para(c[k],9)] for label,k in
                  [("Acquired SHA-256","original_hash"),("Current SHA-256","current_hash")]],
                 [103,405],False,4),Spacer(1,12)]))
    if events:
        story.append(PageBreak())
        heading("05   Event index")
        story.append(para("Use each event ID to locate the full record in the application. The A number identifies the source file in section 04.",10,MUTED,spaceAfter=10))
        rows = [header("Event / file","Time","Activity and event ID")]
        for e in events:
            details = "   /   ".join(str(e[k]) for k in ("host","user","process","pid","path","ip","port","domain","device_id") if e.get(k) is not None)
            rows.append([para(f"{numbers[e['id']]} / {files.get(e['evidence_id'],'?')}",9,TEAL,True),
                         para(e["timestamp"],9),
                         [para(str(e["event_type"]).replace("_"," ").capitalize(),10,INK,True),
                          para(details or e.get("file") or e["source_type"],9),
                          para(e["id"],8,MUTED)]])
        story.append(grid(rows,[74,105,329],pad=7))
    doc.build(story,onFirstPage=frame,onLaterPages=frame)
    return stream.getvalue()
