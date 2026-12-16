"""PDF security reports (ReportLab). Text is XML-escaped before it reaches Paragraph."""
import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

VERDICT_COLOR = {"phishing": "#C4262E", "suspicious": "#B26A00", "legitimate": "#1E7D4F"}
INK, MUTED, LINE = colors.HexColor("#0E1B2E"), colors.HexColor("#55627A"), colors.HexColor("#D5DBE6")

_ss = getSampleStyleSheet()
H1 = ParagraphStyle("h1", parent=_ss["Title"], fontSize=20, textColor=INK, alignment=0, spaceAfter=2)
H2 = ParagraphStyle("h2", parent=_ss["Heading2"], fontSize=12.5, textColor=INK, spaceBefore=12, spaceAfter=5)
BODY = ParagraphStyle("body", parent=_ss["BodyText"], fontSize=9.5, leading=13, textColor=INK)
SMALL = ParagraphStyle("small", parent=BODY, fontSize=8.5, textColor=MUTED)
CELL = ParagraphStyle("cell", parent=BODY, fontSize=8.5, leading=11)


def _p(text, style=BODY):
    return Paragraph(escape(str(text if text is not None else "")), style)


def _doc(buf, title):
    return SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                             bottomMargin=16 * mm, title=title, author="PhishLens")


def _table(data, widths, header=True):
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
             ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDF0F5"))]
    t.setStyle(TableStyle(style))
    return t


def analysis_pdf(rec: dict) -> bytes:
    r, buf = rec["result"], io.BytesIO()
    col = VERDICT_COLOR[r["verdict"]]
    story = [_p("PhishLens email security report", H1),
             _p(f"Analysis #{rec['id']}  |  {r['analyzed_at']} UTC", SMALL), Spacer(1, 8)]
    banner = Table([[Paragraph(f'<font color="{col}" size="18"><b>{r["verdict"].upper()}</b></font>', BODY),
                     _p(f"Risk score {r['risk_score']} / 100"),
                     _p(f"Model view: {r['ml']['label']} ({round(r['ml']['confidence'] * 100)}% confidence)")]],
                   colWidths=[55 * mm, 45 * mm, 70 * mm])
    banner.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor(col)), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                ("TOPPADDING", (0, 0), (-1, -1), 9), ("BOTTOMPADDING", (0, 0), (-1, -1), 9)]))
    story += [banner, _p("Message", H2),
              _table([[_p("From", CELL), _p(rec["sender"], CELL)], [_p("Subject", CELL), _p(rec["subject"], CELL)]],
                     [25 * mm, 145 * mm], header=False)]

    story.append(_p("Findings", H2))
    rows = [[_p("Severity", CELL), _p("Category", CELL), _p("Finding", CELL)]]
    for f in r["findings"]:
        rows.append([_p(f["severity"].title(), CELL), _p(f["category"], CELL),
                     Paragraph(f"<b>{escape(f['title'])}</b><br/>{escape(f['detail'])}", CELL)])
    story.append(_table(rows, [22 * mm, 24 * mm, 124 * mm]))

    urls = r["heuristic"].get("urls", [])
    if urls:
        story.append(_p("Links inspected", H2))
        rows = [[_p("Risk", CELL), _p("URL", CELL)]] + [[_p(u["risk"], CELL), _p(u["url"], CELL)] for u in urls[:15]]
        story.append(_table(rows, [16 * mm, 154 * mm]))

    probs = r["ml"]["probabilities"]
    story += [_p("Machine learning assessment", H2),
              _p("Probabilities: " + ", ".join(f"{k} {round(v * 100)}%" for k, v in probs.items()) + ". "
                 "Phrases pushing toward phishing: " + (", ".join(t["term"] for t in r["ml"]["top_terms"]) or "none") + ".")]
    story.append(_p("Recommended actions", H2))
    story += [_p(f"- {x}") for x in r["recommendations"]]
    story += [Spacer(1, 10), _p("Automated analysis for awareness purposes. It can be wrong; confirm important decisions with your security team.", SMALL)]
    _doc(buf, f"PhishLens report #{rec['id']}").build(story)
    return buf.getvalue()


def summary_pdf(stats: dict, rows: list, metrics: dict | None) -> bytes:
    buf = io.BytesIO()
    v = stats["by_verdict"]
    story = [_p("PhishLens security summary", H1), _p("All analyses stored in this installation", SMALL), Spacer(1, 8),
             _table([[_p("Total analysed", CELL), _p("Phishing", CELL), _p("Suspicious", CELL), _p("Legitimate", CELL), _p("Average risk", CELL)],
                     [_p(stats["total"]), _p(v["phishing"]), _p(v["suspicious"]), _p(v["legitimate"]), _p(stats["avg_risk"])]],
                    [34 * mm] * 5)]
    if stats["top_indicators"]:
        story.append(_p("Most frequent high and medium indicators", H2))
        story.append(_table([[_p("Indicator", CELL), _p("Times seen", CELL)]] +
                            [[_p(i["title"], CELL), _p(i["count"], CELL)] for i in stats["top_indicators"]], [140 * mm, 30 * mm]))
    story.append(_p("Most recent analyses", H2))
    data = [[_p("ID", CELL), _p("Verdict", CELL), _p("Risk", CELL), _p("Sender", CELL), _p("Subject", CELL)]]
    for r in rows[:40]:
        data.append([_p(r["id"], CELL), _p(r["verdict"], CELL), _p(r["risk_score"], CELL), _p(r["sender"], CELL), _p(r["subject"], CELL)])
    story.append(_table(data, [12 * mm, 24 * mm, 14 * mm, 55 * mm, 65 * mm]))
    if metrics:
        story += [_p("Model performance (held-out test set)", H2),
                  _p(f"{metrics['algorithm']}: accuracy {metrics['accuracy']}, macro F1 {metrics['macro_f1']}, "
                     f"5-fold CV macro F1 {metrics['cv_macro_f1_mean']} (+/- {metrics['cv_macro_f1_std']}). Trained {metrics['trained_at']} UTC.")]
    _doc(buf, "PhishLens summary").build(story)
    return buf.getvalue()
