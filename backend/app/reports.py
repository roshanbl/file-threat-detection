import io
from typing import Any
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def build_pdf_report(scan: dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, title=f"PIXELGUARD Report - {scan['filename']}")
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph(f"<b>PIXELGUARD // FILE THREAT REPORT</b>", styles["Title"]))
    story.append(Spacer(1, 12))

    summary_rows = [
        ["Scan ID", scan["scan_id"]],
        ["Filename", scan["filename"]],
        ["Classification", f"{scan['classification']} (Score: {scan['threat_score']}/100)"],
        ["Detected Type", f"{scan['detected_type']} ({scan['mime_type']})"],
        ["File Size", f"{scan['file_size']} bytes"],
        ["SHA-256", scan["sha256"]],
        ["MD5", scan["md5"]],
        ["Duration", f"{scan['scan_duration_ms']} ms"],
        ["Analyzed At", scan["analyzed_at"]],
        ["VT Status", scan.get("vt_status", "NOT_REQUESTED")],
    ]
    tbl = Table(summary_rows, colWidths=[130, 390])
    tbl.setStyle(
        TableStyle(
            [
                ("FONTNAME", (0, 0), (-1, -1), "Courier"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EEEEEE")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(tbl)
    story.append(Spacer(1, 14))

    story.append(Paragraph("<b>Explanation</b>", styles["Heading3"]))
    story.append(Paragraph(scan["explanation"], styles["Normal"]))
    story.append(Spacer(1, 12))

    yara_matches = scan.get("yara_matches", [])
    story.append(Paragraph(f"<b>YARA Matches ({len(yara_matches)})</b>", styles["Heading3"]))
    if yara_matches:
        for ym in yara_matches:
            story.append(Paragraph(f"- <b>{ym['rule_name']}</b> [{ym['severity']}]: {ym['description']}", styles["Normal"]))
    else:
        story.append(Paragraph("No YARA rules matched.", styles["Normal"]))
    story.append(Spacer(1, 12))

    indicators = scan.get("indicators", [])
    story.append(Paragraph(f"<b>Detected Indicators ({len(indicators)})</b>", styles["Heading3"]))
    if indicators:
        for ind in indicators:
            story.append(
                Paragraph(
                    f"- [{ind['category']} / {ind['severity']}] <b>{ind['indicator']}</b> (+{ind['score_impact']}): {ind['description']}",
                    styles["Normal"],
                )
            )
    else:
        story.append(Paragraph("No suspicious indicators detected.", styles["Normal"]))

    doc.build(story)
    return buf.getvalue()
