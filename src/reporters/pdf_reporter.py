"""
PDF Report Generator
Generates professional PDF reports for client delivery.
"""

from typing import Dict, Any


class PDFReporter:
    """Professional PDF report generator."""

    def __init__(self):
        self.available = False
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            self.available = True
        except ImportError:
            pass

    def generate(self, report: Dict[str, Any], output_path: str) -> str:
        if not self.available:
            raise ImportError("reportlab required. Install: pip install reportlab")

        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors
        from reportlab.lib.units import inch

        doc = SimpleDocTemplate(output_path, pagesize=A4,
                               rightMargin=72, leftMargin=72,
                               topMargin=72, bottomMargin=18)

        styles = getSampleStyleSheet()
        story = []

        title_style = ParagraphStyle(
            'CustomTitle', parent=styles['Heading1'],
            fontSize=24, textColor=colors.HexColor('#1e3a5f'), spaceAfter=30
        )

        story.append(Paragraph("External Attack Surface Reconnaissance Report", title_style))
        story.append(Spacer(1, 0.2*inch))

        meta = report["metadata"]
        story.append(Paragraph(f"<b>Target:</b> {meta['target']}", styles["Normal"]))
        story.append(Paragraph(f"<b>Date:</b> {meta['timestamp']}", styles["Normal"]))
        story.append(Paragraph(f"<b>Overall Risk:</b> {report['executive_summary']['overall_risk_rating']}", styles["Normal"]))
        story.append(Spacer(1, 0.3*inch))

        story.append(Paragraph("Executive Summary", styles["Heading2"]))
        summary = report["executive_summary"]["findings_summary"]
        story.append(Paragraph(
            f"This assessment identified {summary['total']} findings: "
            f"{summary['critical']} Critical, {summary['high']} High, "
            f"{summary['medium']} Medium, and {summary['low']} Low severity.",
            styles["Normal"]
        ))
        story.append(Spacer(1, 0.2*inch))

        story.append(Paragraph("Prioritized Findings", styles["Heading2"]))

        table_data = [["Severity", "Title", "Target", "Score"]]
        for finding in report["prioritized_findings"][:20]:
            table_data.append([
                finding.get("risk_level", "LOW"),
                finding.get("title", "")[:50],
                finding.get("target", "")[:30],
                str(finding.get("risk_score", 0))
            ])

        table = Table(table_data, colWidths=[1*inch, 2.5*inch, 1.5*inch, 0.8*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1e3a5f')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 12),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
            ('FONTSIZE', (0, 1), (-1, -1), 9),
        ]))

        story.append(table)
        doc.build(story)
        return output_path
