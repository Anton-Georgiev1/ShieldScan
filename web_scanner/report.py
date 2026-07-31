from datetime import datetime


class PDFReportGenerator:
    @staticmethod
    def create_report(file_path, target_url, vulnerabilities):
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether, HRFlowable
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib import colors
        except ImportError:
            raise ImportError("The 'reportlab' module is required to generate professional PDF documents. Install using 'pip install reportlab'.")

        doc = SimpleDocTemplate(
            file_path,
            pagesize=letter,
            rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=50,
            title=f"Vulnerability Scan Report - {target_url}"
        )
        
        styles = getSampleStyleSheet()
        
        primary_color = colors.HexColor("#1e1b4b")
        accent_color = colors.HexColor("#4f46e5")
        text_dark = colors.HexColor("#1f2937")
        
        title_style = ParagraphStyle('ReportTitle', parent=styles['Heading1'], fontName='Helvetica-Bold', fontSize=24, leading=28, textColor=primary_color, spaceAfter=6)
        meta_style = ParagraphStyle('ReportMeta', parent=styles['Normal'], fontName='Helvetica', fontSize=10, leading=14, textColor=colors.HexColor("#6b7280"), spaceAfter=15)
        section_heading = ParagraphStyle('SectionHeading', parent=styles['Heading2'], fontName='Helvetica-Bold', fontSize=16, leading=20, textColor=primary_color, spaceBefore=15, spaceAfter=10)
        body_style = ParagraphStyle('ReportBody', parent=styles['Normal'], fontName='Helvetica', fontSize=10, leading=14, textColor=text_dark, spaceAfter=8)
        code_style = ParagraphStyle('ReportCode', parent=styles['Code'], fontName='Courier', fontSize=9, leading=12, textColor=colors.HexColor("#111827"), backColor=colors.HexColor("#f3f4f6"), borderColor=colors.HexColor("#e5e7eb"), borderWidth=1, borderPadding=8, spaceAfter=10, textTransform=None)

        story = []
        story.append(Paragraph("Web Security Audit Report", title_style))
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        story.append(Paragraph(f"<b>Target URL:</b> {target_url}<br/><b>Scan Executed:</b> {current_time}<br/><b>Total Vulnerabilities Found:</b> {len(vulnerabilities)}", meta_style))
        story.append(HRFlowable(width="100%", thickness=1.5, color=accent_color, spaceAfter=20))

        severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for v in vulnerabilities:
            sev = v['severity'].upper()
            if sev in severity_counts:
                severity_counts[sev] += 1

        summary_data = [
            [Paragraph("<b>Severity</b>", body_style), Paragraph("<b>Count</b>", body_style)],
            [Paragraph("<font color='#ef4444'><b>HIGH</b></font>", body_style), str(severity_counts["HIGH"])],
            [Paragraph("<font color='#f59e0b'><b>MEDIUM</b></font>", body_style), str(severity_counts["MEDIUM"])],
            [Paragraph("<font color='#3b82f6'><b>LOW</b></font>", body_style), str(severity_counts["LOW"])],
        ]

        summary_table = Table(summary_data, colWidths=[120, 80])
        summary_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (1, 0), colors.HexColor("#f3f4f6")),
            ('TEXTCOLOR', (0, 0), (-1, -1), text_dark),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('LEFTPADDING', (0, 0), (-1, -1), 10),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor("#e5e7eb")),
        ]))

        story.append(Paragraph("Executive Summary Statistics", section_heading))
        story.append(summary_table)
        story.append(Spacer(1, 15))

        story.append(Paragraph("Detailed Findings & Mitigation Guides", section_heading))
        if not vulnerabilities:
            story.append(Paragraph("Congratulations! No immediate common exposure vulnerabilities were flagged during this scan.", body_style))
        else:
            for idx, vuln in enumerate(vulnerabilities, 1):
                vuln_elements = []
                sev_color = "#ef4444" if vuln['severity'].upper() == "HIGH" else ("#f59e0b" if vuln['severity'].upper() == "MEDIUM" else "#3b82f6")
                title_text = f"<b>{idx}. {vuln['title']}</b> (<font color='{sev_color}'><b>{vuln['severity']}</b></font>)"
                vuln_elements.append(Paragraph(title_text, ParagraphStyle('VulnTitle', parent=styles['Heading3'], fontName='Helvetica-Bold', fontSize=12, leading=16, spaceBefore=10, spaceAfter=4)))
                vuln_elements.append(Paragraph("<b>Vulnerability Breakdown:</b>", ParagraphStyle('SubSub', parent=body_style, fontName='Helvetica-Bold', spaceAfter=2)))
                vuln_elements.append(Paragraph(vuln['description'], body_style))
                vuln_elements.append(Paragraph("<b>Remediation Action Plan:</b>", ParagraphStyle('SubSub', parent=body_style, fontName='Helvetica-Bold', spaceAfter=2)))
                rem_text = vuln['remediation']
                if "```" in rem_text:
                    parts = rem_text.split("```")
                    for part_idx, part in enumerate(parts):
                        if part.strip():
                            if part_idx % 2 == 1:
                                cleaned_code = part.replace("<", "&lt;").replace(">", "&gt;").strip()
                                vuln_elements.append(Paragraph(f"<pre>{cleaned_code}</pre>", code_style))
                            else:
                                vuln_elements.append(Paragraph(part.strip().replace("\n", "<br/>"), body_style))
                else:
                    vuln_elements.append(Paragraph(rem_text.replace("\n", "<br/>"), body_style))
                vuln_elements.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#d1d5db"), spaceBefore=8, spaceAfter=8))
                story.append(KeepTogether(vuln_elements))

        story.append(Spacer(1, 20))
        disclaimer_style = ParagraphStyle('Disclaimer', fontName='Helvetica-Oblique', fontSize=8, leading=11, textColor=colors.HexColor("#9ca3af"))
        story.append(Paragraph("This is for informational purposes only. For medical advice or diagnosis, consult a professional. AI responses may include mistakes.", disclaimer_style))

        doc.build(story)
