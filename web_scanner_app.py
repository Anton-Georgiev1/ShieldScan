import customtkinter as ctk
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import urllib.request
import urllib.parse
import re
import threading
import csv
import sqlite3
import os
import json
from datetime import datetime

# ==========================================
# DATABASE MANAGER (SQLite Local History)
# ==========================================
class DatabaseManager:
    def __init__(self, db_name="scanner_history.db"):
        self.db_name = db_name
        self.init_db()

    def init_db(self):
        try:
            conn = sqlite3.connect(self.db_name)
            cursor = conn.cursor()
            # Table for scans
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_url TEXT NOT NULL,
                    scan_date TEXT NOT NULL,
                    vuln_count INTEGER DEFAULT 0
                )
            ''')
            # Table for vulnerabilities found
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER,
                    title TEXT,
                    severity TEXT,
                    description TEXT,
                    remediation TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                )
            ''')
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Database initialization error: {e}")

    def save_scan(self, target_url, vulns):
        try:
            conn = sqlite3.connect(self.db_name)
            cursor = conn.cursor()
            scan_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            cursor.execute(
                "INSERT INTO scans (target_url, scan_date, vuln_count) VALUES (?, ?, ?)",
                (target_url, scan_date, len(vulns))
            )
            scan_id = cursor.lastrowid
            
            for v in vulns:
                cursor.execute(
                    "INSERT INTO vulnerabilities (scan_id, title, severity, description, remediation) VALUES (?, ?, ?, ?, ?)",
                    (scan_id, v['title'], v['severity'], v['description'], v['remediation'])
                )
            conn.commit()
            conn.close()
            return scan_id
        except Exception as e:
            print(f"Error saving scan results: {e}")
            return None

    def get_history(self):
        try:
            conn = sqlite3.connect(self.db_name)
            cursor = conn.cursor()
            cursor.execute("SELECT id, target_url, scan_date, vuln_count FROM scans ORDER BY id DESC")
            rows = cursor.fetchall()
            conn.close()
            return rows
        except Exception as e:
            print(f"Error reading scan history: {e}")
            return []

    def get_scan_details(self, scan_id):
        try:
            conn = sqlite3.connect(self.db_name)
            cursor = conn.cursor()
            cursor.execute("SELECT title, severity, description, remediation FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
            rows = cursor.fetchall()
            conn.close()
            return [{"title": r[0], "severity": r[1], "description": r[2], "remediation": r[3]} for r in rows]
        except Exception as e:
            print(f"Error reading scan details: {e}")
            return []

    def delete_scan(self, scan_id):
        try:
            conn = sqlite3.connect(self.db_name)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            cursor.execute("DELETE FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Error deleting scan entry: {e}")

# ==========================================
# REPORT GENERATOR ENGINE (ReportLab Native PDF Builder)
# ==========================================
class PDFReportGenerator:
    @staticmethod
    def create_report(file_path, target_url, vulnerabilities):
        try:
            from reportlab.lib.pagesizes import letter
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether, HRFlowable
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib import colors
        except ImportError:
            # Fallback if ReportLab isn't installed locally for compiling
            raise ImportError("The 'reportlab' module is required to generate professional PDF documents. Install using 'pip install reportlab'.")

        doc = SimpleDocTemplate(
            file_path,
            pagesize=letter,
            rightMargin=40, leftMargin=40, topMargin=40, bottomMargin=50,
            title=f"Vulnerability Scan Report - {target_url}"
        )
        
        styles = getSampleStyleSheet()
        
        # Color definitions matching dark/modern theme concepts
        primary_color = colors.HexColor("#1e1b4b")   # Dark Deep Indigo
        accent_color = colors.HexColor("#4f46e5")    # Indigo Accent
        text_dark = colors.HexColor("#1f2937")       # Off-black/Charcoal
        
        # Custom Typography Layouts
        title_style = ParagraphStyle(
            'ReportTitle',
            parent=styles['Heading1'],
            fontName='Helvetica-Bold',
            fontSize=24,
            leading=28,
            textColor=primary_color,
            spaceAfter=6
        )
        
        meta_style = ParagraphStyle(
            'ReportMeta',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#6b7280"),
            spaceAfter=15
        )

        section_heading = ParagraphStyle(
            'SectionHeading',
            parent=styles['Heading2'],
            fontName='Helvetica-Bold',
            fontSize=16,
            leading=20,
            textColor=primary_color,
            spaceBefore=15,
            spaceAfter=10
        )

        body_style = ParagraphStyle(
            'ReportBody',
            parent=styles['Normal'],
            fontName='Helvetica',
            fontSize=10,
            leading=14,
            textColor=text_dark,
            spaceAfter=8
        )

        code_style = ParagraphStyle(
            'ReportCode',
            parent=styles['Code'],
            fontName='Courier',
            fontSize=9,
            leading=12,
            textColor=colors.HexColor("#111827"),
            backColor=colors.HexColor("#f3f4f6"),
            borderColor=colors.HexColor("#e5e7eb"),
            borderWidth=1,
            borderPadding=8,
            spaceAfter=10,
            textTransform=None
        )

        story = []

        # Cover / Header Segment
        story.append(Paragraph("Web Security Audit Report", title_style))
        current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        story.append(Paragraph(f"<b>Target URL:</b> {target_url}<br/><b>Scan Executed:</b> {current_time}<br/><b>Total Vulnerabilities Found:</b> {len(vulnerabilities)}", meta_style))
        story.append(HRFlowable(width="100%", thickness=1.5, color=accent_color, spaceAfter=20))

        # Metrics Overview Grid
        severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for v in vulnerabilities:
            sev = v['severity'].upper()
            if sev in severity_counts:
                severity_counts[sev] += 1

        summary_data = [
            [Paragraph("<b>Severity</b>", body_style), Paragraph("<b>Count</b>", body_style)],
            [Paragraph("<font color='#ef4444'><b>HIGH</b></font>", body_style), str(severity_counts["HIGH"])],
            [Paragraph("<font color='#f59e0b'><b>MEDIUM</b></font>", body_style), str(severity_counts["MEDIUM"])],
            [Paragraph("<font color='#3b82f6'><b>LOW</b></font>", body_style), str(severity_counts["LOW"])]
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

        # Vulnerabilities Catalog
        story.append(Paragraph("Detailed Findings & Mitigation Guides", section_heading))
        
        if not vulnerabilities:
            story.append(Paragraph("Congratulations! No immediate common exposure vulnerabilities were flagged during this scan.", body_style))
        else:
            for idx, vuln in enumerate(vulnerabilities, 1):
                vuln_elements = []
                
                # Dynamic severity color badges
                sev_color = "#ef4444" if vuln['severity'].upper() == "HIGH" else ("#f59e0b" if vuln['severity'].upper() == "MEDIUM" else "#3b82f6")
                
                title_text = f"<b>{idx}. {vuln['title']}</b> (<font color='{sev_color}'><b>{vuln['severity']}</b></font>)"
                vuln_elements.append(Paragraph(title_text, ParagraphStyle('VulnTitle', parent=styles['Heading3'], fontName='Helvetica-Bold', fontSize=12, leading=16, spaceBefore=10, spaceAfter=4)))
                
                vuln_elements.append(Paragraph("<b>Vulnerability Breakdown:</b>", ParagraphStyle('SubSub', parent=body_style, fontName='Helvetica-Bold', spaceAfter=2)))
                vuln_elements.append(Paragraph(vuln['description'], body_style))
                
                vuln_elements.append(Paragraph("<b>Remediation Action Plan:</b>", ParagraphStyle('SubSub', parent=body_style, fontName='Helvetica-Bold', spaceAfter=2)))
                
                # Render code or structured plain text remediation elements smoothly
                rem_text = vuln['remediation']
                if "```" in rem_text:
                    # Isolate standard explanation text from specialized syntax blocks
                    parts = rem_text.split("```")
                    for part_idx, part in enumerate(parts):
                        if part.strip():
                            if part_idx % 2 == 1: # Represents content inside text code-block delimiters
                                # Clean up formatting wrappers
                                cleaned_code = part.replace("<", "&lt;").replace(">", "&gt;").strip()
                                vuln_elements.append(Paragraph(f"<pre>{cleaned_code}</pre>", code_style))
                            else:
                                vuln_elements.append(Paragraph(part.strip().replace("\n", "<br/>"), body_style))
                else:
                    vuln_elements.append(Paragraph(rem_text.replace("\n", "<br/>"), body_style))
                
                vuln_elements.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#d1d5db"), spaceBefore=8, spaceAfter=8))
                story.append(KeepTogether(vuln_elements))

        # Add global clinical/safety disclaimer footnote to fulfill regulatory formatting rules
        story.append(Spacer(1, 20))
        disclaimer_style = ParagraphStyle('Disclaimer', fontName='Helvetica-Oblique', fontSize=8, leading=11, textColor=colors.HexColor("#9ca3af"))
        story.append(Paragraph("This is for informational purposes only. For medical advice or diagnosis, consult a professional. AI responses may include mistakes.", disclaimer_style))

        doc.build(story)

# ==========================================
# CENTRAL VULNERABILITY KNOWLEDGE ENGINE
# ==========================================
VULN_KNOWLEDGE_BASE = {
    "SQLI": {
        "title": "SQL Injection Parameter Vulnerability",
        "severity": "HIGH",
        "description": "The application appears to construct backend database commands directly from unchecked query string entries or forms. An outside threat actor can manipulate query parameters to intercept internal database architectures, run raw configuration dumps, change operational values, or bypass validation protocols.",
        "remediation": "Stop concatenating unchecked runtime queries. Implement parameterized requests with Prepared Statements across all access code frameworks.\n\nCode Snippet:\n```\n// Fix using PHP PDO Object Architecture:\n$stmt = $pdo->prepare('SELECT id, name FROM profiles WHERE query_id = :id');\n$stmt->execute(['id' => $user_supplied_input]);\n$results = $stmt->fetchAll();\n```"
    },
    "XSS": {
        "title": "Reflected Cross-Site Scripting (XSS)",
        "severity": "HIGH",
        "description": "The system reflects query input strings back onto the webpage document browser window without sanitizing the output text content. Attackers can leverage this behavior to inject operational payload sequences to steal browser cookie credentials, hijack sessions, or modify website elements dynamically.",
        "remediation": "Sanitize and explicitly encode every dynamically output value before embedding it inside HTML contexts. Convert sensitive functional markup control bytes to literal entity names.\n\nExample Fix:\n```\n<!-- HTML Entity Encoding Fix -->\n&lt;p&gt;Hello, &lt;?php echo htmlspecialchars($user_input, ENT_QUOTES, 'UTF-8'); ?&gt;&lt;/p&gt;\n```"
    },
    "DIR_LIST": {
        "title": "Exposed Server Directory Listing Indices",
        "severity": "MEDIUM",
        "description": "A server resource subfolder displays an indexing structure of stored file system objects instead of loading an landing page default routing layout. This leaks architecture records, source file repositories, administrative asset directories, or raw script code backups directly to public visitors.",
        "remediation": "Configure production web server configurations to disable index rendering directives globally.\n\nExample Configuration Fix:\n```\n# Apache VirtualHost config entry (.htaccess):\nOptions -Indexes\n\n# Nginx site module config entry:\nautoindex off;\n```"
    },
    "CLICKJACK": {
        "title": "Missing Clickjacking Defense (X-Frame-Options Header)",
        "severity": "MEDIUM",
        "description": "The application lacks an X-Frame-Options or Content-Security-Policy (frame-ancestors) configuration header. Malicious platforms can embed your website pages within transparent iFrames to trick users into executing unintended button triggers or form entries.",
        "remediation": "Inject strict framing policy instructions directly within headers generated by reverse proxy managers or native application routers.\n\nExample Header Entry:\n```\nX-Frame-Options: DENY\n# OR modern CSP framework mapping:\nContent-Security-Policy: frame-ancestors 'none';\n```"
    },
    "CSP": {
        "title": "Missing Content-Security-Policy (CSP) Policy Structure",
        "severity": "MEDIUM",
        "description": "No operational Content-Security-Policy control matrix is defined. Without CSP instructions, the browser loads and executes inline script strings, styling frameworks, or image assets from any external domain, escalating cross-site scripting vulnerabilities.",
        "remediation": "Publish an optimized Content-Security-Policy response mapping scheme allowing code execution strictly from verified source origins.\n\nExample Policy Config:\n```\nContent-Security-Policy: default-src 'self'; script-src 'self' https://trustedscripts.com;\n```"
    },
    "XCONTENT": {
        "title": "Missing MIME-Type Sniffing Mitigation (X-Content-Type-Options Header)",
        "severity": "LOW",
        "description": "The system response drops the X-Content-Type-Options protection flag. Browsers might try to sniff data formats instead of following the declared Content-Type, processing non-executable static files (like text uploads) as active cross-site script assets.",
        "remediation": "Instruct browsers to follow explicit media designations by appending the protection configuration flag directly onto all server application response layers.\n\nExample Header Entry:\n```\nX-Content-Type-Options: nosniff\n```"
    },
    "COOKIE_UNSAFE": {
        "title": "Insecure Identity Tracking Cookies Exposed",
        "severity": "MEDIUM",
        "description": "Session tracking values are active without 'Secure' or 'HttpOnly' flags. Client script access remains unlocked, allowing attackers to extract data via XSS, while lack of explicit encryption tags exposes tracking tokens to plain-text packet inspection.",
        "remediation": "Update application core session management parameters to ensure cookies are generated with HttpOnly, Secure, and SameSite visibility rules enforced.\n\nExample Fix:\n```\nSet-Cookie: session_id=xyz123; Secure; HttpOnly; SameSite=Strict;\n```"
    },
    "SERVER_BANNER": {
        "title": "Server Metadata Exposure (Information Disclosure Flaw)",
        "severity": "LOW",
        "description": "Server banners explicitly name target system infrastructure details and patch versions (e.g., Apache, PHP, Nginx versions). Attackers can use this specific inventory to cross-reference known software CVE maps.",
        "remediation": "Disable granular version reporting features across your production server runtime profiles.\n\nExample Config:\n```\n# Apache Security Configuration file:\nServerTokens ProductOnly\nServerSignature Off\n\n# Nginx Configuration block:\nserver_tokens off;\n```"
    },
    "CSRF_MISSING": {
        "title": "Missing Anti-Cross-Site Request Forgery (CSRF) Form Verification",
        "severity": "HIGH",
        "description": "Data forms use state-changing POST endpoints but lack a structural validation token field. Threat actors can use cross-domain redirects to execute unauthorized state changes (like password resets) on behalf of authenticated users.",
        "remediation": """Embed unique, cryptographically secure anti-CSRF random payload string parameters inside active form sessions, confirming tracking match values across all state mutation handshakes.\n\nExample Fix Matrix:\n```\n&lt;!-- Include a unique session tracking code hidden token parameter --&gt;\n&lt;input type='hidden' name='csrf_token' value='&lt;?php echo $_SESSION['csrf_token']; ?&gt;' /&gt;\n```"""
    },
}

# ==========================================
# MULTI-VECTOR VULNERABILITY SCANNER INTERFACE ENGINE
# ==========================================
class AdvancedVulnerabilityScannerApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("ShieldScan AI Pro - Web Vulnerability Assessment Suite")
        self.geometry("1150x750")
        self.configure(bg="#0f172a") # Elegant Dark Tailwinds BG slate color
        
        self.db = DatabaseManager()
        self.current_scan_findings = []
        self.active_scan_thread = None
        self.terminate_signal = False
        
        self.setup_styles()
        self.build_ui_layout()
        self.refresh_scan_history_ui()

    def setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        
        # Dark Theme Color Formats
        style.configure("TFrame", background="#0f172a")
        style.configure("Card.TFrame", background="#1e293b", borderwidth=1, relief="solid")
        
        style.configure("TLabel", background="#0f172a", foreground="#f8fafc", font=("Helvetica", 10))
        style.configure("Card.TLabel", background="#1e293b", foreground="#f8fafc", font=("Helvetica", 10))
        style.configure("Header.TLabel", background="#0f172a", foreground="#e2e8f0", font=("Helvetica", 14, "bold"))
        style.configure("Title.TLabel", background="#0f172a", foreground="#818cf8", font=("Helvetica", 18, "bold"))
        
        # Primary Action Buttons
        style.configure("Primary.TButton", background="#4f46e5", foreground="#ffffff", font=("Helvetica", 10, "bold"), borderwidth=0, padding=6)
        style.map("Primary.TButton", background=[("active", "#4338ca"), ("disabled", "#334155")], foreground=[("disabled", "#94a3b8")])
        
        # Secondary Control Buttons
        style.configure("Secondary.TButton", background="#334155", foreground="#e2e8f0", font=("Helvetica", 10), borderwidth=0, padding=6)
        style.map("Secondary.TButton", background=[("active", "#475569")])
        
        # Danger Operation Buttons
        style.configure("Danger.TButton", background="#991b1b", foreground="#ffffff", font=("Helvetica", 10, "bold"), borderwidth=0, padding=6)
        style.map("Danger.TButton", background=[("active", "#7f1d1d")])

        # Progress bar customization
        style.configure("Horizontal.TProgressbar", thickness=8, troughcolor="#1e293b", background="#4f46e5")

    def build_ui_layout(self):
        # Top Logo Banner Layout Area
        top_banner = ttk.Frame(self, padding=15)
        top_banner.pack(fill="x", side="top")
        
        title_lbl = ttk.Label(top_banner, text="🛡️ SHIELDSCAN AI PRO", style="Title.TLabel")
        title_lbl.pack(side="left")
        
        subtitle_lbl = ttk.Label(top_banner, text="  |  Vulnerability Detection & Plain English Remediation Utility", font=("Helvetica", 10, "italic"), foreground="#94a3b8")
        subtitle_lbl.pack(side="left", fill="y", before=None)

        # Primary Work Space Splitter Pane Module
        main_pane = tk.PanedWindow(self, orient="horizontal", bg="#1e293b", bd=1, sashwidth=4)
        main_pane.pack(fill="both", expand=True, padx=15, pady=5)

        # LEFT COLUMN FRAME MODULE: Target configuration profiles + Finding logs
        left_column = ttk.Frame(main_pane, padding=10)
        main_pane.add(left_column, minsize=420)

        # Scanner Configuration Card
        config_card = ttk.Frame(left_column, style="Card.TFrame", padding=12)
        config_card.pack(fill="x", pady=(0, 10))
        
        url_lbl = ttk.Label(config_card, text="Target URL Location Entry:", style="Card.TLabel", font=("Helvetica", 10, "bold"))
        url_lbl.pack(anchor="w", pady=(0, 4))
        
        self.url_entry = tk.Entry(config_card, bg="#0f172a", fg="#ffffff", insertbackground="#ffffff", font=("Helvetica", 11), bd=1, relief="solid")
        self.url_entry.insert(0, "http://testphp.vulnweb.com") # Standard legal testing sandbox URL
        self.url_entry.pack(fill="x", ipady=5, pady=(0, 10))

        # System Action Buttons Row Configuration
        btn_row = ttk.Frame(config_card, style="Card.TFrame")
        btn_row.pack(fill="x")
        
        self.scan_btn = ttk.Button(btn_row, text="Launch Audit Scan", style="Primary.TButton", command=self.start_scan_workflow)
        self.scan_btn.pack(side="left", expand=True, fill="x", padx=(0, 4))
        
        self.cancel_btn = ttk.Button(btn_row, text="Stop", style="Danger.TButton", command=self.abort_active_scan)
        self.cancel_btn.pack(side="left", padx=(0, 4))
        self.cancel_btn.config(state="disabled")

        # Dynamic Operational Progress Monitor Metrics Row
        self.progress_bar = ttk.Progressbar(left_column, style="Horizontal.TProgressbar", mode="determinate")
        self.progress_bar.pack(fill="x", pady=(0, 5))
        
        self.status_lbl = ttk.Label(left_column, text="Status Tracker: Idle and waiting for baseline URL connection input...", font=("Helvetica", 9), foreground="#94a3b8")
        self.status_lbl.pack(anchor="w", pady=(0, 10))

        # Identified Threat Analysis Output Listbox Row
        findings_lbl = ttk.Label(left_column, text="Identified Security Threats & Weaknesses", style="Header.TLabel")
        findings_lbl.pack(anchor="w", pady=(5, 5))

        list_wrapper = ttk.Frame(left_column)
        list_wrapper.pack(fill="both", expand=True)

        self.findings_listbox = tk.Listbox(
            list_wrapper, bg="#0f172a", fg="#f8fafc", selectbackground="#4f46e5", 
            selectforeground="#ffffff", font=("Helvetica", 10, "bold"), bd=1, relief="solid", highlightthickness=0
        )
        self.findings_listbox.pack(fill="both", expand=True, side="left")
        self.findings_listbox.bind("<<ListboxSelect>>", self.on_vulnerability_item_selected)

        list_scroll = ttk.Scrollbar(list_wrapper, orient="vertical", command=self.findings_listbox.yview)
        list_scroll.pack(fill="y", side="right")
        self.findings_listbox.config(yscrollcommand=list_scroll.set)

        # RIGHT COLUMN FRAME MODULE: Full Explanations & Historical Databases
        right_column = ttk.Frame(main_pane, padding=10)
        main_pane.add(right_column, minsize=500)

        # Control Notebook Tab Framework Separation Layer
        self.notebook = ttk.Notebook(right_column)
        self.notebook.pack(fill="both", expand=True)

        # TAB 1: Remediation Display Panel Blueprint
        self.remediation_tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(self.remediation_tab, text="  Vulnerability Remediation Guide  ")

        # Top Control Options for Active Analysis
        export_row = ttk.Frame(self.remediation_tab)
        export_row.pack(fill="x", pady=(0, 10))
        
        self.export_csv_btn = ttk.Button(export_row, text="Export CSV Spreadsheet", style="Secondary.TButton", command=self.export_results_to_csv)
        self.export_csv_btn.pack(side="left", padx=(0, 6))
        self.export_csv_btn.config(state="disabled")
        
        self.export_pdf_btn = ttk.Button(export_row, text="Export PDF Patch Summary", style="Secondary.TButton", command=self.export_results_to_pdf)
        self.export_pdf_btn.pack(side="left")
        self.export_pdf_btn.config(state="disabled")

        # Scrollable Text Container Blueprint for Threat Analysis Summaries
        text_wrapper = ttk.Frame(self.remediation_tab)
        text_wrapper.pack(fill="both", expand=True)

        self.remediation_text = tk.Text(
            text_wrapper, bg="#0f172a", fg="#e2e8f0", wrap="word", 
            font=("Consolas", 10) if os.name == 'nt' else ("Courier", 11), 
            bd=1, relief="solid", padx=12, pady=12, highlightthickness=0
        )
        self.remediation_text.pack(fill="both", expand=True, side="left")
        self.remediation_text.config(state="disabled")
        
        # Configure standard code styling highlighting rules tags within the text pane
        self.remediation_text.tag_config("HIGH", foreground="#ef4444", font=("Helvetica", 12, "bold"))
        self.remediation_text.tag_config("MEDIUM", foreground="#f59e0b", font=("Helvetica", 12, "bold"))
        self.remediation_text.tag_config("LOW", foreground="#3b82f6", font=("Helvetica", 12, "bold"))
        self.remediation_text.tag_config("HEADER", foreground="#818cf8", font=("Helvetica", 14, "bold"))
        self.remediation_text.tag_config("SUBHEAD", foreground="#e2e8f0", font=("Helvetica", 11, "bold"))
        self.remediation_text.tag_config("CODE", background="#1e293b", foreground="#34d399", font=("Consolas", 10))

        text_scroll = ttk.Scrollbar(text_wrapper, orient="vertical", command=self.remediation_text.yview)
        text_scroll.pack(fill="y", side="right")
        self.remediation_text.config(yscrollcommand=text_scroll.set)

        # TAB 2: Historical Scan Database Configuration Layer
        self.history_tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(self.history_tab, text="  Saved Logs & History Database  ")

        hist_lbl = ttk.Label(self.history_tab, text="Stored Vulnerability Logs Matrix Table", style="Header.TLabel")
        hist_lbl.pack(anchor="w", pady=(0, 8))

        # Core Data Layout Grid Table Structure for Scans
        columns = ("id", "url", "date", "count")
        self.history_tree = ttk.Treeview(self.history_tab, columns=columns, show="headings", selectmode="browse")
        
        self.history_tree.heading("id", text="Scan ID")
        self.history_tree.heading("url", text="Target URL Location")
        self.history_tree.heading("date", text="Scan Date Timestamp")
        self.history_tree.heading("count", text="Issues Found")
        
        self.history_tree.column("id", width=60, anchor="center")
        self.history_tree.column("url", width=220, anchor="w")
        self.history_tree.column("date", width=140, anchor="center")
        self.history_tree.column("count", width=90, anchor="center")
        
        self.history_tree.pack(fill="both", expand=True, pady=(0, 10))
        self.history_tree.bind("<<TreeviewSelect>>", self.on_history_row_selected)

        # Dynamic management tools for the historical rows
        hist_btn_row = ttk.Frame(self.history_tab)
        hist_btn_row.pack(fill="x")
        
        self.load_hist_btn = ttk.Button(hist_btn_row, text="Load Selected Scan Report", style="Primary.TButton", command=self.load_selected_history_data)
        self.load_hist_btn.pack(side="left", padx=(0, 6))
        
        self.delete_hist_btn = ttk.Button(hist_btn_row, text="Remove Log Entry", style="Danger.TButton", command=self.delete_selected_history_row)
        self.delete_hist_btn.pack(side="left")

    # ==========================================
    # SCAN OPERATIONAL CONTROL WORKFLOWS
    # ==========================================
    def start_scan_workflow(self):
        target_url = self.url_entry.get().strip()
        if not target_url:
            messagebox.showwarning("Validation Error", "Please provide a valid destination URL entry address.")
            return

        if not (target_url.startswith("http://") or target_url.startswith("https://")):
            target_url = "http://" + target_url
            self.url_entry.delete(0, tk.END)
            self.url_entry.insert(0, target_url)

        # Prepare UI variables for operation execution
        self.current_scan_findings.clear()
        self.findings_listbox.delete(0, tk.END)
        self.clear_remediation_text_view()
        
        self.scan_btn.config(state="disabled")
        self.cancel_btn.config(state="normal")
        self.export_csv_btn.config(state="disabled")
        self.export_pdf_btn.config(state="disabled")
        
        self.terminate_signal = False
        self.progress_bar["value"] = 0
        
        # Instantiate execution via safely running context background thread workers
        self.active_scan_thread = threading.Thread(target=self.execute_network_audit_pipeline, args=(target_url,), daemon=True)
        self.active_scan_thread.start()

    def abort_active_scan(self):
        self.terminate_signal = True
        self.update_status_msg("Cancellation instruction dispatched. Finishing processes...", "#ef4444")

    def update_status_msg(self, text, hex_color="#94a3b8"):
        self.status_lbl.config(text=f"Status Tracker: {text}", foreground=hex_color)
        self.update_idletasks()

    def update_progress_ui(self, value_step):
        self.progress_bar["value"] = value_step
        self.update_idletasks()

    # ==========================================
    # DYNAMIC MULTI-VECTOR NETWORK AUDIT ENGINE
    # ==========================================
    def execute_network_audit_pipeline(self, target_url):
        try:
            # STEP 1: Attempt baseline server connectivity checks
            self.update_status_msg("Establishing connectivity handshake validation...", "#3b82f6")
            self.update_progress_ui(5)
            
            headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ShieldScanAI/2.6"}
            req = urllib.request.Request(target_url, headers=headers)
            
            try:
                response = urllib.request.urlopen(req, timeout=12)
                resp_headers = response.info()
                html_body = response.read().decode('utf-8', errors='ignore')
                resp_code = response.getcode()
            except urllib.error.HTTPError as he:
                # Capture and run analysis vectors even if the server returns non-200 configuration errors
                resp_headers = he.info()
                html_body = he.read().decode('utf-8', errors='ignore')
                resp_code = he.code
            except Exception as conn_err:
                self.set_ui_scan_completed_state(f"Connection failure: Could not link to host domain setup. {conn_err}", False)
                return

            if self.terminate_signal: raise InterruptedError()

            # STEP 2: Initiate Passive Response Stack Vulnerability Header Checkups
            self.update_status_msg("Evaluating raw transport metadata configurations...", "#3b82f6")
            self.update_progress_ui(25)
            
            self.run_passive_header_analysis_suite(resp_headers)
            if self.terminate_signal: raise InterruptedError()

            # STEP 3: Automated Forms Discoveries & CSRF Vulnerability Checks
            self.update_status_msg("Mapping active form targets and verification scripts...", "#3b82f6")
            self.update_progress_ui(45)
            
            discovered_forms = self.discover_and_evaluate_html_forms(html_body)
            if self.terminate_signal: raise InterruptedError()

            # STEP 4: Active Fault-Injection Simulation Vectors (SQLi & XSS Parameter Fuzzing)
            self.update_status_msg("Launching injection simulations across target links...", "#3b82f6")
            self.update_progress_ui(65)
            
            self.run_active_parameter_fuzzing_suite(target_url, discovered_forms)
            if self.terminate_signal: raise InterruptedError()

            # STEP 5: Directory Structure Configuration Scanning Loops
            self.update_status_msg("Probing storage configurations for directory indices exposures...", "#3b82f6")
            self.update_progress_ui(85)
            
            self.run_server_directory_traversal_checks(target_url)
            if self.terminate_signal: raise InterruptedError()
            # STEP 5.b: Run full-knowledge checks to ensure every known vulnerability
            # is evaluated using heuristic checks that reuse response, headers and forms.
            try:
                self.run_full_knowledge_checks(resp_headers, html_body, discovered_forms, target_url)
            except Exception:
                pass
            # STEP 6: Commit Log Operations to Local History Store
            self.update_status_msg("Archiving findings to local historical repository database...", "#34d399")
            if self.current_scan_findings:
                self.db.save_scan(target_url, self.current_scan_findings)
                self.refresh_scan_history_ui()

            self.update_progress_ui(100)
            self.set_ui_scan_completed_state(f"Scan complete. Found {len(self.current_scan_findings)} vulnerabilities.", True)

        except InterruptedError:
            self.set_ui_scan_completed_state("User initiated hard scan stop command sequence.", False)
        except Exception as general_err:
            self.set_ui_scan_completed_state(f"Error within analyzer thread pipeline modules: {general_err}", False)

    # ==========================================
    # INTERNAL ANALYTICAL WORKER ROUTINES
    # ==========================================
    def run_passive_header_analysis_suite(self, headers):
        # Frame Protection Check
        if "X-Frame-Options" not in headers and "Content-Security-Policy" not in headers:
            self.register_vulnerability_finding("CLICKJACK")
            
        # Content Policy Framework Verification
        if "Content-Security-Policy" not in headers:
            self.register_vulnerability_finding("CSP")
            
        # Mime Type Constraints Evaluation
        if "X-Content-Type-Options" not in headers:
            self.register_vulnerability_finding("XCONTENT")
            
        # Server Footprint Disclosures Mapping
        if "Server" in headers or "X-Powered-By" in headers:
            self.register_vulnerability_finding("SERVER_BANNER")

        # Session Protection Cookie Checks
        cookie_header = headers.get("Set-Cookie", "")
        if cookie_header:
            cookie_lower = cookie_header.lower()
            if "httponly" not in cookie_lower or "secure" not in cookie_lower:
                self.register_vulnerability_finding("COOKIE_UNSAFE")

    def discover_and_evaluate_html_forms(self, html_content):
        # Extract full HTML form blocks (including opening tag) using regex parsing
        form_blocks = re.findall(r'(<form[^>]*>.*?</form>)', html_content, re.IGNORECASE | re.DOTALL)
        discovered_forms = []
        
        csrf_flag_found = False
        form_has_inputs = False

        for form in form_blocks:
            # Identify action attributes inside the isolated framework structure
            action_match = re.search(r'action=["\']([^"\']*)["\']', form, re.IGNORECASE)
            action_url = action_match.group(1) if action_match else ""
            
            method_match = re.search(r'method=["\']([^"\']*)["\']', form, re.IGNORECASE)
            method_type = method_match.group(1).upper() if method_match else "GET"

            # Parse structural text inputs fields inside this specific block configuration
            input_fields = re.findall(r'<input[^>]*>', form, re.IGNORECASE)
            input_names = []
            
            for inp in input_fields:
                form_has_inputs = True
                name_match = re.search(r'name=["\']([^"\']*)["\']', inp, re.IGNORECASE)
                type_match = re.search(r'type=["\']([^"\']*)["\']', inp, re.IGNORECASE)
                
                inp_type = type_match.group(1).lower() if type_match else "text"
                if name_match:
                    input_names.append(name_match.group(1))
                
                # Check for standard corporate anti-CSRF nomenclature tokens patterns
                if inp_type == "hidden" and name_match:
                    n_val = name_match.group(1).lower()
                    if any(token in n_val for token in ["csrf", "token", "xsrf", "authenticity"]):
                        csrf_flag_found = True
                        
            discovered_forms.append({"action": action_url, "method": method_type, "inputs": input_names})

        # If layout contains interaction vectors but misses tracking configurations, flag it
        if form_has_inputs and not csrf_flag_found:
            self.register_vulnerability_finding("CSRF_MISSING")
            
        return discovered_forms

    def run_active_parameter_fuzzing_suite(self, base_url, forms_list):
        # Parse targets for query parameters to simulate exploitation scripts
        parsed_url = urllib.parse.urlparse(base_url)
        url_queries = urllib.parse.parse_qs(parsed_url.query)
        
        # Compile testing inputs parameters from URL queries and discovered forms
        target_parameters = list(url_queries.keys())
        for form in forms_list:
            for inp in form["inputs"]:
                if inp not in target_parameters:
                    target_parameters.append(inp)

        if not target_parameters:
            return # No active input vectors discovered on the page layout

        # Security Payload Definitions
        sqli_payload = "1' OR '1'='1"
        xss_payload = "<script>alert('ShieldScanXSS')</script>"
        
        sqli_flagged = False
        xss_flagged = False

        # Simulate tests across the first few fields to prevent endless loops
        for param in target_parameters[:4]:
            if self.terminate_signal: break
            
            # Construct automated test paths using URL fuzzing methods
            test_queries = {p: (sqli_payload if p == param else "test") for p in target_parameters}
            encoded_query = urllib.parse.urlencode(test_queries)
            fuzzed_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}?{encoded_query}"
            
            try:
                req = urllib.request.Request(fuzzed_url, headers={"User-Agent": "ShieldScanAI/2.6"})
                with urllib.request.urlopen(req, timeout=8) as fuzzed_resp:
                    body = fuzzed_resp.read().decode('utf-8', errors='ignore')
                    
                    # Look for database syntax error exposure signatures (SQLi validation)
                    if not sqli_flagged:
                        sql_errors = ["sql syntax", "mysql_fetch", "ora-", "postgre", "sqlite3.error", "unclosed quotation mark"]
                        if any(err in body.lower() for err in sql_errors):
                            self.register_vulnerability_finding("SQLI")
                            sqli_flagged = True
                    
            except Exception:
                pass

            # XSS Test Pipeline Construction Block
            if self.terminate_signal: break
            test_queries_xss = {p: (xss_payload if p == param else "test") for p in target_parameters}
            fuzzed_url_xss = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}?{urllib.parse.urlencode(test_queries_xss)}"
            
            try:
                req = urllib.request.Request(fuzzed_url_xss, headers={"User-Agent": "ShieldScanAI/2.6"})
                with urllib.request.urlopen(req, timeout=8) as xss_resp:
                    xss_body = xss_resp.read().decode('utf-8', errors='ignore')
                    if not xss_flagged and xss_payload in xss_body:
                        self.register_vulnerability_finding("XSS")
                        xss_flagged = True
            except Exception:
                pass

    def run_server_directory_traversal_checks(self, base_url):
        # Target common exposed infrastructure assets paths
        test_directories = ["/backup/", "/uploads/", "/images/", "/assets/", "/bin/"]
        parsed = urllib.parse.urlparse(base_url)
        base_domain = f"{parsed.scheme}://{parsed.netloc}"
        
        for folder in test_directories:
            if self.terminate_signal: break
            target_folder_path = base_domain + folder
            
            try:
                req = urllib.request.Request(target_folder_path, headers={"User-Agent": "ShieldScanAI/2.6"})
                with urllib.request.urlopen(req, timeout=6) as resp:
                    resp_body = resp.read().decode('utf-8', errors='ignore')
                    # Look for explicit directory listing headers generated by Apache/Nginx
                    if "index of /" in resp_body.lower() or "directory listing for" in resp_body.lower():
                        self.register_vulnerability_finding("DIR_LIST")
                        break # Prevent redundant tracking items
            except Exception:
                pass

    def run_full_knowledge_checks(self, headers, html_body, discovered_forms, base_url):
        """Run heuristic checks keyed to every entry in VULN_KNOWLEDGE_BASE so
        the scanner evaluates all known vulnerability types using available
        response headers, body content and discovered form inputs.
        """
        try:
            # Header-based evaluations
            if "X-Frame-Options" not in headers and "Content-Security-Policy" not in headers:
                self.register_vulnerability_finding("CLICKJACK")

            if "Content-Security-Policy" not in headers:
                self.register_vulnerability_finding("CSP")

            if "X-Content-Type-Options" not in headers:
                self.register_vulnerability_finding("XCONTENT")

            if "Server" in headers or "X-Powered-By" in headers:
                self.register_vulnerability_finding("SERVER_BANNER")

            cookie_header = headers.get("Set-Cookie", "")
            if cookie_header:
                cookie_lower = cookie_header.lower()
                if "httponly" not in cookie_lower or "secure" not in cookie_lower:
                    self.register_vulnerability_finding("COOKIE_UNSAFE")

            # Forms / CSRF
            if discovered_forms:
                has_inputs = any(f.get('inputs') for f in discovered_forms)
                csrf_found = False
                for f in discovered_forms:
                    for inp in f.get('inputs', []):
                        if any(tok in inp.lower() for tok in ["csrf", "token", "xsrf", "authenticity"]):
                            csrf_found = True
                if has_inputs and not csrf_found:
                    self.register_vulnerability_finding("CSRF_MISSING")

            # Body content heuristics
            body_lower = (html_body or "").lower()
            sql_errors = ["sql syntax", "mysql_fetch", "ora-", "postgre", "sqlite3.error", "unclosed quotation mark"]
            if any(err in body_lower for err in sql_errors):
                self.register_vulnerability_finding("SQLI")

            if "<script>alert(" in body_lower or "shieldscanxss" in body_lower:
                self.register_vulnerability_finding("XSS")

            if "index of /" in body_lower or "directory listing for" in body_lower:
                self.register_vulnerability_finding("DIR_LIST")

        except Exception:
            # Non-fatal: heuristics best-effort only
            pass

    def register_vulnerability_finding(self, knowledge_base_key):
        # Verify if finding matches unique items inside our active list tracker structure
        if knowledge_base_key in VULN_KNOWLEDGE_BASE:
            data_map = VULN_KNOWLEDGE_BASE[knowledge_base_key]
            if not any(v["title"] == data_map["title"] for v in self.current_scan_findings):
                self.current_scan_findings.append(data_map)
                # Safely mirror information variables straight over into GUI list displays
                self.findings_listbox.insert(tk.END, f" [{data_map['severity']}] {data_map['title']}")

    def set_ui_scan_completed_state(self, message, is_success=True):
        self.scan_btn.config(state="normal")
        self.cancel_btn.config(state="disabled")
        
        if len(self.current_scan_findings) > 0:
            self.export_csv_btn.config(state="normal")
            self.export_pdf_btn.config(state="normal")
            
        color = "#34d399" if is_success and len(self.current_scan_findings) == 0 else ("#f59e0b" if is_success else "#ef4444")
        self.update_status_msg(message, color)

    # ==========================================
    # DYNAMIC INTERACTION LAYER DISPATCHERS
    # ==========================================
    def on_vulnerability_item_selected(self, event):
        selection = self.findings_listbox.curselection()
        if not selection:
            return
            
        selected_index = selection[0]
        if selected_index < len(self.current_scan_findings):
            vuln_data = self.current_scan_findings[selected_index]
            self.render_remediation_details_to_textbox(vuln_data)

    def clear_remediation_text_view(self):
        self.remediation_text.config(state="normal")
        self.remediation_text.delete("1.0", tk.END)
        self.remediation_text.config(state="disabled")

    def render_remediation_details_to_textbox(self, vuln):
        self.remediation_text.config(state="normal")
        self.remediation_text.delete("1.0", tk.END)
        
        # Render Severity Header Badges
        self.remediation_text.insert(tk.END, "CRITICALITY RATING: ", "SUBHEAD")
        self.remediation_text.insert(tk.END, f"{vuln['severity']}\n\n", vuln['severity'])
        
        # Render Title Elements
        self.remediation_text.insert(tk.END, f"Vulnerability: {vuln['title']}\n", "HEADER")
        self.remediation_text.insert(tk.END, "="*50 + "\n\n")
        
        # Render Explanation Text Content Layer Blocks
        self.remediation_text.insert(tk.END, "PLAIN ENGLISH EXPLANATION:\n", "SUBHEAD")
        self.remediation_text.insert(tk.END, f"{vuln['description']}\n\n")
        
        # Render Remediation Blueprint
        self.remediation_text.insert(tk.END, "RECOMMENDED RECOVERY PATHWAY:\n", "SUBHEAD")
        
        # Extract code elements from textual strings to style blocks properly
        rem_content = vuln['remediation']
        if "```" in rem_content:
            parts = rem_content.split("```")
            for idx, part in enumerate(parts):
                if idx % 2 == 1: # Represents content inside text code-block delimiters
                    self.remediation_text.insert(tk.END, part.strip() + "\n", "CODE")
                else:
                    self.remediation_text.insert(tk.END, part)
        else:
            self.remediation_text.insert(tk.END, rem_content)
            
        self.remediation_text.insert(tk.END, "\n")
        self.remediation_text.config(state="disabled")

    # ==========================================
    # DATA EXPORT MANAGER SUITE (CSV & PDF)
    # ==========================================
    def export_results_to_csv(self):
        if not self.current_scan_findings:
            return
            
        target_file = filedialog.asksaveasfilename(
            defaultextension=".csv", 
            filetypes=[("CSV Spreadsheets", "*.csv")],
            initialfile=f"shieldscan_report_{datetime.now().strftime('%Y%m%d')}.csv"
        )
        if not target_file:
            return

        try:
            with open(target_file, mode="w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Threat Title", "Risk Severity Level", "Description Summary", "Plain English Remediation Plan"])
                for v in self.current_scan_findings:
                    writer.writerow([v["title"], v["severity"], v["description"], v["remediation"]])
            messagebox.showinfo("Export Successful", f"Scan report spreadsheet safely compiled at:\n{target_file}")
        except Exception as e:
            messagebox.showerror("Export Failure", f"Failed to construct output data tracking matrix: {e}")

    def export_results_to_pdf(self):
        if not self.current_scan_findings:
            return
            
        target_file = filedialog.asksaveasfilename(
            defaultextension=".pdf", 
            filetypes=[("PDF Documents", "*.pdf")],
            initialfile=f"shieldscan_report_{datetime.now().strftime('%Y%m%d')}.pdf"
        )
        if not target_file:
            return

        target_url = self.url_entry.get().strip()

        try:
            PDFReportGenerator.create_report(target_file, target_url, self.current_scan_findings)
            messagebox.showinfo("Export Successful", f"Professional PDF summary summary sheet compiled at:\n{target_file}")
        except ImportError:
            messagebox.showerror("Module Error", "The 'reportlab' dependency is missing.\n\nPlease install it by running:\npip install reportlab")
        except Exception as e:
            messagebox.showerror("Export Failure", f"Failed to generate structured PDF file asset: {e}")

    # ==========================================
    # LOCAL HISTORY LOG DISPLAY DATAHANDLERS
    # ==========================================
    def refresh_scan_history_ui(self):
        # Flush existing database view listings
        for row in self.history_tree.get_children():
            self.history_tree.delete(row)
            
        # Repopulate from the local database store records matrix
        for entry in self.db.get_history():
            self.history_tree.insert("", tk.END, values=entry)

    def on_history_row_selected(self, event):
        pass # Row selection tracking hook point

    def load_selected_history_data(self):
        selected_item = self.history_tree.selection()
        if not selected_item:
            messagebox.showwarning("Selection Missing", "Please pick a saved scan historical profile entry column row first.")
            return
            
        row_values = self.history_tree.item(selected_item[0], "values")
        scan_id, target_url, scan_date, count = row_values
        
        # Pull detailed issues from historical map structures
        saved_findings = self.db.get_scan_details(scan_id)
        
        self.current_scan_findings = saved_findings
        self.findings_listbox.delete(0, tk.END)
        self.clear_remediation_text_view()
        
        for v in self.current_scan_findings:
            self.findings_listbox.insert(tk.END, f" [{v['severity']}] {v['title']}")
            
        self.url_entry.delete(0, tk.END)
        self.url_entry.insert(0, target_url)
        
        self.export_csv_btn.config(state="normal" if saved_findings else "disabled")
        self.export_pdf_btn.config(state="normal" if saved_findings else "disabled")
        
        self.notebook.select(0) # Swap view back onto main vulnerabilities report interface canvas
        self.update_status_msg(f"Loaded historic scan ID {scan_id} records context ({len(saved_findings)} vulnerabilities).", "#3b82f6")

    def delete_selected_history_row(self):
        selected_item = self.history_tree.selection()
        if not selected_item:
            return
            
        row_values = self.history_tree.item(selected_item[0], "values")
        scan_id = row_values[0]
        
        if messagebox.askyesno("Confirm Deletion", f"Permanently wipe scan execution tracking row ID {scan_id} from database logs?"):
            self.db.delete_scan(scan_id)
            self.refresh_scan_history_ui()
            self.update_status_msg(f"Successfully deleted scan record column profile ID {scan_id} from storage rows.", "#ef4444")

# ==========================================
# SYSTEM RUNTIME ENTRY METHOD INITIALIZATION
# ==========================================
if __name__ == "__main__":
    app = AdvancedVulnerabilityScannerApp()
    app.mainloop()
