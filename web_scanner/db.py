import sqlite3
from datetime import datetime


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

    def delete_all_scans(self):
        try:
            conn = sqlite3.connect(self.db_name)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM vulnerabilities")
            cursor.execute("DELETE FROM scans")
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Error deleting all scan entries: {e}")
