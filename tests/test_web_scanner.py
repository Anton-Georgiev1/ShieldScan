import unittest
import tempfile
import os
import sys

# Ensure project root is on sys.path so tests can be run directly
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from web_scanner.db import DatabaseManager
from shield_scan import WebScannerApp
from web_scanner.vulns import VULN_KNOWLEDGE_BASE


class TestScannerCore(unittest.TestCase):
    def test_discover_and_evaluate_html_forms_detects_csrf_missing(self):
        app = WebScannerApp()
        app.withdraw()
        html = '<form action="/submit" method="post"><input type="text" name="username"/></form>'
        forms = app.discover_and_evaluate_html_forms(html)
        self.assertTrue(any(f['action'] == '/submit' for f in forms))
        titles = [v['title'] for v in app.current_scan_findings]
        self.assertIn(VULN_KNOWLEDGE_BASE['CSRF_MISSING']['title'], titles)
        app.destroy()

    def test_run_passive_header_analysis_suite_registers_headers(self):
        app = WebScannerApp()
        app.withdraw()
        headers = {}
        app.run_passive_header_analysis_suite(headers)
        titles = [v['title'] for v in app.current_scan_findings]
        # Passive header analysis should flag CSP, XCONTENT and CLICKJACK when missing
        self.assertIn(VULN_KNOWLEDGE_BASE['CSP']['title'], titles)
        self.assertIn(VULN_KNOWLEDGE_BASE['XCONTENT']['title'], titles)
        self.assertIn(VULN_KNOWLEDGE_BASE['CLICKJACK']['title'], titles)
        app.destroy()

    def test_database_save_and_get_history(self):
        tmp = tempfile.NamedTemporaryFile(delete=False)
        tmp.close()
        db = DatabaseManager(db_name=tmp.name)
        scan_id = db.save_scan('http://example.com', [{'title': 't', 'severity': 'LOW', 'description': 'd', 'remediation': 'r'}])
        history = db.get_history()
        self.assertTrue(len(history) >= 1)
        details = db.get_scan_details(scan_id)
        self.assertTrue(len(details) >= 1)
        os.unlink(tmp.name)

    def test_delete_all_scans_removes_history(self):
        tmp = tempfile.NamedTemporaryFile(delete=False)
        tmp.close()
        db = DatabaseManager(db_name=tmp.name)
        # add two scans
        db.save_scan('http://example.com', [{'title': 't1', 'severity': 'LOW', 'description': 'd', 'remediation': 'r'}])
        db.save_scan('http://example.org', [{'title': 't2', 'severity': 'HIGH', 'description': 'd2', 'remediation': 'r2'}])

        history = db.get_history()
        self.assertTrue(len(history) >= 2)

        # delete all and verify
        db.delete_all_scans()
        history_after = db.get_history()
        self.assertEqual(len(history_after), 0)
        # details should be empty for any previous id
        # create a dummy id check
        details_after = db.get_scan_details(1)
        self.assertEqual(len(details_after), 0)
        os.unlink(tmp.name)


if __name__ == '__main__':
    unittest.main()
