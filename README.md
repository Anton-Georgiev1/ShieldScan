# ShieldScan

ShieldScan is a lightweight, desktop web vulnerability scanner built with Python and Tkinter. It provides a friendly interface for auditing a target website, detecting common misconfigurations and weaknesses, and delivering plain-English remediation guidance.

## What ShieldScan Does

ShieldScan is designed to help security-minded developers and testers quickly identify common web application exposures, including:

- Header-based security misconfigurations (CSP, X-Frame-Options, X-Content-Type-Options)
- Insecure cookie settings (`Secure`, `HttpOnly`)
- Server information disclosure via banner headers
- Missing CSRF protections on form submissions
- Reflected XSS exposure from query parameter echoes
- SQL injection error indicators from query fuzzing
- Directory listing leaks on common asset folders

The app stores historical scan results locally and supports exporting findings to CSV or a professional PDF report.

## Key Features

- Attractive dark-themed GUI powered by `customtkinter`
- Multi-step audit pipeline with passive header checks, form analysis, fuzzing simulation, and directory checks
- Detailed remediation guidance for each detected vulnerability
- Local SQLite history database for saved scan records
- CSV and PDF export support for sharing findings
- Easy to run on supported Python environments

## Getting Started

### Prerequisites

- Python 3.10+ recommended
- The project uses the following packages:
  - `customtkinter`
  - `reportlab`

Install dependencies with:

```bash
pip install -r requirements.txt
```

### Running ShieldScan

From the project root, launch the application with:

```bash
python shield_scan.py
```

Enter a target URL and press **Launch Audit Scan** to start. Use the built-in controls to stop the scan, review findings, and export reports.

## Project Structure

- `shield_scan.py` — main GUI application and scan engine
- `web_scanner/db.py` — local SQLite storage for scan history
- `web_scanner/report.py` — PDF export generator
- `web_scanner/vulns.py` — vulnerability knowledge base and remediation content
- `tests/test_web_scanner.py` — unit tests for scanning and persistence functionality
- `requirements.txt` — Python dependency list

## Usage Notes

- The application keeps scan history in `scanner_history.db` by default.
- Historical results can be reloaded, deleted individually, or wiped in bulk.
- PDF generation requires `reportlab`; if missing, the app shows an error prompt.
- The scanner is intended for safe target testing and should only be used against systems you are authorized to assess.

## Running Tests

Run the unit tests with:

```bash
python -m unittest discover tests
```

## Why ShieldScan?

ShieldScan is built to bridge the gap between code-level security checks and clear, actionable guidance. It is especially helpful for developers who want a quick vulnerability snapshot without needing a complex CLI or web-based scanner.

## License

This repository is provided as-is for educational and testing use. Use responsibly and only scan systems you own or have permission to test.
