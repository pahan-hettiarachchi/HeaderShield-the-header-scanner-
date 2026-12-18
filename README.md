# HeaderShield — Web Security Header Analyzer

A local Python tool that sends a single HTTP request to an authorized website (or the included local demo server), inspects six key HTTP security headers without following redirects, displays the findings in a Streamlit dashboard, and exports a CSV report.

> **Disclaimer:** Only scan websites you own or have explicit permission to inspect. This is an educational header checker, not a full vulnerability scanner.

## Features

- **Six Security Header Checks:** Inspects `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
- **Safe Request Handling:** Reads response status and headers only, does not download the page body, and refuses to follow HTTP redirects.
- **Rule-Based Classification:** Labels each header as `Present`, `Missing`, `Review`, or `N/A (HTTP)` (for HSTS on plain HTTP).
- **Interactive Dashboard:** Built with Streamlit, featuring a basic score metric, findings table, authorization confirmation checkbox, and one-click CSV export.
- **Local Test Server:** Includes `demo_server.py` with `/basic`, `/protected`, and `/redirect` endpoints for safe offline testing.
- **Automated Unit Tests:** Includes 5 `unittest` checks covering missing headers, case insensitivity, weak values, invalid URL schemes, and live local server requests.

## Project Structure

```text
HeaderShield/
├── .streamlit/
│   └── config.toml       # Custom Streamlit theme
├── scanner.py            # HTTP request logic, rule engine, scoring, CSV export
├── demo_server.py        # Safe local test server (127.0.0.1:8000)
├── dashboard.py          # Streamlit web interface
├── test_scanner.py       # Automated unit tests
├── requirements.txt      # Python dependencies (streamlit)
├── .gitignore
└── README.md"# HeaderShield-the-header-scanner-" 
