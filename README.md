# Docker Security Audit

A beginner-friendly, **locally hosted Flask web application** that scans Docker container images with [Trivy](https://trivy.dev/) and presents vulnerability findings in a responsive dashboard.

> **Portfolio note:** Developed with AI-assisted coding (Codex). Project concept, research, testing, and understanding of the workflow were contributed by the project owner. This is a learning project, not a production security service.

## Features

- Enter a Docker image reference such as `nginx:latest` or `python:3.12-slim`.
- Run a Trivy image scan from the Flask backend.
- Display CVE identifiers, severity, affected packages, installed/fixed versions, descriptions, and source links where available.
- Summarize severity counts and show a **custom** risk score and risk category.
- Save scan reports locally in `scans/` for viewing results.
- Responsive HTML/CSS interface with scan progress feedback.

## Architecture

```text
Browser (HTML/CSS/JS)
    | POST /scan (image name)
    v
Flask (app.py) -- subprocess --> Trivy CLI -- scans image --> JSON output
    | parse vulnerabilities + calculate custom risk score
    | save result to scans/<random-id>.json
    v
Browser GET /result/<scan-id> --> Results dashboard
```

## Requirements

- Python 3 and pip
- [Trivy](https://trivy.dev/latest/getting-started/installation/) installed and available in your terminal's `PATH`
- Network access as needed for image downloads and vulnerability database updates
- Docker may be useful for local images, but Trivy can also scan supported remote image references without Docker in some configurations.

## Run locally (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
trivy --version
python app.py
```

Open **http://127.0.0.1:5000** in your browser. On macOS/Linux, activate the environment with `source .venv/bin/activate` instead.

## Example workflow

1. Open the Scan page and enter `nginx:latest`.
2. Flask validates the input and executes `trivy image nginx:latest --format json --quiet`.
3. Trivy outputs JSON. Flask extracts vulnerability details and computes a summary.
4. The result page displays the findings. Scan output is saved **only on your machine**.

Results change over time as image versions and vulnerability databases change.

## Risk score (project-specific)

The application assigns weights **Critical = 10, High = 7, Medium = 4, Low = 1, Unknown = 1**, sums weighted vulnerability counts, and caps the score at **100**. Categories are assigned based on severity presence and score thresholds. This is an **educational heuristic**, **not** a CVSS score, an official Trivy risk rating, or a validated measure of exploitability. Many findings can saturate the score at 100.

## Repository structure

```text
docker-security-audit/
├── app.py                 # Flask routes, scan execution and results parsing
├── requirements.txt       # Flask dependency
├── templates/             # HTML pages
├── static/css/            # Styles
├── static/js/             # Frontend behavior
├── scans/.gitkeep         # Placeholder; generated scan JSON is ignored
├── .gitignore
└── README.md
```

## Safety and limitations

- **Run locally only.** This project is not hardened for deployment as a public scanning service.
- Image references are validated and the Trivy command is executed without a shell, but scanning arbitrary user-supplied images can still consume substantial network, disk, and CPU resources.
- Flask debug mode is disabled. There is no authentication, rate limiting, scan queue, or multi-user isolation.
- Scan reports may contain sensitive metadata. The `.gitignore` excludes generated JSON files and virtual environments from Git commits.
- Scans have a 10-minute subprocess timeout; Trivy must be installed separately from the Python dependencies.
- A successful scan is **not** proof that an image is free from all security risks.

## Future improvements

- Add automated tests and better error handling.
- Add severity filtering, report export, and CVSS-based sorting.
- Add secure job queue, authentication, resource limits and retention controls before considering a hosted version.

## Screenshots

Add genuine screenshots of the Home, Scan and Results pages after verifying they do not expose sensitive data. Screenshots are not included yet.

## Application Screenshots

### Home Page
![Docker Security Audit Home Page](Home%20Page.png)

### Scan Page
![Docker Image Scanner](Scan%20Page.png)

### Vulnerability Report
![Docker Security Audit Results](Result%20Page.png)
