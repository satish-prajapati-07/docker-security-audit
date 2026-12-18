import json
import re
import subprocess
import uuid
from datetime import datetime
from pathlib import Path

from flask import Flask, redirect, render_template, request, url_for


app = Flask(__name__)

BASE_DIR = Path(__file__).resolve().parent
SCAN_DIR = BASE_DIR / "scans"
SCAN_DIR.mkdir(exist_ok=True)

ALLOWED_IMAGE_PATTERN = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,254}$")

SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 1,
    "UNKNOWN": 1,
}


def validate_image_name(image_name):
    """Keep the command input simple and reject spaces or shell characters."""
    image_name = image_name.strip()

    if not image_name:
        return False, "Please enter a Docker image name."

    if not ALLOWED_IMAGE_PATTERN.match(image_name):
        return (
            False,
            "Image names can use letters, numbers, dots, dashes, underscores, slashes, colons, and @ only.",
        )

    return True, image_name


def run_trivy_scan(image_name):
    command = ["trivy", "image", image_name, "--format", "json", "--quiet"]

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
    except FileNotFoundError:
        return None, "Trivy is not installed or is not available in your PATH."
    except subprocess.TimeoutExpired:
        return None, "The scan took too long and timed out. Try a smaller image first."

    if completed.returncode != 0 and not completed.stdout:
        error_text = completed.stderr.strip() or "Trivy could not scan this image."
        return None, error_text

    try:
        return json.loads(completed.stdout), None
    except json.JSONDecodeError:
        error_text = completed.stderr.strip() or "Trivy returned output that was not valid JSON."
        return None, error_text


def parse_vulnerabilities(scan_data):
    vulnerabilities = []
    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0,
    }

    for result in scan_data.get("Results", []):
        target = result.get("Target", "Unknown target")
        result_type = result.get("Type", "Unknown type")

        for item in result.get("Vulnerabilities") or []:
            severity = item.get("Severity", "UNKNOWN").upper()
            if severity not in severity_counts:
                severity = "UNKNOWN"

            severity_counts[severity] += 1
            vulnerabilities.append(
                {
                    "cve_id": item.get("VulnerabilityID", "N/A"),
                    "severity": severity,
                    "package_name": item.get("PkgName", "N/A"),
                    "installed_version": item.get("InstalledVersion", "N/A"),
                    "fixed_version": item.get("FixedVersion") or "Not available",
                    "description": item.get("Description")
                    or item.get("Title")
                    or "No description provided.",
                    "target": target,
                    "type": result_type,
                    "primary_url": item.get("PrimaryURL"),
                }
            )

    vulnerabilities.sort(
        key=lambda vuln: SEVERITY_WEIGHTS.get(vuln["severity"], 0),
        reverse=True,
    )

    risk_score = calculate_risk_score(severity_counts)
    risk_category = calculate_risk_category(severity_counts, risk_score)

    return {
        "vulnerabilities": vulnerabilities,
        "severity_counts": severity_counts,
        "total_vulnerabilities": len(vulnerabilities),
        "risk_score": risk_score,
        "risk_category": risk_category,
    }


def calculate_risk_score(severity_counts):
    raw_score = sum(
        severity_counts[severity] * weight
        for severity, weight in SEVERITY_WEIGHTS.items()
    )
    return min(raw_score, 100)


def calculate_risk_category(severity_counts, risk_score):
    if severity_counts["CRITICAL"] > 0 or risk_score >= 70:
        return "Critical"
    if severity_counts["HIGH"] > 0 or risk_score >= 40:
        return "High"
    if severity_counts["MEDIUM"] > 0 or risk_score >= 15:
        return "Medium"
    return "Low"


def save_scan(image_name, scan_data, parsed_data):
    scan_id = uuid.uuid4().hex
    file_path = SCAN_DIR / f"{scan_id}.json"
    payload = {
        "scan_id": scan_id,
        "image_name": image_name,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "raw": scan_data,
        "parsed": parsed_data,
    }

    file_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return scan_id


def load_scan(scan_id):
    if not re.fullmatch(r"[0-9a-f]{32}", scan_id):
        return None

    file_path = SCAN_DIR / f"{scan_id}.json"
    if not file_path.exists():
        return None

    return json.loads(file_path.read_text(encoding="utf-8"))


@app.template_filter("severity_class")
def severity_class(severity):
    return {
        "CRITICAL": "severity-critical",
        "HIGH": "severity-high",
        "MEDIUM": "severity-medium",
        "LOW": "severity-low",
        "UNKNOWN": "severity-unknown",
    }.get(severity.upper(), "severity-unknown")


@app.route("/")
def home():
    return render_template("home.html")


@app.route("/scan", methods=["GET", "POST"])
def scan():
    if request.method == "POST":
        is_valid, result = validate_image_name(request.form.get("image_name", ""))

        if not is_valid:
            return render_template("scan.html", error=result, image_name=request.form.get("image_name", ""))

        image_name = result
        scan_data, error = run_trivy_scan(image_name)

        if error:
            return render_template("scan.html", error=error, image_name=image_name)

        parsed_data = parse_vulnerabilities(scan_data)
        scan_id = save_scan(image_name, scan_data, parsed_data)
        return redirect(url_for("result", scan_id=scan_id))

    return render_template("scan.html")


@app.route("/result/<scan_id>")
def result(scan_id):
    scan_record = load_scan(scan_id)

    if scan_record is None:
        return render_template(
            "result.html",
            error="Scan result not found. Please run a new scan.",
            scan=None,
        )

    return render_template("result.html", scan=scan_record, error=None)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
