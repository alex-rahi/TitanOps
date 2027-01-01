"""Shared fail-closed HIGH/CRITICAL vulnerability policy for API and CI."""
import json
import sys
from pathlib import Path

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")

def evaluate(report):
    if not isinstance(report, dict) or not isinstance(report.get("Results"), list) or not report["Results"]:
        raise ValueError("Trivy report has no usable Results array")
    counts = dict.fromkeys(SEVERITIES, 0)
    findings = []
    for result in report["Results"]:
        if not isinstance(result, dict) or not isinstance(result.get("Target"), str):
            raise ValueError("Invalid Trivy result")
        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list):
            raise ValueError("Invalid Vulnerabilities array")
        for v in vulnerabilities:
            if not isinstance(v, dict) or not v.get("VulnerabilityID") or not v.get("Severity"):
                raise ValueError("Invalid vulnerability finding")
            severity = str(v["Severity"]).upper()
            if severity not in counts:
                severity = "UNKNOWN"
            counts[severity] += 1
            findings.append({
                "id": str(v["VulnerabilityID"]), "package": str(v.get("PkgName", "—")),
                "installed": str(v.get("InstalledVersion", "—")),
                "fixed": str(v.get("FixedVersion") or "Not available"),
                "severity": severity, "title": str(v.get("Title") or v["VulnerabilityID"]),
                "target": result["Target"],
                "url": str(v.get("PrimaryURL") or "")
            })
    findings.sort(key=lambda f: SEVERITIES.index(f["severity"]))
    return {"gate": "blocked" if counts["HIGH"] + counts["CRITICAL"] else "passed", "counts": counts, "findings": findings}

def main():
    try:
        result = evaluate(json.loads(Path(sys.argv[1]).read_text()))
    except (OSError, ValueError, IndexError, TypeError) as e:
        print(f"ERROR: security gate closed: {e}", file=sys.stderr)
        return 2
    print(json.dumps({"gate": result["gate"], "counts": result["counts"]}, indent=2))
    return 1 if result["gate"] == "blocked" else 0

if __name__ == "__main__":
    sys.exit(main())
