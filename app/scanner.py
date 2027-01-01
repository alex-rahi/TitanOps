"""Trivy subprocess wrapper. Never substitutes demo data for a failed scan."""
import json
import os
import shutil
import subprocess
from pathlib import Path

from app.policy import evaluate

def demo_report(profile):
    # Deliberately fictional IDs and packages. This is not CVE intelligence.
    examples = [
        ("DEMO-0001","sample-web","1.0","1.1","CRITICAL","Fictional remote execution finding"),
        ("DEMO-0002","sample-parser","2.1","2.2","HIGH","Fictional input validation finding"),
        ("DEMO-0003","sample-crypto","3.0","3.1","HIGH","Fictional dependency finding"),
        ("DEMO-0004","sample-http","1.3","1.4","MEDIUM","Fictional request handling finding"),
        ("DEMO-0005","sample-util","4.2","4.3","MEDIUM","Fictional library finding"),
        ("DEMO-0006","sample-logging","2.0","2.1","LOW","Fictional logging issue"),
    ]
    if profile == "demo-clean":
        examples = examples[3:]
    return {"SchemaVersion":2,"ArtifactName":profile,"ArtifactType":"demo","Results":[{"Target":"fictional example only","Class":"lang-pkgs","Type":"demo","Vulnerabilities":[{"VulnerabilityID":v[0],"PkgName":v[1],"InstalledVersion":v[2],"FixedVersion":v[3],"Severity":v[4],"Title":v[5]} for v in examples]}]}

def write_json(path, obj):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2), encoding="utf-8")
    tmp.replace(path)

def run_scan(target, mode, job_dir, project_root):
    report_path = job_dir / "trivy.json"
    sbom_path = job_dir / "sbom.cdx.json"
    if mode == "demo":
        report = demo_report(target)
        write_json(report_path, report)
        write_json(sbom_path, {
            "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": "TitanOps fictional demo", "version": "0"}},
            "components": [{"type":"library","name":v["PkgName"],"version":v["InstalledVersion"]} for v in report["Results"][0]["Vulnerabilities"]]
        })
    else:
        binary = shutil.which(os.environ.get("TRIVY_BIN", "trivy"))
        if not binary:
            raise RuntimeError("Trivy executable not installed. Install Trivy or use Docker Compose; demo mode is separate.")
        scan_type, scanner_target = ("fs", str(project_root)) if target == "project-files" else ("image", target)
        base = [binary, scan_type, "--timeout", "8m", "--scanners", "vuln", "--list-all-pkgs"]
        if scan_type == "image":
            base += ["--image-src", "remote"]
        else:
            base += ["--skip-dirs", str(job_dir.parent), "--skip-dirs", str(project_root / ".venv"), "--skip-dirs", str(project_root / ".git")]
        command = base + ["--format", "json", "--output", str(report_path), scanner_target]
        env = os.environ.copy()
        env["TRIVY_CACHE_DIR"] = str(job_dir.parent / "trivy-cache")
        env["TRIVY_DISABLE_VEX_NOTICE"] = "true"
        def execute(args):
            result = subprocess.run(args, capture_output=True, text=True, timeout=540, env=env, cwd=project_root)
            if result.returncode:
                msg = (result.stderr or result.stdout or "no diagnostics")[-1600:]
                raise RuntimeError(f"Trivy exited with code {result.returncode}: {msg}")
        execute(command)
        report = json.loads(report_path.read_text())
        # Convert the same scan snapshot into the SBOM.
        execute([binary, "convert", "--format", "cyclonedx", "--output", str(sbom_path), str(report_path)])
    result = evaluate(report)
    sbom = json.loads(sbom_path.read_text())
    if sbom.get("bomFormat") != "CycloneDX":
        raise ValueError("SBOM is not CycloneDX")
    result["components"] = len(sbom.get("components", []))
    return result
