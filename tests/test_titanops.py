import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient

# Isolate test state from the real console.
TEMP = tempfile.TemporaryDirectory()
os.environ["TITANOPS_DATA"] = TEMP.name
from app.main import app
from app.policy import evaluate
from app.scanner import demo_report, run_scan

class PolicyTests(unittest.TestCase):
    def test_block_high_and_critical(self):
        r = evaluate(demo_report("demo-blocked"))
        self.assertEqual(r["gate"],"blocked")
        self.assertEqual(r["counts"]["CRITICAL"],1)
        self.assertEqual(r["counts"]["HIGH"],2)

    def test_pass_with_only_lower_severities(self):
        self.assertEqual(evaluate(demo_report("demo-clean"))["gate"],"passed")

    def test_malformed_report_fails_closed(self):
        for report in ({}, {"Results":[]}, {"Results":[{}]}, {"Results":[{"Target":"a","Vulnerabilities":[{}]}]}):
            with self.subTest(report=report), self.assertRaises(ValueError):
                evaluate(report)

    def test_valid_no_vulnerabilities(self):
        self.assertEqual(evaluate({"Results":[{"Target":"ok"}]})["gate"],"passed")

class ScannerTests(unittest.TestCase):
    def test_demo_sbom_contains_fictional_components(self):
        with tempfile.TemporaryDirectory() as d:
            result = run_scan("demo-clean","demo",Path(d),Path(d))
            self.assertEqual(result["components"],3)
            self.assertEqual(json.loads((Path(d)/"sbom.cdx.json").read_text())["bomFormat"],"CycloneDX")

    def test_real_scan_missing_binary_fails_without_fallback(self):
        with tempfile.TemporaryDirectory() as d, patch("app.scanner.shutil.which",return_value=None):
            with self.assertRaisesRegex(RuntimeError,"Trivy executable not installed"):
                run_scan("alpine:3.21","real",Path(d),Path(d))
            self.assertFalse((Path(d)/"trivy.json").exists())

    def test_real_subprocess_wiring_with_mock(self):
        with tempfile.TemporaryDirectory() as d, patch("app.scanner.shutil.which",return_value="/usr/bin/trivy"):
            jobdir=Path(d)/"job";jobdir.mkdir()
            called=[]
            def fake(command,**kwargs):
                called.append(command)
                output=Path(command[command.index("--output")+1])
                if command[1]=="image":
                    output.write_text(json.dumps({"Results":[{"Target":"image"}]}))
                else:
                    output.write_text(json.dumps({"bomFormat":"CycloneDX","components":[]}))
                class Completed:
                    returncode=0; stderr=""; stdout=""
                return Completed()
            with patch("app.scanner.subprocess.run",side_effect=fake):
                result=run_scan("alpine:3.21","real",jobdir,Path(d))
            self.assertEqual(result["gate"],"passed")
            self.assertIn("--image-src",called[0])
            self.assertEqual(called[1][1],"convert")
            self.assertNotIn("shell",called[0])

class ApiTests(unittest.TestCase):
    def setUp(self):
        self.client=TestClient(app)

    def get_job(self,target,mode="demo"):
        response=self.client.post("/api/scans",json={"mode":mode,"target":target})
        self.assertEqual(response.status_code,202,response.text)
        jobid=response.json()["id"]
        for _ in range(100):
            j=self.client.get("/api/scans/"+jobid).json()
            if j["status"] in ("complete","error"):
                return j
            time.sleep(.03)
        self.fail("Scan did not finish")

    def test_blocked_demo_and_download(self):
        j=self.get_job("demo-blocked")
        self.assertEqual(j["mode"],"demo")
        self.assertEqual(j["gate"],"blocked")
        self.assertEqual(self.client.post("/api/deploy/"+j["id"]).status_code,409)
        r=self.client.get("/api/scans/"+j["id"]+"/artifacts/sbom")
        self.assertEqual(r.status_code,200)
        self.assertIn("demo-",r.headers["content-disposition"])
        self.assertEqual(r.json()["bomFormat"],"CycloneDX")

    def test_passing_demo_promotion_explicitly_simulated(self):
        j=self.get_job("demo-clean")
        self.assertEqual(j["gate"],"passed")
        self.assertEqual(self.client.post("/api/deploy/"+j["id"]).json()["status"],"simulated")

    def test_allowlist_and_health(self):
        self.assertEqual(self.client.get("/healthz").json()["status"],"ok")
        self.assertEqual(self.client.post("/api/scans",json={"mode":"real","target":"--malicious-option"}).status_code,400)
        self.assertEqual(self.client.post("/api/scans",json={"mode":"demo","target":"alpine:3.21"}).status_code,400)

    def test_incident_and_metrics(self):
        self.client.post("/api/incidents/reset")
        self.assertEqual(self.client.post("/api/incidents/inject").json()["replicas"],1)
        self.assertIn("titanops_demo_replicas 1",self.client.get("/metrics").text)
        self.assertEqual(self.client.post("/api/incidents/recover").json()["replicas"],3)
        self.assertIn("titanops_demo_service_up 1",self.client.get("/metrics").text)

    def test_static_console(self):
        self.assertIn("Command center",self.client.get("/").text)
        self.assertEqual(self.client.get("/static/app.js").status_code,200)

if __name__=="__main__":
    unittest.main()
