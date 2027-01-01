"""Local portfolio console. Not an authenticated multi-tenant service."""
import json
import os
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
import shutil

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.policy import SEVERITIES
from app.scanner import run_scan, write_json

ROOT = Path(__file__).resolve().parents[1]
DATA = Path(os.environ.get("TITANOPS_DATA", ROOT / ".titanops")).resolve()
DATA.mkdir(parents=True, exist_ok=True)
LOCK = threading.RLock()
JOBS = {}
EVENTS = []
SERVICE = {"state":"healthy","replicas":3,"desired":3,"latency_ms":42,"error_rate":0.002}
TARGETS = ["project-files"] + [x.strip() for x in os.environ.get("TITANOPS_IMAGES", "alpine:3.21,python:3.12-slim").split(",") if x.strip() and not x.strip().startswith("-")]
DEMO_TARGETS = ["demo-blocked", "demo-clean"]
STATIC = ROOT / "app" / "static"
app = FastAPI(title="TitanOps", version="1.0.0")

def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")

def persist(job):
    write_json(DATA / job["id"] / "job.json", job)

def event(message, level="info"):
    EVENTS.insert(0, {"time":now(),"message":message,"level":level})
    del EVENTS[40:]

def load():
    for path in DATA.glob("*/job.json"):
        try:
            job = json.loads(path.read_text())
            if job["id"] != path.parent.name or not all(k in job for k in ("status","mode","target","created","gate","counts","findings")):
                continue
            if job["status"] in ("queued", "running"):
                job.update(status="error",gate="error",error="Interrupted by app restart",finished=now())
                persist(job)
            JOBS[job["id"]] = job
        except (OSError, ValueError, KeyError, TypeError):
            continue
load()
event("Console ready. Real scans and fictional demos are kept separate.")

class ScanInput(BaseModel):
    mode: Literal["real","demo"]
    target: str

def worker(job_id):
    with LOCK:
        job = JOBS[job_id]
        job.update(status="running", started=now())
        persist(job)
        event(f"{job['mode'].upper()} scan started · {job['target']}")
    try:
        result = run_scan(job["target"], job["mode"], DATA / job_id, ROOT)
        with LOCK:
            job.update(**result, status="complete", finished=now())
            event(f"{job['mode'].upper()} security gate {job['gate']} · {job['target']}", "warning" if job["gate"]=="blocked" else "success")
            persist(job)
    except Exception as exc:
        with LOCK:
            job.update(status="error",gate="error",finished=now(),error=str(exc)[-1800:])
            event(f"{job['mode'].upper()} scan failed · {job['target']}", "warning")
            persist(job)

@app.get("/")
def home():
    return FileResponse(STATIC / "index.html")

@app.get("/healthz")
def health():
    return {"status":"ok"}

@app.get("/api/state")
def state():
    with LOCK:
        jobs = sorted(JOBS.values(), key=lambda j: (j["created"], j["id"]), reverse=True)
        return {"jobs":[{k:v for k,v in j.items() if k!="findings"} for j in jobs],
                "events":list(EVENTS), "service":dict(SERVICE),
                "targets":TARGETS, "demo_targets":DEMO_TARGETS,
                "trivy_available":bool(shutil.which(os.environ.get("TRIVY_BIN","trivy")))}

@app.post("/api/scans", status_code=202)
def create_scan(body: ScanInput, request: Request):
    if body.target not in (TARGETS if body.mode=="real" else DEMO_TARGETS):
        raise HTTPException(400, "Target not on the configured allowlist")
    with LOCK:
        if any(j["status"] in ("queued","running") for j in JOBS.values()):
            raise HTTPException(409,"A scan is already in progress")
        job_id = str(uuid.uuid4())
        job = {"id":job_id,"target":body.target,"mode":body.mode,"status":"queued","created":now(),
               "gate":"pending","counts":dict.fromkeys(SEVERITIES,0),"findings":[],"components":0}
        (DATA / job_id).mkdir()
        JOBS[job_id]=job
        persist(job)
        threading.Thread(target=worker, args=(job_id,), daemon=True).start()
        return {"id":job_id}

@app.get("/api/scans/{job_id}")
def scan(job_id: str):
    with LOCK:
        if job_id not in JOBS:
            raise HTTPException(404,"Scan not found")
        return dict(JOBS[job_id])

@app.get("/api/scans/{job_id}/artifacts/{kind}")
def download(job_id: str, kind: Literal["report","sbom"]):
    with LOCK:
        job = JOBS.get(job_id)
        if not job or job["status"]!="complete":
            raise HTTPException(404,"Completed scan artifact not available")
        filename = "trivy.json" if kind=="report" else "sbom.cdx.json"
        path = DATA / job_id / filename
        if not path.is_file():
            raise HTTPException(404,"Artifact not found")
        return FileResponse(path, media_type="application/json", filename=f"{job['mode']}-{job_id[:8]}-{filename}")

@app.post("/api/incidents/{action}")
def incident(action: Literal["inject","recover","reset"]):
    with LOCK:
        if action=="inject":
            if SERVICE["state"]=="degraded":
                raise HTTPException(409, "Incident already active")
            SERVICE.update(state="degraded", replicas=1, latency_ms=640, error_rate=0.23)
            event("SIMULATION · Replica failure and latency spike injected", "warning")
        else:
            SERVICE.update(state="healthy", replicas=3, latency_ms=42, error_rate=0.002)
            event("SIMULATION · Desired replica count restored; service healthy", "success")
        return dict(SERVICE)

@app.post("/api/deploy/{job_id}")
def deploy(job_id: str):
    with LOCK:
        job = JOBS.get(job_id)
        if not job:
            raise HTTPException(404,"Scan not found")
        if job["status"]!="complete" or job["gate"]!="passed":
            raise HTTPException(409,"Deployment simulation blocked: a passed security gate is required")
        event(f"SIMULATION · Promotion permitted for {job['target']} ({job['mode']} evidence)", "success")
        return {"status":"simulated","message":"Promotion simulation succeeded. No cluster was changed."}

@app.get("/metrics", response_class=PlainTextResponse)
def metrics():
    with LOCK:
        lines = [
            "# HELP titanops_scans Scan jobs stored by mode and status.",
            "# TYPE titanops_scans gauge"
        ]
        for mode in ("real","demo"):
            for status in ("queued","running","complete","error"):
                count = sum(j["mode"]==mode and j["status"]==status for j in JOBS.values())
                lines.append(f'titanops_scans{{mode="{mode}",status="{status}"}} {count}')
        lines += ["# HELP titanops_gate_results Completed scans by security gate outcome.","# TYPE titanops_gate_results gauge"]
        for mode in ("real","demo"):
            for gate in ("passed","blocked"):
                count = sum(j["mode"]==mode and j["gate"]==gate for j in JOBS.values())
                lines.append(f'titanops_gate_results{{mode="{mode}",gate="{gate}"}} {count}')
        for name, value in {
            "service_up": int(SERVICE["state"]=="healthy"), "replicas":SERVICE["replicas"],
            "desired_replicas":SERVICE["desired"], "latency_ms":SERVICE["latency_ms"], "error_rate":SERVICE["error_rate"]
        }.items():
            lines += [f"# HELP titanops_demo_{name} Synthetic incident simulation metric; not live infrastructure.",
                      f"# TYPE titanops_demo_{name} gauge",f"titanops_demo_{name} {value}"]
        return "\n".join(lines)+"\n"

app.mount("/static", StaticFiles(directory=STATIC), name="static")
