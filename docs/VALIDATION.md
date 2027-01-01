# Validation record

The generated source was checked in the creation environment:

- 12 Python unit/API tests: passed (system FastAPI / Uvicorn versions, not a fresh install of the pinned requirements).
- Live Uvicorn HTTP smoke: passed; HTML and JavaScript serve, blocked and passing demo scans complete, report/SBOM downloads return JSON, blocked promotion returns HTTP 409, passing promotion is explicitly simulated, and incident/recovery metrics update.
- A real-mode request correctly reported missing Trivy and an error gate, without substituting fictional results.
- JavaScript syntax check (Node): passed.
- YAML and JSON syntax parse: passed.
- A graphical browser smoke test was attempted, but no usable Chromium binary was installed. Visual/mobile rendering has not been verified.
- The environment had no Docker, Trivy, kubectl or Terraform executables. No real vulnerability scan, container build, deployment, Terraform plan/apply, Argo CD reconciliation, Prometheus scrape, Grafana provisioning or remote CI run was performed. Use the README to verify these on your machine and only claim the results you actually observe.
