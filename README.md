# TitanOps — DevSecOps & SRE Portfolio POC

TitanOps is a local security engineering console backed by FastAPI and Trivy. It demonstrates a scan-to-release decision path, a GitHub Actions build/test/scan/publish workflow, GitOps deployment configuration, and a clearly labeled SRE simulation.

## Quick start

### Option A — local Python (no Docker or cloud needed)

Python 3.10+ is required (CI targets Python 3.12).

```bash
cd TitanOps
python3 -m venv .venv
source .venv/bin/activate                  # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
```

Open **http://127.0.0.1:8000**. The two fictional demo profiles work without Trivy or a registry. Install the official Trivy CLI separately for real scans.

### Option B — Docker Compose (full local stack)

Docker with Compose v2 is required; building/pulling needs network access. The application image includes the Trivy binary. It scans remote registry images without mounting the Docker socket.

```bash
docker compose up --build -d
docker compose ps
```

| Service | Local URL |
| --- | --- |
| TitanOps console | http://localhost:8000 |
| FastAPI API docs | http://localhost:8000/docs |
| Prometheus | http://localhost:9090 |
| Grafana | http://localhost:3000 |

Grafana's local-only default credentials are `admin` / `titanops-local`. Set `GRAFANA_ADMIN_PASSWORD` before starting the stack to change the initial password; existing Grafana volumes retain the previous password. All Compose host ports bind to loopback. Stop with `docker compose down`. Do not add `-v` unless you intend to delete saved scan evidence and metrics.

## Architecture

```mermaid
flowchart LR
  Browser -->|HTTP| API[FastAPI console]
  API --> Worker[Single background scan worker]
  Worker --> Trivy[Trivy CLI]
  Trivy --> Registry[Image registry / local project files]
  Worker --> Evidence[JSON + CycloneDX artifacts]
  Worker --> Policy[HIGH / CRITICAL policy]
  Policy --> Console[Gate and promotion simulation]
  Prometheus -->|Scrape /metrics| API
  Grafana --> Prometheus
  GH[GitHub Actions] --> Build[Build and test image]
  Build --> Scan[Trivy image scan + SBOM]
  Scan --> Gate[Fail-closed policy]
  Gate -->|Pass on main| GHCR[Container registry]
  GHCR --> Review[Reviewed digest promotion]
  Review --> Argo[Argo CD]
  Argo --> K8s[Kubernetes]
```

## Demo walkthrough

1. Open the console. Run **Fictional demo → Blocked release example**. The synthetic scan contains one critical and two high findings, so promotion is blocked.
2. Download JSON and CycloneDX SBOM. Every artifact name includes `demo` and the findings are fictional `DEMO-...` identifiers, not real CVEs.
3. Run **Passing release example**. Medium/low findings do not violate the configured policy. Select that scan and simulate promotion; no cluster changes.
4. Choose **Real Trivy scan**, then an allowlisted image (Alpine or Python) or the project filesystem. This invokes the actual executable. The first scan may download databases and layers, taking several minutes; results depend on the current image/database. An unavailable CLI, registry, scanner failure, malformed report or missing SBOM is displayed as an error, never replaced by demo evidence.
5. Inject a replica failure in the reliability lab. Replica count drops from 3 to 1, latency rises, and error rate spikes. Prometheus collects these **synthetic** signals and Grafana shows changes; inspect Prometheus alerts after 10–15 seconds. Simulate recovery to restore the desired state. This does not actually delete or heal Kubernetes pods.

The policy blocks every discovered HIGH or CRITICAL vulnerability, including those without known fixes. Medium, low and unknown findings are visible but do not block under this specific POC policy. A passed scan is not a guarantee of security.

## Real scan CLI

The scan worker accepts only preconfigured targets, not arbitrary commands. To change images, set `TITANOPS_IMAGES=alpine:3.21,python:3.12-slim` before launching. `TRIVY_BIN` may specify a local Trivy executable. `TITANOPS_DATA` defaults to `.titanops/`, persists metadata and downloads, and should be private. Only one job runs at a time. For a custom authorized target on your machine:

```bash
./scripts/scan-image.sh YOUR_IMAGE_REFERENCE
# Exit 0: pass; 1: policy block; nonzero: error.
```

The CI workflow and API share `app/policy.py`. Trivy emits JSON with package inventory, and `trivy convert` builds the CycloneDX SBOM from that snapshot. The CLI script and CI both fail on scanner errors. Filesystem scanning is vulnerability-only; it is not a complete configuration, secret, license, or supply-chain assessment.

## CI/CD and GitOps

Push this source to **your own GitHub repository** with Actions enabled. `.github/workflows/security.yml` runs unit/API tests, builds the image, creates a real Trivy report and SBOM, then evaluates the same policy. Findings/results are archived when available. Only a passing main-branch job publishes the commit-tagged image to GHCR. PR jobs do not publish. No cloud secrets are needed beyond the repository's GitHub-provided token. GHCR publishing must be enabled for the repository.

The image base/runtime Trivy version is pinned for reproducibility, not certified current or vulnerability-free. Before a real deployment, update base images/dependencies and pin trusted digests/actions to reviewed revisions. If CI finds HIGH/CRITICAL findings, the workflow correctly blocks promotion; remediate and rebuild rather than bypass its gate.

### Kubernetes, actual local cluster deployment

Build the application and load it into an existing **authorized local** cluster. Example using kind:

```bash
docker build -t titanops:local .
kind create cluster --name titanops
kind load docker-image titanops:local --name titanops
kubectl --context kind-titanops apply -k k8s
kubectl --context kind-titanops -n titanops rollout status deployment/titanops
kubectl --context kind-titanops -n titanops port-forward svc/titanops 8000:8000
```

The manifest creates a restricted namespace, non-root pod, resource requests/limits, readiness/liveness probes, and ClusterIP service. Kubernetes can restart or replace a failed application pod; the dashboard's simulated workload replicas remain separate. Kubernetes uses an ephemeral `emptyDir` for scan results that survives a container restart in the same pod but not pod replacement; use a PVC and an appropriately designed job store before any durable deployment. One replica is deliberate: the POC uses in-process scan state.

### Argo CD

Install Argo CD in your authorized cluster following its official setup guide. Edit `argocd/application.example.yaml` to your Git repository URL; replace the Kustomize image with the **digest of your verified GHCR image** (remove `newTag` and use `digest: sha256:...`). Make the package accessible to the cluster or configure an image pull secret; configure Argo CD repo access as needed. Commit the reviewed manifest and apply the Application to the `argocd` namespace. It continuously reconciles desired state with self-healing enabled and pruning disabled. This is a manual reviewed promotion, not an automatically configured cross-account deployment.

### Terraform

`infra/terraform` demonstrates Kubernetes infrastructure policy as code. It manages the TitanOps namespace's resource quota on an existing cluster; Kustomize owns the namespace itself. It does not provision paid AWS infrastructure.

```bash
cd infra/terraform
terraform init
terraform plan -var='kube_context=kind-titanops'
terraform apply -var='kube_context=kind-titanops'
```

Review the plan before applying. Run `terraform destroy -var='kube_context=kind-titanops'` to remove only the managed quota, then remove your local cluster separately if desired. Do not use another cluster context without authorization.

## Tests

```bash
pip install -r requirements.txt httpx==0.28.1
python -m unittest discover -s tests -v
```

Tests cover policy decisions, malformed reports, artifact output, real-scanner command construction (mocked), missing-Trivy failure, API target allowlisting, blocked and allowed simulated promotions, incident metrics and static assets.

## Security and limitations

- Local portfolio POC: no authentication, RBAC, multi-tenancy, production TLS, or durable work queue. Keep it on loopback/port-forward; do not expose to the public Internet.
- Never mount the Docker socket or broad host paths into the console. Real CLI scans require registry/network access and may consume significant disk, memory and CPU.
- Scan data persists locally/Compose; event timeline and incident state are in-memory. Restarted in-flight jobs are marked as errors. No automatic cleanup is performed.
- Prometheus exposes real scan counters separately from fictional reliability gauges. Alerting rules evaluate locally; notification routing/Alertmanager is not configured.
- A dashboard promotion is only a simulation. The actual GitHub/Argo CD flow requires your repository and cluster; no infrastructure is created by opening the console.
- Real Trivy scanning, Docker, Terraform, Kubernetes and Argo CD require the relevant tools and external infrastructure. The included test suite mocks scanner execution; no real scan claim is made without running the CLI and inspecting its artifacts.
- Official references: [Trivy CLI](https://trivy.dev/docs/latest/guide/references/configuration/cli/trivy_image/), [Trivy reporting](https://trivy.dev/docs/latest/guide/configuration/reporting/), [Argo CD](https://argo-cd.readthedocs.io/), [Prometheus](https://prometheus.io/docs/).

## Project layout

| Path | Purpose |
| --- | --- |
| `app/` | FastAPI API, shared security policy, Trivy adapter, dashboard |
| `tests/` | Unit/API tests and mocked scanner boundary |
| `.github/workflows/` | CI/CD build, test, scan, report, security gate, publish |
| `k8s/` | Kustomize deployment, namespace and service |
| `argocd/` | Example GitOps Application |
| `infra/terraform/` | Kubernetes namespace quota |
| `observability/` | Prometheus config/rules and Grafana provisioning |
| `scripts/` | Local launcher and real scan helper |

## Resume bullet (after you run and verify the relevant workflows)

Developed **TitanOps**, a DevSecOps POC integrating Trivy vulnerability scanning, CycloneDX SBOM generation, CI/CD security gates, Kubernetes GitOps deployment configuration, and Prometheus/Grafana observability.
