#!/usr/bin/env bash
# Run a REAL scan on an image accessible to the locally installed Trivy CLI.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# != 1 || "$1" == -* ]]; then echo "Usage: $0 IMAGE_REFERENCE" >&2; exit 2; fi
command -v trivy >/dev/null || { echo "Install Trivy first" >&2; exit 2; }
mkdir -p artifacts
rm -f artifacts/trivy.json artifacts/sbom.cdx.json
trivy image --scanners vuln --list-all-pkgs --format json -o artifacts/trivy.json "$1"
trivy convert --format cyclonedx -o artifacts/sbom.cdx.json artifacts/trivy.json
python3 -m app.policy artifacts/trivy.json
