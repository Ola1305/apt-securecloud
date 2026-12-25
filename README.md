# APT SecureCloud — Cross-Domain Security Policy Translation for Hybrid Cloud Environments

**APT SecureCloud** (`v1.1`) is a zero-dependency, client-side web application and compiler-inspired pipeline that translates a unified YAML-based **Policy Specification Language (PSL)** into native enforcement configurations for:

- **Amazon Web Services (AWS) IAM** — Policy Version `2012-10-17` JSON documents
- **Microsoft Azure Policy** — Policy Definition JSON documents (preserving declarative `properties.metadata.compliance` tags for ISO 27001, NIST CSF, NDPR, SOC 2, and PCI DSS)
- **Linux `iptables`** — Firewall rule sets in `iptables-restore(8)` `*filter` format

Five pipeline stages are implemented in the prototype (**Parse**, **Resolve**, **Detect**, **Generate**, **Validate**); Stage 6 (**Deploy & Audit**) is architecturally specified as future work. Version `1.1` adds deterministic cross-layer IAM-versus-`iptables` endpoint conflict detection (`ConflictDetector._detectCrossLayer`) and ISO 8601 UTC timestamp serialisation (`AWSGenerator._toIsoTimestamp`), alongside an upgraded AWS validation harness supporting raw `EvalDecision` logging and simulator-only `--broad-allow-baseline` explicit-deny testing.

---

## Repository Structure

```text
apt-securecloud/
├── index.html                                    # Single-page web application UI
├── style.css                                     # Responsive dark-theme styles
├── engine.js                                     # v1.1 Translation Engine, PAL, ConflictDetector (+ _detectCrossLayer), PolicyValidator
├── app.js                                        # Policy Specification Interface & audit log controller
├── test-scenarios/
│   ├── scenarios.js                              # 33 primary translation scenarios & structural assertions (6 categories)
│   ├── conflict-scenarios.js                     # 9 intra-layer misconfiguration test cases (3 per category)
│   ├── runner.js                                 # Automated Node.js structural/syntactic test harness
│   ├── diagnose.js                               # Diagnostic helper
│   └── results.json                              # Recorded Node.js structural & timing outputs
├── tests/
│   ├── external_validation/
│   │   ├── pol-ext-001a.yaml .. pol-ext-003b.yaml # 3 GCP IAM properties adapted from Gouglidis et al. (2023)
│   │   ├── run_tests.js / run_tests.html         # External validation runners (Node.js / Browser)
│   │   ├── adversarial-negatives.js              # 15 researcher-authored adversarial near-miss negative cases
│   │   └── run_adversarial.html                  # Browser adversarial runner
│   └── cross_layer/
│       ├── cross-layer-tests.js                  # 12 v1.1 cross-layer IAM-vs-iptables test cases (6 Pos, 6 Neg)
│       ├── run_all_verification.html             # Unified browser/headless-Chromium regression & unit verification runner
│       └── cross_layer_results.json              # Verified v1.1 cross-layer, regression, IAM-04 unit & E3 audit output
└── live_validation/
    ├── run_live_tests.py                         # Scrubbed AWS Policy Simulator & Live Attach harness (--broad-allow-baseline)
    ├── live_validation_results.csv               # Verbatim v1.0 AWS sandbox log (19 assertions: 18/19 = 94.7%)
    └── policies/
        └── policy_*.json                         # 6 generated AWS IAM policy documents (placeholders only; no bucket/account IDs)
```

---

## Running the Web Prototype Locally

No build step or external dependencies are required. Open `index.html` in a modern browser, or serve locally:

```bash
python -m http.server 8080
# Visit http://localhost:8080
```

---

## Reproducing the Evaluation Suites

### 1. Tier 1–2 Structural & Intra-Layer Conflict Suite (33 Scenarios + 9 Conflict Cases)
```bash
node test-scenarios/runner.js
```
Verifies AWS IAM JSON fields, Azure Policy JSON fields, and `iptables-restore(8)` structural format markers (`*filter`, `-A INPUT`, `-s`, `-p`, `COMMIT`) programmatically in JavaScript/Node.js (no Linux `iptables-restore` system binary or packet probes are executed by `runner.js`). Results are written to `test-scenarios/results.json`.

### 2. Externally Adapted GCP→AWS Checks (3 Scenarios) & Adversarial Negatives (15 Cases)
```bash
node tests/external_validation/run_tests.js
```
Open `tests/external_validation/run_adversarial.html` in any browser to execute the 15 adversarial near-miss negative cases.

### 3. v1.1 Cross-Layer Conflict Suite (12 Cases), Full Regression, `IAM-04` Unit Fix & E3 Audit
Open `tests/cross_layer/run_all_verification.html` in Chromium/Chrome (or run in headless Chromium with `--dump-dom`) to reproduce `tests/cross_layer/cross_layer_results.json`:
- Cross-layer endpoint check (`_detectCrossLayer`): `12/12` (`6 TP, 6 TN`; 95% CI `73.5%–100.0%`; P/R/Spec `6/6`, CI `54.1%–100.0%`)
- Regression check: `33/33` primary scenarios, `9/9` intra-layer conflicts, `15/15` adversarial negatives (`0` regressions; latent contradiction surfaced in `NET-04`)
- Local `IAM-04` ISO 8601 serialisation unit test: `iso8601RegexPass: true`
- Direct `ConflictDetector.detect` audit of Scenario E3 (`pol-ext-003b.yaml`)

### 4. Tier 3 AWS Live-Deployment Validation (Isolated Sandbox Only)
**Warning:** Run exclusively against an isolated, disposable AWS free-tier sandbox account (never a production account).
```bash
pip install boto3
python live_validation/run_live_tests.py \
  --profile <sandbox-profile> \
  --account-id <SANDBOX_ACCOUNT_ID> \
  --bucket <disposable-s3-bucket> \
  --broad-allow-baseline
```
The `--broad-allow-baseline` option supplies an `Allow *` baseline strictly inside stateless `simulate_custom_policy` (`PolicyInputList`) dry-run calls (never attached to a live IAM role) so `explicitDeny` is unambiguously distinguished from `implicitDeny`. Historical v1.0 sandbox observations (`18/19 = 94.7%`; `4/5` Allow = `80.0%`) are preserved verbatim in `live_validation/live_validation_results.csv`.

---

## Live Demo

Hosted client-side demonstration: [https://apt-securecloud.najeemabdulwaris234.workers.dev/](https://apt-securecloud.najeemabdulwaris234.workers.dev/)

---

## Author & Archival Citation

- **Author:** Abdulwaris Olamilekan Najeem  
- **Affiliation:** Department of Cybersecurity, Faculty of Computing and Information Technology, Osun State University, Osogbo, Nigeria  
- **Email:** najeemabdulwaris234@gmail.com  
- **ORCID:** [https://orcid.org/0009-0007-4787-8645](https://orcid.org/0009-0007-4787-8645)  
- **Archived v1.0 Release (`thesis-final`) on Zenodo:** [https://doi.org/10.5281/zenodo.22216663](https://doi.org/10.5281/zenodo.22216663)

```text
Najeem, A. O. (2026). APT SecureCloud: Cross-Domain Security Policy Translation
for Hybrid Cloud Environments (Release thesis-final). Zenodo.
https://doi.org/10.5281/zenodo.22216663
```

---

## Licence

All rights reserved by the author for academic research and reproducibility review.
