# APT SecureCloud — Cross-Domain Security Policy Translation for Hybrid Cloud Environments

**APT SecureCloud** (`v1.1.2`) is a zero-dependency, client-side web application and compiler-inspired pipeline that translates a unified YAML-based **Policy Specification Language (PSL)** into native enforcement configurations for:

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
├── live_validation/
│   ├── README.md                                           # Guide separating v1.0 (18/19), v1.1 (19/19), & clean-role v1.2 (8/8 IAM)
│   ├── run_live_tests.py                                   # Historical v1.0 / upgraded AWS validation harness
│   ├── live_validation_results.csv                         # Verbatim v1.0 AWS sandbox log (19 assertions: 18/19 = 94.7%)
│   ├── policies/                                           # 6 historical v1.0 AWS IAM policy documents (placeholders only)
│   ├── run_live_tests_v1_1.py                              # Hardened v1.1 retest script (--broad-allow-baseline)
│   ├── live_validation_results_v1.1_20261226T010839Z.csv   # Verbatim 26 Dec 2026 v1.1 retest CSV (19/19: 15 Simulator + 4 live-attach)
│   ├── policies_v1_1/                                      # 6 v1.1 policy JSONs (patched ISO 8601 IAM-04 window)
│   ├── run_clean_role_tests_v1_2.py                        # Clean-slate APT-Clean-Test-Role live-attach script (tests 2A–2D)
│   ├── live_validation_results_v1.2_clean_role_*.csv       # Verbatim 26 Dec 2026 clean-role live-attach CSVs (8/8 IAM; 8/9 overall)
│   └── aws_v1_2_clean_role_*record_*.json                  # Redacted metadata & verified cleanup records for clean-role runs
└── linux_validation/
    ├── README.md                                           # Guide for 26 Dec 2026 disposable Kali Linux VM firewall test
    ├── run_linux_iptables_validation.sh                    # Isolated dual-namespace iptables-restore & TCP probe script
    ├── linux_vm_validation_20261226T032452Z.log            # Verbatim Kali VM stdout (iptables v1.8.13 nf_tables)
    ├── linux_syntax_validation_20261226T032452Z.csv        # 30/31 iptables-restore --test results (EDGE-07 IPv6 failure)
    ├── linux_packet_probe_20261226T032452Z.csv             # 10/10 isolated-namespace live TCP packet probes (4 ACCEPT, 6 DROP)
    ├── scenarios_manifest.json                             # Manifest of 33 scenarios from frozen v1.1.1
    └── rules/                                              # 31 exported frozen v1.1.1 .rules files tested on Linux VM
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

### 4. Tier 3 AWS Sandbox Semantic Validation (Isolated Sandbox Only)
**Warning:** Run exclusively against an isolated, disposable AWS free-tier sandbox account (never a production account). See [`live_validation/README.md`](live_validation/README.md) for full details separating historical v1.0 from the 26 December 2026 hardened v1.1 retest:
```bash
pip install boto3
python live_validation/run_live_tests_v1_1.py \
  --profile <sandbox-profile> \
  --account-id <SANDBOX_ACCOUNT_ID> \
  --bucket <disposable-s3-bucket> \
  --broad-allow-baseline
```
The `--broad-allow-baseline` option supplies an `Allow *` baseline strictly inside stateless `simulate_custom_policy` (`PolicyInputList`) dry-run calls (never attached to a live IAM role) so `explicitDeny` is unambiguously distinguished from `implicitDeny`.
- **Historical v1.0 (pre-fix, unaltered):** `live_validation/live_validation_results.csv` — `18/19` (`94.7%`; `4/5` Allow = `80.0%`; `15` Simulator + `4` live-attach).
- **Hardened v1.1 retest (26 Dec 2026, separate run):** `live_validation/live_validation_results_v1.1_20261226T010839Z.csv` — `19/19` (`100.0%`; `15` Simulator—including `IAM-04` tested in the Simulator only—and `4` live-attach; `5/5` Allow; `6/6` Simulator `explicitDeny` vs. stateless `Allow *`).

---

## Live Demo

Hosted client-side demonstration: [https://apt-securecloud.najeemabdulwaris234.workers.dev/](https://apt-securecloud.najeemabdulwaris234.workers.dev/)

---

## Author & Archival Citation

- **Author:** Abdulwaris Olamilekan Najeem  
- **Affiliation:** Department of Cybersecurity, Faculty of Computing and Information Technology, Osun State University, Osogbo, Nigeria  
- **Email:** najeemabdulwaris234@gmail.com  
- **ORCID:** [https://orcid.org/0009-0007-4787-8645](https://orcid.org/0009-0007-4787-8645)  
- **Archived Releases on Zenodo:** Concept DOI (all versions): [https://doi.org/10.5281/zenodo.22127826](https://doi.org/10.5281/zenodo.22127826) | `v1.1.1`: [https://doi.org/10.5281/zenodo.25645567](https://doi.org/10.5281/zenodo.25645567) | `v1.1-csi-submission`: [https://doi.org/10.5281/zenodo.25640135](https://doi.org/10.5281/zenodo.25640135) | `v1.0` (`thesis-final`): [https://doi.org/10.5281/zenodo.22216663](https://doi.org/10.5281/zenodo.22216663)

```text
Najeem, A. O. (2026). APT SecureCloud: Cross-Domain Security Policy Translation
for Hybrid Cloud Environments (Release thesis-final). Zenodo.
https://doi.org/10.5281/zenodo.22216663
```

---

## Licence

All rights reserved by the author for academic research and reproducibility review.
