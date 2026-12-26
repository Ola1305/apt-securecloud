# AWS IAM Sandbox Validation Artefacts (`live_validation/`)

This directory preserves **two strictly separate AWS IAM sandbox validation runs** executed in an isolated, author-owned AWS free-tier sandbox account (`us-east-1`) with all account identifiers, bucket names, credentials, and local paths redacted.

## 1. Historical v1.0 Baseline (Pre-Fix — Unaltered)

- **Script:** `run_live_tests.py`
- **Policies:** `policies/policy_*.json` (includes v1.0 `policy_IAM04_timebound.json` with bare `HH:MM` time strings)
- **Recorded results:** `live_validation_results.csv`
- **Outcome:** **18/19 assertions matched (94.7%; exact 95% Clopper–Pearson CI: 74.0–99.9%)**, comprising **15 AWS IAM Policy Simulator** assertions (14/15) and **4 Method B live-attach** S3 assertions (4/4). Disaggregated by polarity: **4/5 Allow-path (80.0%; CI 28.4–99.5%)** and **14/14 Deny-path (100.0%; CI 76.8–100.0%)**, where v1.0 collapsed `explicitDeny` and `implicitDeny` into a single `Denied` label. The single mismatch (`IAM-04`) exposed an ISO 8601 timestamp-formatting defect in `AWSGenerator._buildCondition`.

## 2. Hardened v1.1 Retest (26 December 2026 — Separate Post-Fix Run)

- **Script:** `run_live_tests_v1_1.py` (safety-hardened: unique disposable S3 object so `testfile.txt` is untouched, overwrite-protected UTC-timestamped CSV via mode `'x'`, verified temporary IAM policy detachment and disposable object deletion, and stateless simulator-only `--broad-allow-baseline` flag)
- **Policies:** `policies_v1_1/policy_*.json` (updates `policy_IAM04_timebound.json` to full ISO 8601 UTC timestamps `2026-12-26T13:00:00Z` to `2026-12-26T15:00:00Z`)
- **Recorded results:** `live_validation_results_v1.1_20261226T010839Z.csv` (executed `2026-12-26T01:08:39Z`, Python `3.13.14` / `boto3 1.43.80`)
- **Outcome:** **19/19 assertions matched (100.0%; exact 95% CI: 82.4–100.0%)**, comprising **15 AWS IAM Policy Simulator assertions** (`4` `allowed` including `IAM-04` tested in the Simulator only, `6` `explicitDeny` overriding stateless `Allow *`, and `5` `implicitDeny` negative controls) and **4 Method B live-attach assertions** (`1` Allow + `3` Deny on `DAT-01`/`DAT-02`):
  - **Allow-path:** 5/5 (4 Simulator + 1 live-attach; 100.0%; CI 47.8–100.0%)
  - **Simulator `explicitDeny` vs. stateless `Allow *`:** 6/6 (100.0%; CI 54.1–100.0%)
  - **Strictly informative subset (5 Allow + 6 Simulator `explicitDeny`):** 11/11 (100.0%; CI 71.5–100.0%)

## 3. Clean-Slate AWS Live-Attach Follow-Up (26 December 2026 — Fresh `APT-Clean-Test-Role`)

- **Script:** `run_clean_role_tests_v1_2.py` (portable relative paths; provisions brand-new `APT-Clean-Test-Role` with 0 prior policies and deletes it afterward, verified `NoSuchEntity`)
- **Recorded results:** `live_validation_results_v1.2_clean_role_20261226T030633Z.csv` & `aws_v1_2_clean_role_record_20261226T030633Z.json` (plus targeted 2D rerun `..._2D_20261226T031421Z.csv`/`.json`)
- **Outcome:** **8/8 IAM-evaluated live assertions matched (100.0%; exact 95% CI: 63.1–100.0%)** (`8/9 = 88.9%` overall, CI `51.8–99.7%`): `IAM-04` live attach (`4/4`: exact `10.0.0.0/8` denied public IP; runner `/32` IP substituted for live 2-min UTC window allow/deny/expiry), `DAT-02` Allow-path + explicit-Deny override (`3/3`), `IAM-03` read-only `ec2:DescribeInstances` (`1/1`), while `2D-2` (`ec2:TerminateInstances(DryRun=True)` on synthetic all-zero IDs) returned `InvalidInstanceID.Malformed` prior to IAM evaluation.

## Reproducing in an Isolated AWS Sandbox Only

> **WARNING:** Never run against a production AWS account. Use only a dedicated disposable sandbox account with `APT-Test-Role` and a disposable `apt-test*` S3 bucket containing a synthetic `testfile.txt`.

```bash
pip install boto3
python live_validation/run_live_tests_v1_1.py \
  --profile <sandbox-profile> \
  --account-id <SANDBOX_ACCOUNT_ID> \
  --bucket <disposable-s3-bucket> \
  --broad-allow-baseline
```

Note: `run_live_tests_v1_1.py` enforces a UTC window check on `IAM04_WINDOW_END` (`2026-12-26T15:00:00Z`); to re-run after that window, update the `IAM04_*` constants and `policies_v1_1/policy_IAM04_timebound.json` to a current UTC test window.
