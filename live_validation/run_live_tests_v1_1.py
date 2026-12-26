"""
APT Framework — Hardened v1.1 Live Deployment Validation Script
================================================================
Safety-hardened successor to run_live_tests_v1_1_original_backup.py.

Safety guarantees enforced by this script:
  1. Preserves original 'testfile.txt' untouched: verifies its ETag and size
     before and after execution, and executes all Method B S3 operations
     strictly against a unique disposable object key
     ('apt-retest-<UTC>-<uuid8>.txt').
  2. Never overwrites existing CSV results: defaults to a unique UTC-timestamped
     CSV filename and aborts with FileExistsError if the target path exists.
  3. Verifies IAM inline policy detachment: wraps every Method B attach/test
     in try/finally, detaches the temporary policy ('apt-dat-01', 'apt-dat-02'),
     and confirms via iam.list_role_policies() that it is absent while leaving
     any pre-existing role policies untouched.
  4. Verifies disposable S3 object cleanup: deletes the unique disposable object
     in a finally block and confirms via s3.head_object() that it returns 404.
  5. Agreed IAM-04 window: 26 December 2026, 13:00–15:00 UTC
     (2026-12-26T13:00:00Z to 2026-12-26T15:00:00Z), checking UTC validity at
     runtime before executing IAM-04 assertions.
  6. Never prints raw AWS account IDs, bucket names, or credentials to stdout.

WARNING: Only run against an ISOLATED SANDBOX AWS ACCOUNT.
"""

import argparse
import csv
import datetime
import json
import os
import time
import uuid
import boto3
from botocore.exceptions import ClientError

IAM04_WINDOW_START = "2026-12-26T13:00:00Z"
IAM04_WINDOW_END = "2026-12-26T15:00:00Z"
IAM04_IN_WINDOW_TIME = "2026-12-26T14:00:00Z"
IAM04_OUT_WINDOW_TIME = "2026-12-26T16:00:00Z"

BROAD_ALLOW_BASELINE_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SandboxBroadAllowBaselineForExplicitDenyTesting",
            "Effect": "Allow",
            "Action": "*",
            "Resource": "*"
        }
    ]
})


def build_scenarios(bucket_name, disposable_key, policy_dir):
    object_arn = f"arn:aws:s3:::{bucket_name}/{disposable_key}"

    return [
        # ---- 1. DAT-01: Read-only S3 (Live Attach + Simulator) ----
        {
            "id": "DAT-01",
            "category": "Data Access",
            "description": "Read-only S3 access with deny on delete",
            "policy_file": os.path.join(policy_dir, "policy_DAT01_readonly.json"),
            "method": "live",
            "tests": [
                {
                    "action": "s3:GetObject",
                    "resource_arn": object_arn,
                    "context_entries": [],
                    "expected": "Allowed",
                    "description": "GetObject on disposable test object (should succeed)"
                },
                {
                    "action": "s3:PutObject",
                    "resource_arn": object_arn,
                    "context_entries": [],
                    "expected": "Denied",
                    "description": "PutObject on disposable test object (implicitly denied — not in policy)"
                },
                {
                    "action": "s3:DeleteObject",
                    "resource_arn": object_arn,
                    "context_entries": [],
                    "expected": "Denied",
                    "expect_explicit_deny": True,
                    "description": "DeleteObject on disposable test object (explicitly denied)"
                }
            ],
            "live_ops": {
                "allow": {"op": "get_object", "args": {"Bucket": None, "Key": disposable_key}},
                "deny":  {"op": "delete_object", "args": {"Bucket": None, "Key": disposable_key}}
            }
        },

        # ---- 2. DAT-02: Deny modification (Live Attach + Simulator) ----
        {
            "id": "DAT-02",
            "category": "Data Access",
            "description": "Deny modification of audit logs",
            "policy_file": os.path.join(policy_dir, "policy_DAT02_deny_modify.json"),
            "method": "live",
            "tests": [
                {
                    "action": "s3:PutObject",
                    "resource_arn": object_arn,
                    "context_entries": [],
                    "expected": "Denied",
                    "expect_explicit_deny": True,
                    "description": "PutObject (explicitly denied)"
                },
                {
                    "action": "s3:DeleteObject",
                    "resource_arn": object_arn,
                    "context_entries": [],
                    "expected": "Denied",
                    "expect_explicit_deny": True,
                    "description": "DeleteObject (explicitly denied)"
                },
                {
                    "action": "s3:GetObject",
                    "resource_arn": object_arn,
                    "context_entries": [],
                    "expected": "Denied",
                    "description": "GetObject (implicitly denied — no allow statement)"
                }
            ],
            "live_ops": {
                "deny":  {"op": "put_object", "args": {"Bucket": None, "Key": disposable_key, "Body": b"disposable-overwrite-attempt"}},
                "deny2": {"op": "delete_object", "args": {"Bucket": None, "Key": disposable_key}}
            }
        },

        # ---- 3. IAM-03: Deny EC2 termination (Simulator only) ----
        {
            "id": "IAM-03",
            "category": "IAM",
            "description": "Deny EC2 termination for developer role",
            "policy_file": os.path.join(policy_dir, "policy_IAM03_deny_terminate.json"),
            "method": "simulator",
            "tests": [
                {
                    "action": "ec2:TerminateInstances",
                    "resource_arn": "arn:aws:ec2:us-east-1:123456789012:instance/*",
                    "context_entries": [],
                    "expected": "Denied",
                    "expect_explicit_deny": True,
                    "description": "TerminateInstances (explicitly denied)"
                }
            ]
        },

        # ---- 4. IAM-04: Time-bounded access (Simulator; agreed window 26 Dec 2026 13:00-15:00 UTC) ----
        {
            "id": "IAM-04",
            "category": "IAM",
            "description": "Time-bounded developer access to S3 (26 Dec 2026, 13:00-15:00 UTC)",
            "policy_file": os.path.join(policy_dir, "policy_IAM04_timebound.json"),
            "method": "simulator",
            "tests": [
                {
                    "action": "s3:GetObject",
                    "resource_arn": object_arn,
                    "context_entries": [
                        {"ContextKeyName": "aws:CurrentTime", "ContextKeyValues": [IAM04_IN_WINDOW_TIME], "ContextKeyType": "date"},
                        {"ContextKeyName": "aws:SourceIp", "ContextKeyValues": ["10.0.0.5"], "ContextKeyType": "ip"}
                    ],
                    "expected": "Allowed",
                    "description": "GetObject within agreed window (14:00Z in 13:00-15:00Z) + valid IP"
                },
                {
                    "action": "s3:GetObject",
                    "resource_arn": object_arn,
                    "context_entries": [
                        {"ContextKeyName": "aws:CurrentTime", "ContextKeyValues": [IAM04_OUT_WINDOW_TIME], "ContextKeyType": "date"},
                        {"ContextKeyName": "aws:SourceIp", "ContextKeyValues": ["10.0.0.5"], "ContextKeyType": "ip"}
                    ],
                    "expected": "Denied",
                    "description": "GetObject outside agreed window (16:00Z outside 13:00-15:00Z)"
                },
                {
                    "action": "s3:DeleteObject",
                    "resource_arn": object_arn,
                    "context_entries": [
                        {"ContextKeyName": "aws:CurrentTime", "ContextKeyValues": [IAM04_IN_WINDOW_TIME], "ContextKeyType": "date"},
                        {"ContextKeyName": "aws:SourceIp", "ContextKeyValues": ["10.0.0.5"], "ContextKeyType": "ip"}
                    ],
                    "expected": "Denied",
                    "expect_explicit_deny": True,
                    "description": "DeleteObject within agreed window (explicitly denied)"
                }
            ]
        },

        # ---- 5. IAM-05: MFA-conditional read-only (Simulator) ----
        {
            "id": "IAM-05",
            "category": "IAM",
            "description": "Auditor read-only with MFA + IP condition",
            "policy_file": os.path.join(policy_dir, "policy_IAM05_mfa_readonly.json"),
            "method": "simulator",
            "tests": [
                {
                    "action": "s3:GetObject",
                    "resource_arn": object_arn,
                    "context_entries": [
                        {"ContextKeyName": "aws:MultiFactorAuthPresent", "ContextKeyValues": ["true"], "ContextKeyType": "boolean"},
                        {"ContextKeyName": "aws:SourceIp", "ContextKeyValues": ["10.0.0.5"], "ContextKeyType": "ip"}
                    ],
                    "expected": "Allowed",
                    "description": "GetObject with MFA + valid IP (should allow)"
                },
                {
                    "action": "s3:GetObject",
                    "resource_arn": object_arn,
                    "context_entries": [
                        {"ContextKeyName": "aws:MultiFactorAuthPresent", "ContextKeyValues": ["false"], "ContextKeyType": "boolean"},
                        {"ContextKeyName": "aws:SourceIp", "ContextKeyValues": ["10.0.0.5"], "ContextKeyType": "ip"}
                    ],
                    "expected": "Denied",
                    "description": "GetObject without MFA (should deny)"
                },
                {
                    "action": "s3:PutObject",
                    "resource_arn": object_arn,
                    "context_entries": [
                        {"ContextKeyName": "aws:MultiFactorAuthPresent", "ContextKeyValues": ["true"], "ContextKeyType": "boolean"},
                        {"ContextKeyName": "aws:SourceIp", "ContextKeyValues": ["10.0.0.5"], "ContextKeyType": "ip"}
                    ],
                    "expected": "Denied",
                    "expect_explicit_deny": True,
                    "description": "PutObject with MFA (explicitly denied)"
                }
            ]
        },

        # ---- 6. IAM-07: MFA-conditional delete (Simulator) ----
        {
            "id": "IAM-07",
            "category": "IAM",
            "description": "Conditional delete with MFA requirement",
            "policy_file": os.path.join(policy_dir, "policy_IAM07_mfa_delete.json"),
            "method": "simulator",
            "tests": [
                {
                    "action": "s3:DeleteObject",
                    "resource_arn": object_arn,
                    "context_entries": [
                        {"ContextKeyName": "aws:MultiFactorAuthPresent", "ContextKeyValues": ["true"], "ContextKeyType": "boolean"},
                        {"ContextKeyName": "aws:SourceIp", "ContextKeyValues": ["10.0.0.5"], "ContextKeyType": "ip"}
                    ],
                    "expected": "Allowed",
                    "description": "DeleteObject with MFA + valid IP (should allow)"
                },
                {
                    "action": "s3:DeleteObject",
                    "resource_arn": object_arn,
                    "context_entries": [
                        {"ContextKeyName": "aws:MultiFactorAuthPresent", "ContextKeyValues": ["false"], "ContextKeyType": "boolean"},
                        {"ContextKeyName": "aws:SourceIp", "ContextKeyValues": ["10.0.0.5"], "ContextKeyType": "ip"}
                    ],
                    "expected": "Denied",
                    "description": "DeleteObject without MFA (should deny)"
                }
            ]
        }
    ]


def load_policy(filepath, bucket_name):
    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()
    return json.loads(content.replace("{BUCKET}", bucket_name))


def run_simulator_test(iam_client, policy_doc, test, use_broad_allow=False):
    try:
        policy_inputs = [json.dumps(policy_doc)]
        if use_broad_allow and test.get("expect_explicit_deny"):
            policy_inputs.append(BROAD_ALLOW_BASELINE_POLICY)

        kwargs = {
            "PolicyInputList": policy_inputs,
            "ActionNames": [test["action"]],
            "ResourceArns": [test["resource_arn"]]
        }
        if test.get("context_entries"):
            kwargs["ContextEntries"] = test["context_entries"]

        response = iam_client.simulate_custom_policy(**kwargs)
        eval_decision = response["EvaluationResults"][0]["EvalDecision"]
        actual = "Allowed" if eval_decision == "allowed" else "Denied"
        if use_broad_allow and test.get("expect_explicit_deny"):
            match = "Yes" if eval_decision == "explicitDeny" else "NO — MISMATCH (not explicitDeny)"
        else:
            match = "Yes" if actual == test["expected"] else "NO — MISMATCH"
        return actual, eval_decision, match
    except ClientError as e:
        return f"Error: {e.response['Error']['Code']}", "error", "Error"


def run_live_test(session, bucket_name, op_name, op_args):
    s3 = session.client("s3")
    args = dict(op_args)
    if "Bucket" in args and args["Bucket"] is None:
        args["Bucket"] = bucket_name
    try:
        getattr(s3, op_name)(**args)
        return "Allowed"
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("AccessDenied", "403", "Forbidden"):
            return "Denied"
        return f"Error ({code})"


def main():
    parser = argparse.ArgumentParser(description="APT Framework Hardened v1.1 Live Deployment Validation")
    parser.add_argument("--profile", required=True, help="AWS CLI profile name (e.g., apt-sandbox)")
    parser.add_argument("--account-id", default=None, help="Optional expected 12-digit sandbox account ID to assert")
    parser.add_argument("--bucket", default=None, help="Optional explicit disposable S3 bucket name (auto-detected if single apt-test* bucket)")
    parser.add_argument("--role-name", default="APT-Test-Role", help="Disposable IAM role name")
    parser.add_argument("--broad-allow-baseline", action="store_true",
                        help="Pair explicit-deny simulator tests with stateless Allow * baseline")
    parser.add_argument("--policy-dir", default=os.path.join(os.path.dirname(__file__), "policies_v1_1"),
                        help="Policy directory (defaults to ./policies_v1_1)")
    parser.add_argument("--output", default=None,
                        help="Output CSV path (defaults to unique UTC-timestamped CSV; never overwrites)")
    parser.add_argument("--yes", action="store_true", help="Skip interactive confirmation prompt")
    args = parser.parse_args()

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    ts_compact = now_utc.strftime("%Y%m%dT%H%M%SZ")
    ts_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

    # Validate agreed IAM-04 window has not expired
    window_end_dt = datetime.datetime.strptime(IAM04_WINDOW_END, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    window_valid = now_utc <= window_end_dt
    if not window_valid:
        raise RuntimeError(f"Agreed IAM-04 window ({IAM04_WINDOW_START} to {IAM04_WINDOW_END}) has already expired at {ts_iso}.")

    output_csv = args.output or os.path.join(
        os.path.dirname(__file__),
        f"live_validation_results_v1.1_{ts_compact}.csv"
    )
    if os.path.exists(output_csv):
        raise FileExistsError(f"Refusing to overwrite existing CSV file: {output_csv}")

    session = boto3.Session(profile_name=args.profile, region_name="us-east-1")
    sts = session.client("sts")
    iam = session.client("iam")
    s3 = session.client("s3")

    # Pre-flight read-only identity and resource verification
    ident = sts.get_caller_identity()
    actual_acct = ident["Account"]
    if args.account_id and actual_acct != args.account_id:
        raise RuntimeError("AWS account ID mismatch against expected sandbox account; aborting.")

    buckets = [b["Name"] for b in s3.list_buckets()["Buckets"] if "apt-test" in b["Name"].lower()]
    if args.bucket:
        bucket_name = args.bucket
    elif len(buckets) == 1:
        bucket_name = buckets[0]
    else:
        raise RuntimeError(f"Ambiguous apt-test* bucket selection ({len(buckets)} matches); specify --bucket explicitly.")

    # Verify original testfile.txt before touching anything
    orig_head = s3.head_object(Bucket=bucket_name, Key="testfile.txt")
    orig_etag = orig_head["ETag"]
    orig_size = orig_head["ContentLength"]

    # Snapshot pre-existing inline policies on APT-Test-Role
    pre_inline_policies = sorted(iam.list_role_policies(RoleName=args.role_name)["PolicyNames"])

    # Unique disposable S3 object key (never touches testfile.txt)
    disposable_key = f"apt-retest-{ts_compact}-{uuid.uuid4().hex[:8]}.txt"
    role_arn = f"arn:aws:iam::{actual_acct}:role/{args.role_name}"
    scenarios = build_scenarios(bucket_name, disposable_key, args.policy_dir)

    print("=" * 72)
    print("APT Framework — Hardened v1.1 Live Deployment Validation")
    print(f"Timestamp (UTC): {ts_iso}")
    print(f"Profile:         {args.profile} | Region: us-east-1")
    print("Account:         [redacted] (verified via STS)")
    print("Bucket:          [redacted] (single apt-test* sandbox bucket verified)")
    print(f"Role:            {args.role_name} (pre-existing inline policies: {pre_inline_policies})")
    print(f"Original object: testfile.txt verified intact (Size={orig_size} bytes, ETag={orig_etag})")
    print(f"Disposable key:  {disposable_key}")
    print(f"IAM-04 window:   {IAM04_WINDOW_START} to {IAM04_WINDOW_END} (window_valid={window_valid})")
    print(f"Broad-Allow:     {args.broad_allow_baseline} (Simulator only)")
    print(f"Output CSV:      {output_csv} (overwrite protection enabled)")
    print("=" * 72)

    if not args.yes:
        confirm = input("\nType 'proceed' to execute hardened v1.1 retest: ")
        if confirm.strip().lower() != "proceed":
            print("Aborting.")
            return

    # Create unique disposable S3 object
    print(f"\n[SETUP] Creating unique disposable S3 test object '{disposable_key}'...")
    s3.put_object(Bucket=bucket_name, Key=disposable_key, Body=b"APT v1.1 disposable validation object\n")
    s3.head_object(Bucket=bucket_name, Key=disposable_key)
    print(f"[SETUP] Confirmed '{disposable_key}' exists.")

    rows = []
    cleanup_checks = {
        "detached_policies_verified": [],
        "disposable_object_deleted": False,
        "original_testfile_intact": False,
        "final_inline_policies": []
    }

    try:
        for scenario in scenarios:
            print(f"\n{'─' * 64}")
            print(f"Scenario: {scenario['id']} — {scenario['description']}")
            print(f"Method:   {scenario['method'].upper()}")
            print(f"{'─' * 64}")

            policy_doc = load_policy(scenario["policy_file"], bucket_name)

            if scenario["method"] in ("simulator", "both"):
                for test in scenario["tests"]:
                    actual, raw_dec, match = run_simulator_test(
                        iam, policy_doc, test, use_broad_allow=args.broad_allow_baseline
                    )
                    print(f"  [SIM]  {test['description']}")
                    print(f"         Expected: {test['expected']} | Actual: {actual} ({raw_dec}) | Match: {match}")
                    rows.append([
                        scenario["id"], scenario["category"], "Simulator",
                        test["action"], test["description"],
                        test["expected"], actual, raw_dec, match
                    ])

            if scenario["method"] in ("live", "both"):
                policy_name = f"apt-{scenario['id'].lower()}"
                print(f"  [LIVE] Attaching temporary inline policy '{policy_name}' to {args.role_name}...")
                iam.put_role_policy(
                    RoleName=args.role_name,
                    PolicyName=policy_name,
                    PolicyDocument=json.dumps(policy_doc)
                )
                try:
                    print("  [LIVE] Waiting 10s for IAM propagation...")
                    time.sleep(10)

                    creds = sts.assume_role(
                        RoleArn=role_arn,
                        RoleSessionName=f"apt-v11-{scenario['id'].lower()}"
                    )["Credentials"]
                    assumed_session = boto3.Session(
                        aws_access_key_id=creds["AccessKeyId"],
                        aws_secret_access_key=creds["SecretAccessKey"],
                        aws_session_token=creds["SessionToken"],
                        region_name="us-east-1"
                    )

                    for test in scenario["tests"]:
                        actual, raw_dec, match = run_simulator_test(
                            iam, policy_doc, test, use_broad_allow=args.broad_allow_baseline
                        )
                        print(f"  [SIM]  {test['description']}")
                        print(f"         Expected: {test['expected']} | Actual: {actual} ({raw_dec}) | Match: {match}")
                        rows.append([
                            scenario["id"], scenario["category"], "Simulator",
                            test["action"], test["description"],
                            test["expected"], actual, raw_dec, match
                        ])

                    for op_label, op_def in scenario.get("live_ops", {}).items():
                        op_name = op_def["op"]
                        op_args = op_def["args"]
                        expected = "Allowed" if op_label.startswith("allow") else "Denied"
                        desc = f"Live {op_name} on disposable object (expected {expected})"
                        actual = run_live_test(assumed_session, bucket_name, op_name, op_args)
                        match = "Yes" if actual == expected else "NO — MISMATCH"
                        print(f"  [LIVE] {desc}")
                        print(f"         Expected: {expected} | Actual: {actual} | Match: {match}")
                        rows.append([
                            scenario["id"], scenario["category"], "Live Attach",
                            f"s3:{op_name}", desc,
                            expected, actual, "live_api", match
                        ])
                finally:
                    print(f"  [CLEANUP] Detaching temporary inline policy '{policy_name}'...")
                    iam.delete_role_policy(RoleName=args.role_name, PolicyName=policy_name)
                    remaining = sorted(iam.list_role_policies(RoleName=args.role_name)["PolicyNames"])
                    assert policy_name not in remaining, f"Temporary policy {policy_name} still attached!"
                    cleanup_checks["detached_policies_verified"].append(policy_name)
                    print(f"  [VERIFY]  Confirmed '{policy_name}' detached (current role inline policies: {remaining})")
    finally:
        # Always remove disposable S3 object and verify both cleanup & original testfile.txt integrity
        print(f"\n[CLEANUP] Deleting disposable S3 object '{disposable_key}'...")
        s3.delete_object(Bucket=bucket_name, Key=disposable_key)
        try:
            s3.head_object(Bucket=bucket_name, Key=disposable_key)
            raise RuntimeError(f"Disposable object {disposable_key} still exists after delete!")
        except ClientError as e:
            if e.response["Error"]["Code"] in ("404", "NoSuchKey", "NotFound"):
                cleanup_checks["disposable_object_deleted"] = True
                print(f"[VERIFY]  Confirmed '{disposable_key}' deleted (HTTP 404).")
            else:
                raise

        post_head = s3.head_object(Bucket=bucket_name, Key="testfile.txt")
        cleanup_checks["original_testfile_intact"] = (
            post_head["ETag"] == orig_etag and post_head["ContentLength"] == orig_size
        )
        assert cleanup_checks["original_testfile_intact"], "Original testfile.txt was modified!"
        print(f"[VERIFY]  Confirmed original 'testfile.txt' untouched (Size={post_head['ContentLength']} bytes, ETag={post_head['ETag']}).")

        cleanup_checks["final_inline_policies"] = sorted(iam.list_role_policies(RoleName=args.role_name)["PolicyNames"])
        assert cleanup_checks["final_inline_policies"] == pre_inline_policies, (
            f"Role inline policies changed: before={pre_inline_policies}, after={cleanup_checks['final_inline_policies']}"
        )
        print(f"[VERIFY]  Confirmed {args.role_name} inline policies restored to exact pre-test state: {cleanup_checks['final_inline_policies']}")

    # Write results exclusively to non-existing CSV path (mode 'x' guarantees no overwrite)
    with open(output_csv, "x", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow([
            "Scenario ID", "Category", "Method", "Action Tested",
            "Test Description", "Expected", "Actual", "Raw EvalDecision", "Match"
        ])
        writer.writerows(rows)

    matched = sum(1 for r in rows if r[-1] == "Yes")
    print(f"\n{'=' * 72}")
    print(f"DONE — Matched {matched}/{len(rows)} assertions | CSV written: {output_csv}")
    print(f"CLEANUP SUMMARY: {json.dumps(cleanup_checks)}")
    print(f"{'=' * 72}")


if __name__ == "__main__":
    main()
