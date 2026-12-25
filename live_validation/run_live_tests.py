"""
APT Framework — Live Deployment Validation Script
===================================================
This script performs two methods of AWS policy validation:

  Method A (Simulator): Uses the IAM Policy Simulator API for dry-run evaluation.
                         No resources are attached or created. Safe for all policy types.

  Method B (Live Attach): Attaches the policy to a disposable IAM role, assumes the
                          role, and attempts real S3 operations to verify allow/deny
                          behaviour against a live sandbox account.

Prerequisites:
  1. Python 3.x with boto3 installed (pip install boto3)
  2. AWS CLI configured with a profile (e.g., apt-sandbox)
  3. An S3 test bucket already created
  4. IAM role 'APT-Test-Role' already created with a trust policy allowing your account

Usage:
  python run_live_tests.py --profile apt-sandbox --account-id <SANDBOX_ACCOUNT_ID> --bucket <your-bucket-name> --broad-allow-baseline

WARNING: Only run this against an ISOLATED SANDBOX AWS ACCOUNT.
"""

import argparse
import boto3
import json
import time
import csv
import os
from botocore.exceptions import ClientError

# ============================================================
# SCENARIO DEFINITIONS
# ============================================================
# Each scenario specifies:
#   - id, category, description
#   - policy_file: path to the JSON policy document
#   - method: "simulator" or "live" or "both"
#   - tests: list of {action, resource_arn, context_entries, expected, description}
#
# For live tests, we also specify:
#   - allow_test: a boto3 call expected to SUCCEED
#   - deny_test: a boto3 call expected to FAIL (AccessDenied)

def build_scenarios(bucket_name):
    bucket_arn = f"arn:aws:s3:::{bucket_name}"
    object_arn = f"arn:aws:s3:::{bucket_name}/testfile.txt"
    policy_dir = os.path.join(os.path.dirname(__file__), "policies")

    return [
        # ---- 1. DAT-01: Read-only S3 (Live Attach) ----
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
                    "description": "GetObject on test bucket (should succeed)"
                },
                {
                    "action": "s3:PutObject",
                    "resource_arn": object_arn,
                    "context_entries": [],
                    "expected": "Denied",
                    "description": "PutObject on test bucket (implicitly denied — not in policy)"
                },
                {
                    "action": "s3:DeleteObject",
                    "resource_arn": object_arn,
                    "context_entries": [],
                    "expected": "Denied",
                    "expect_explicit_deny": True,
                    "description": "DeleteObject on test bucket (explicitly denied)"
                }
            ],
            "live_ops": {
                "allow": {"op": "get_object", "args": {"Bucket": None, "Key": "testfile.txt"}},
                "deny":  {"op": "delete_object", "args": {"Bucket": None, "Key": "testfile.txt"}}
            }
        },

        # ---- 2. DAT-02: Deny modification (Live Attach) ----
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
                "deny":  {"op": "put_object", "args": {"Bucket": None, "Key": "testfile.txt", "Body": b"test"}},
                "deny2": {"op": "delete_object", "args": {"Bucket": None, "Key": "testfile.txt"}}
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

        # ---- 4. IAM-04: Time-bounded access (Simulator) ----
        {
            "id": "IAM-04",
            "category": "IAM",
            "description": "Time-bounded developer access to S3",
            "policy_file": os.path.join(policy_dir, "policy_IAM04_timebound.json"),
            "method": "simulator",
            "tests": [
                {
                    "action": "s3:GetObject",
                    "resource_arn": object_arn,
                    "context_entries": [
                        {"ContextKeyName": "aws:CurrentTime", "ContextKeyValues": ["2026-08-26T12:00:00Z"], "ContextKeyType": "date"},
                        {"ContextKeyName": "aws:SourceIp", "ContextKeyValues": ["10.0.0.5"], "ContextKeyType": "ip"}
                    ],
                    "expected": "Allowed",
                    "description": "GetObject within time window + valid IP (should allow)"
                },
                {
                    "action": "s3:GetObject",
                    "resource_arn": object_arn,
                    "context_entries": [
                        {"ContextKeyName": "aws:CurrentTime", "ContextKeyValues": ["2026-08-26T23:00:00Z"], "ContextKeyType": "date"},
                        {"ContextKeyName": "aws:SourceIp", "ContextKeyValues": ["10.0.0.5"], "ContextKeyType": "ip"}
                    ],
                    "expected": "Denied",
                    "description": "GetObject outside time window (should deny)"
                },
                {
                    "action": "s3:DeleteObject",
                    "resource_arn": object_arn,
                    "context_entries": [
                        {"ContextKeyName": "aws:CurrentTime", "ContextKeyValues": ["2026-08-26T12:00:00Z"], "ContextKeyType": "date"},
                        {"ContextKeyName": "aws:SourceIp", "ContextKeyValues": ["10.0.0.5"], "ContextKeyType": "ip"}
                    ],
                    "expected": "Denied",
                    "expect_explicit_deny": True,
                    "description": "DeleteObject within time window (explicitly denied)"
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


# ============================================================
# HELPERS
# ============================================================

def load_policy(filepath, bucket_name):
    """Load a policy JSON file and replace {BUCKET} placeholder with the actual bucket name."""
    with open(filepath, "r", encoding="utf-8") as f:
        content = f.read()
    content = content.replace("{BUCKET}", bucket_name)
    return json.loads(content)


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


def run_simulator_test(iam_client, policy_doc, test, scenario_id, use_broad_allow=False):
    """Run a single test via the IAM Policy Simulator API, logging raw EvalDecision."""
    try:
        policy_inputs = [json.dumps(policy_doc)]
        # Attach broad Allow baseline when verifying explicitDeny statements so
        # AWS default-deny (implicitDeny) cannot mask a missing or broken Deny rule.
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
        # Preserve raw AWS decision: 'allowed', 'explicitDeny', or 'implicitDeny'
        actual = "Allowed" if eval_decision == "allowed" else "Denied"
        if use_broad_allow and test.get("expect_explicit_deny"):
            match = "Yes" if eval_decision == "explicitDeny" else "NO — MISMATCH (not explicitDeny)"
        else:
            match = "Yes" if actual == test["expected"] else "NO — MISMATCH"
        return actual, eval_decision, match

    except ClientError as e:
        return f"Error: {e.response['Error']['Code']}", "error", "Error"


def run_live_test(session, bucket_name, op_name, op_args):
    """Execute a single S3 operation using assumed-role credentials. Returns 'Allowed' or 'Denied'."""
    s3 = session.client("s3")
    args = dict(op_args)
    # Fill in bucket name
    if "Bucket" in args and args["Bucket"] is None:
        args["Bucket"] = bucket_name

    try:
        getattr(s3, op_name)(**args)
        return "Allowed"
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("AccessDenied", "403", "Forbidden"):
            return "Denied"
        # Some other error — still log it
        return f"Error ({code})"


# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="APT Framework Live Deployment Validation")
    parser.add_argument("--profile", required=True, help="AWS CLI profile name (e.g., apt-sandbox)")
    parser.add_argument("--account-id", required=True, help="Isolated sandbox AWS account ID (12 digits)")
    parser.add_argument("--bucket", required=True, help="Name of the disposable test S3 bucket")
    parser.add_argument("--role-name", default="APT-Test-Role", help="Name of the disposable test role")
    parser.add_argument("--broad-allow-baseline", action="store_true",
                        help="Pair explicit-deny simulator tests with a broad Allow * baseline to distinguish explicitDeny from implicitDeny")
    args = parser.parse_args()

    # Create boto3 session using the specified profile
    session = boto3.Session(profile_name=args.profile)
    iam = session.client("iam")
    sts = session.client("sts")

    role_arn = f"arn:aws:iam::{args.account_id}:role/{args.role_name}"
    scenarios = build_scenarios(args.bucket)
    output_csv = os.path.join(os.path.dirname(__file__), "live_validation_results.csv")

    print("=" * 70)
    print("APT Framework — Live Deployment Validation")
    print(f"Account:  {args.account_id}")
    print(f"Profile:  {args.profile}")
    print(f"Bucket:   {args.bucket}")
    print(f"Role:     {args.role_name}")
    print(f"Policies: {len(scenarios)} scenarios")
    print("=" * 70)

    confirm = input("\nType 'proceed' to start: ")
    if confirm.strip().lower() != "proceed":
        print("Aborting.")
        return

    with open(output_csv, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow([
            "Scenario ID", "Category", "Method", "Action Tested",
            "Test Description", "Expected", "Actual", "Raw EvalDecision", "Match"
        ])

        for scenario in scenarios:
            print(f"\n{'─' * 60}")
            print(f"Scenario: {scenario['id']} — {scenario['description']}")
            print(f"Method:   {scenario['method'].upper()}")
            print(f"{'─' * 60}")

            policy_doc = load_policy(scenario["policy_file"], args.bucket)

            # ---- METHOD A: SIMULATOR ----
            if scenario["method"] in ("simulator", "both"):
                for test in scenario["tests"]:
                    print(f"  [SIM] {test['description']}...")
                    actual, raw_dec, match = run_simulator_test(
                        iam, policy_doc, test, scenario["id"],
                        use_broad_allow=args.broad_allow_baseline
                    )
                    print(f"         Expected: {test['expected']} | Actual: {actual} ({raw_dec}) | Match: {match}")
                    writer.writerow([
                        scenario["id"], scenario["category"], "Simulator",
                        test["action"], test["description"],
                        test["expected"], actual, raw_dec, match
                    ])

            # ---- METHOD B: LIVE ATTACH ----
            if scenario["method"] in ("live", "both"):
                policy_name = f"apt-{scenario['id'].lower()}"

                # 1. Attach policy to role
                print(f"  [LIVE] Attaching policy '{policy_name}' to {args.role_name}...")
                iam.put_role_policy(
                    RoleName=args.role_name,
                    PolicyName=policy_name,
                    PolicyDocument=json.dumps(policy_doc)
                )
                print("  [LIVE] Waiting 10s for IAM propagation...")
                time.sleep(10)

                # 2. Assume the role
                try:
                    creds = sts.assume_role(
                        RoleArn=role_arn,
                        RoleSessionName=f"apt-test-{scenario['id'].lower()}"
                    )["Credentials"]

                    assumed_session = boto3.Session(
                        aws_access_key_id=creds["AccessKeyId"],
                        aws_secret_access_key=creds["SecretAccessKey"],
                        aws_session_token=creds["SessionToken"],
                        region_name=session.region_name or "us-east-1"
                    )

                    # 3. Also run simulator tests for this policy
                    for test in scenario["tests"]:
                        print(f"  [SIM]  {test['description']}...")
                        actual, raw_dec, match = run_simulator_test(
                            iam, policy_doc, test, scenario["id"],
                            use_broad_allow=args.broad_allow_baseline
                        )
                        print(f"         Expected: {test['expected']} | Actual: {actual} ({raw_dec}) | Match: {match}")
                        writer.writerow([
                            scenario["id"], scenario["category"], "Simulator",
                            test["action"], test["description"],
                            test["expected"], actual, raw_dec, match
                        ])

                    # 4. Run live S3 operations
                    live_ops = scenario.get("live_ops", {})
                    for op_label, op_def in live_ops.items():
                        op_name = op_def["op"]
                        op_args = op_def["args"]
                        expected = "Allowed" if op_label.startswith("allow") else "Denied"
                        desc = f"Live {op_name} (expected {expected})"
                        print(f"  [LIVE] {desc}...")
                        actual = run_live_test(assumed_session, args.bucket, op_name, op_args)
                        match = "Yes" if actual == expected else "NO — MISMATCH"
                        print(f"         Expected: {expected} | Actual: {actual} | Match: {match}")
                        writer.writerow([
                            scenario["id"], scenario["category"], "Live Attach",
                            f"s3:{op_name}", desc,
                            expected, actual, "live_api", match
                        ])

                except ClientError as e:
                    print(f"  [ERROR] Assume role failed: {e}")
                    writer.writerow([
                        scenario["id"], scenario["category"], "Live Attach",
                        "sts:AssumeRole", "Assume role attempt",
                        "N/A", f"Error: {e.response['Error']['Code']}", "Error"
                    ])

                # 5. Detach policy
                print(f"  [LIVE] Detaching policy '{policy_name}'...")
                try:
                    iam.delete_role_policy(RoleName=args.role_name, PolicyName=policy_name)
                except ClientError:
                    pass

    print(f"\n{'=' * 70}")
    print(f"DONE — Results written to: {output_csv}")
    print(f"{'=' * 70}")


if __name__ == "__main__":
    main()
