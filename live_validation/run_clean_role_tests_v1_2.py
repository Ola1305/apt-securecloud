"""
APT Framework — Clean-Slate AWS Live-Attach Validation Script (v1.2)
====================================================================
Implements ONLY approved tests 2A, 2B, 2C, and 2D against a brand-new
disposable IAM role ('APT-Clean-Test-Role') in the isolated 'apt-sandbox'
account (us-east-1).

Strict safety & isolation guarantees:
  1. Never modifies, detaches, or deletes existing 'APT-Test-Role',
     'IAM-04-TimeBound-Access', 'testfile.txt', or any historical CSV.
  2. Creates a brand-new clean role ('APT-Clean-Test-Role') with ZERO
     pre-existing inline or managed policies, and aborts if the role
     already exists.
  3. Uses a unique disposable S3 object ('apt-clean-<UTC>-<uuid8>.txt')
     strictly for this run and verifies original 'testfile.txt' ETag/size
     before and after execution.
  4. Uses DryRun=True on a nonexistent EC2 instance ID ('i-0000000000000000')
     for IAM-03 termination testing (zero real EC2 instances touched).
  5. Deletes ONLY what this run creates (temporary inline policies on
     APT-Clean-Test-Role, APT-Clean-Test-Role itself, and the unique
     disposable S3 object) in nested try/finally blocks and verifies absence.
  6. Writes results to overwrite-protected UTC-timestamped CSV (mode 'x')
     and full metadata/raw-output JSON log with secrets & IDs redacted.
"""

import argparse
import csv
import datetime
import json
import os
import platform
import subprocess
import time
import urllib.request
import uuid
import boto3
from botocore.exceptions import ClientError


CLEAN_ROLE_NAME = "APT-Clean-Test-Role"
FAKE_INSTANCE_ID = "i-00000000000000000"  # 17 hex characters (valid AWS long EC2 ID format, nonexistent)


def get_git_commit(repo_dir):
    try:
        return subprocess.check_output(
            ["git", "-C", repo_dir, "rev-parse", "HEAD"], text=True
        ).strip()
    except Exception:
        return "unknown"


def get_public_ip():
    with urllib.request.urlopen("https://checkip.amazonaws.com", timeout=10) as resp:
        return resp.read().decode("utf-8").strip()


def load_policy_template(filepath, bucket_name):
    with open(filepath, "r", encoding="utf-8") as f:
        return json.loads(f.read().replace("{BUCKET}", bucket_name))


def build_iam04_policy(bucket_name, start_iso, end_iso, cidr_list):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "APTpoliam041",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [
                    f"arn:aws:s3:::{bucket_name}",
                    f"arn:aws:s3:::{bucket_name}/*",
                ],
                "Condition": {
                    "DateGreaterThan": {"aws:CurrentTime": start_iso},
                    "DateLessThan": {"aws:CurrentTime": end_iso},
                    "IpAddress": {"aws:SourceIp": cidr_list},
                },
            },
            {
                "Sid": "APTpoliam042",
                "Effect": "Deny",
                "Action": ["s3:DeleteObject"],
                "Resource": f"arn:aws:s3:::{bucket_name}/*",
                "Condition": {
                    "DateGreaterThan": {"aws:CurrentTime": start_iso},
                    "DateLessThan": {"aws:CurrentTime": end_iso},
                    "IpAddress": {"aws:SourceIp": cidr_list},
                },
            },
        ],
    }


def build_dat02_companion_allow(bucket_name, disposable_key):
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "APTCleanDAT02CompanionAllowSingleDisposableObject",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
                "Resource": f"arn:aws:s3:::{bucket_name}/{disposable_key}",
            }
        ],
    }


def build_iam03_companion_allow():
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "APTCleanIAM03CompanionAllowDescribeAndDryRunTerminate",
                "Effect": "Allow",
                "Action": ["ec2:DescribeInstances", "ec2:TerminateInstances"],
                "Resource": "*",
            }
        ],
    }


def assume_clean_role(sts, role_arn, session_name):
    creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name="us-east-1",
    )


def call_s3_op(session, bucket_name, op_name, kwargs):
    s3 = session.client("s3")
    call_args = dict(kwargs)
    call_args["Bucket"] = bucket_name
    try:
        getattr(s3, op_name)(**call_args)
        return "Allowed", "HTTP_200"
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("AccessDenied", "403", "Forbidden"):
            return "Denied", code
        return f"Error ({code})", code


def call_ec2_describe(session):
    ec2 = session.client("ec2")
    try:
        ec2.describe_instances(MaxResults=5)
        return "Allowed", "HTTP_200"
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("UnauthorizedOperation", "AccessDenied", "403"):
            return "Denied", code
        return f"Error ({code})", code


def call_ec2_terminate_dryrun(session):
    ec2 = session.client("ec2")
    try:
        ec2.terminate_instances(InstanceIds=[FAKE_INSTANCE_ID], DryRun=True)
        return "Allowed", "UnexpectedSuccess"
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code == "UnauthorizedOperation":
            return "Denied", code
        if code in ("DryRunOperation", "InvalidInstanceID.NotFound"):
            return "Allowed", code
        return f"Error ({code})", code


def main():
    parser = argparse.ArgumentParser(description="APT Clean-Slate AWS Live-Attach Tests (2A-2D)")
    parser.add_argument("--profile", default="apt-sandbox", help="AWS CLI profile (default: apt-sandbox)")
    parser.add_argument("--bucket", default=None, help="Disposable apt-test* S3 bucket (auto-detected if unique)")
    parser.add_argument("--policy-dir", default=os.path.join(os.path.dirname(__file__), "policies_v1_1"))
    parser.add_argument("--repo-dir", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--out-dir", default=os.path.dirname(os.path.abspath(__file__)))
    parser.add_argument("--window-seconds", type=int, default=120, help="Live IAM-04 window duration in seconds")
    parser.add_argument("--only-2d", action="store_true", help="Run only Test 2D (IAM-03 Describe + DryRun Terminate) on a clean role")
    parser.add_argument("--yes", action="store_true", help="Skip interactive confirmation")
    args = parser.parse_args()

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    ts_compact = now_utc.strftime("%Y%m%dT%H%M%SZ")
    ts_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    git_commit = get_git_commit(args.repo_dir)

    suffix = "2D_" if args.only_2d else ""
    csv_path = os.path.join(args.out_dir, f"live_validation_results_v1.2_clean_role_{suffix}{ts_compact}.csv")
    log_path = os.path.join(args.out_dir, f"aws_v1_2_clean_role_{suffix}record_{ts_compact}.json")
    for p in (csv_path, log_path):
        if os.path.exists(p):
            raise FileExistsError(f"Refusing to overwrite existing artefact: {p}")

    session = boto3.Session(profile_name=args.profile, region_name="us-east-1")
    sts = session.client("sts")
    iam = session.client("iam")
    s3 = session.client("s3")

    ident = sts.get_caller_identity()
    caller_arn = ident["Arn"]
    acct_id = ident["Account"]

    buckets = [b["Name"] for b in s3.list_buckets()["Buckets"] if "apt-test" in b["Name"].lower()]
    if args.bucket:
        bucket_name = args.bucket
    elif len(buckets) == 1:
        bucket_name = buckets[0]
    else:
        raise RuntimeError(f"Ambiguous apt-test* bucket count ({len(buckets)}); specify --bucket.")

    # Abort if APT-Clean-Test-Role already exists
    try:
        iam.get_role(RoleName=CLEAN_ROLE_NAME)
        raise RuntimeError(f"Role '{CLEAN_ROLE_NAME}' already exists; aborting to preserve clean-slate guarantee.")
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise

    # Pre-flight snapshot of existing untouched artefacts
    orig_head = s3.head_object(Bucket=bucket_name, Key="testfile.txt")
    orig_etag = orig_head["ETag"]
    orig_size = orig_head["ContentLength"]
    existing_role_policies_before = sorted(iam.list_role_policies(RoleName="APT-Test-Role")["PolicyNames"])

    runner_ip = get_public_ip()
    disposable_key = f"apt-clean-{ts_compact}-{uuid.uuid4().hex[:8]}.txt"

    print("=" * 72)
    print("APT Clean-Slate AWS Live-Attach Validation (Tests 2A-2D)")
    print(f"Start UTC:        {ts_iso}")
    print(f"Git Commit:       {git_commit}")
    print(f"Python / boto3:   {platform.python_version()} / {boto3.__version__}")
    print(f"Profile / Region: {args.profile} / us-east-1")
    print("Account / Bucket: [redacted] / [redacted]")
    print("Runner IP:        [redacted]/32 (detected dynamically)")
    print(f"Clean Role:       {CLEAN_ROLE_NAME} (will be created fresh and deleted)")
    print(f"Disposable Key:   {disposable_key}")
    print(f"Preserved Files:  testfile.txt ({orig_size} B, ETag={orig_etag}) | APT-Test-Role ({existing_role_policies_before})")
    print("=" * 72)

    if not args.yes:
        ans = input("Type 'go' to execute clean-slate AWS tests 2A-2D: ")
        if ans.strip().lower() != "go":
            print("Aborted.")
            return

    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": caller_arn},
                "Action": "sts:AssumeRole",
            }
        ],
    }

    rows = []
    created_policies = []
    role_created = False
    obj_created = False
    cleanup_report = {
        "inline_policies_deleted": [],
        "clean_role_deleted_verified": False,
        "disposable_object_deleted_verified": False,
        "existing_testfile_untouched": False,
        "existing_apt_test_role_untouched": False,
    }

    try:
        # 1. Create unique disposable S3 object (skipped in --only-2d mode)
        if not args.only_2d:
            s3.put_object(Bucket=bucket_name, Key=disposable_key, Body=b"APT v1.2 clean-role disposable test object\n")
            s3.head_object(Bucket=bucket_name, Key=disposable_key)
            obj_created = True
            print(f"[SETUP] Created disposable S3 object '{disposable_key}'.")

        # 2. Create brand-new clean IAM role (zero policies)
        role_resp = iam.create_role(
            RoleName=CLEAN_ROLE_NAME,
            AssumeRolePolicyDocument=json.dumps(trust_policy),
            Description="Temporary clean-slate role for APT v1.2 live-attach tests (auto-deleted)",
        )
        role_arn = role_resp["Role"]["Arn"]
        role_created = True
        print(f"[SETUP] Created clean role '{CLEAN_ROLE_NAME}'. Waiting 12s for IAM propagation...")
        time.sleep(12)

        def attach_and_run(test_group, policy_map, test_fn):
            for pname, pdoc in policy_map.items():
                iam.put_role_policy(RoleName=CLEAN_ROLE_NAME, PolicyName=pname, PolicyDocument=json.dumps(pdoc))
                created_policies.append(pname)
            try:
                print(f"\n[{test_group}] Attached {list(policy_map.keys())}; waiting 10s for IAM propagation...")
                time.sleep(10)
                test_fn()
            finally:
                for pname in list(policy_map.keys()):
                    iam.delete_role_policy(RoleName=CLEAN_ROLE_NAME, PolicyName=pname)
                    if pname in created_policies:
                        created_policies.remove(pname)
                    cleanup_report["inline_policies_deleted"].append(pname)
                rem = iam.list_role_policies(RoleName=CLEAN_ROLE_NAME)["PolicyNames"]
                assert rem == [], f"Unexpected remaining inline policies on {CLEAN_ROLE_NAME}: {rem}"
                print(f"[{test_group}] Detached all temporary inline policies (remaining: {rem}).")

        if not args.only_2d:
            # ---- TEST 2A: IAM-04 Live Attach with exact RFC1918 10.0.0.0/8 ----
            w_start_2a = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
            w_end_2a = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=300)).strftime("%Y-%m-%dT%H:%M:%SZ")
            pol_2a = build_iam04_policy(bucket_name, w_start_2a, w_end_2a, ["10.0.0.0/8"])

            def run_2a():
                sess = assume_clean_role(sts, role_arn, "apt-clean-2a")
                actual, code = call_s3_op(sess, bucket_name, "get_object", {"Key": disposable_key})
                match = "Yes" if actual == "Denied" else "NO — MISMATCH"
                print(f"  [2A] s3:get_object (RFC1918 10.0.0.0/8 from public IP): Expected=Denied | Actual={actual} ({code}) | Match={match}")
                rows.append(["2A", "IAM-04", "Live Attach (Clean Role)", "s3:get_object",
                             "Exact RFC1918 10.0.0.0/8 blocks public runner IP inside valid UTC window",
                             "Denied", actual, code, match])

            attach_and_run("2A", {"apt-clean-iam04-rfc1918": pol_2a}, run_2a)

            # ---- TEST 2B: IAM-04 Live Attach with valid UTC window + runner /32 IP, then expiry ----
            t0 = datetime.datetime.now(datetime.timezone.utc)
            w_start_2b = (t0 - datetime.timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
            w_end_dt = t0 + datetime.timedelta(seconds=args.window_seconds)
            w_end_2b = w_end_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            pol_2b = build_iam04_policy(bucket_name, w_start_2b, w_end_2b, [f"{runner_ip}/32"])

            def run_2b():
                sess = assume_clean_role(sts, role_arn, "apt-clean-2b-in")
                act1, code1 = call_s3_op(sess, bucket_name, "get_object", {"Key": disposable_key})
                m1 = "Yes" if act1 == "Allowed" else "NO — MISMATCH"
                print(f"  [2B-1] s3:get_object (IN window {w_start_2b}..{w_end_2b}, runner /32): Expected=Allowed | Actual={act1} ({code1}) | Match={m1}")
                rows.append(["2B-1", "IAM-04", "Live Attach (Clean Role)", "s3:get_object",
                             f"GetObject inside live UTC window ({w_start_2b} to {w_end_2b}) with runner /32 IP",
                             "Allowed", act1, code1, m1])

                act2, code2 = call_s3_op(sess, bucket_name, "delete_object", {"Key": disposable_key})
                m2 = "Yes" if act2 == "Denied" else "NO — MISMATCH"
                print(f"  [2B-2] s3:delete_object (IN window, explicit Deny): Expected=Denied | Actual={act2} ({code2}) | Match={m2}")
                rows.append(["2B-2", "IAM-04", "Live Attach (Clean Role)", "s3:delete_object",
                             "DeleteObject inside live UTC window (explicitly denied by IAM-04)",
                             "Denied", act2, code2, m2])

                wait_s = max(0, int((w_end_dt - datetime.datetime.now(datetime.timezone.utc)).total_seconds()) + 15)
                print(f"  [2B-3] Waiting {wait_s}s until UTC window expires ({w_end_2b} + 15s buffer)...")
                time.sleep(wait_s)
                sess_after = assume_clean_role(sts, role_arn, "apt-clean-2b-after")
                act3, code3 = call_s3_op(sess_after, bucket_name, "get_object", {"Key": disposable_key})
                m3 = "Yes" if act3 == "Denied" else "NO — MISMATCH"
                print(f"  [2B-3] s3:get_object (AFTER window expiry): Expected=Denied | Actual={act3} ({code3}) | Match={m3}")
                rows.append(["2B-3", "IAM-04", "Live Attach (Clean Role)", "s3:get_object",
                             f"GetObject after live UTC window expiry ({w_end_2b} + 15s)",
                             "Denied", act3, code3, m3])

            attach_and_run("2B", {"apt-clean-iam04-live-window": pol_2b}, run_2b)

            # ---- TEST 2C: DAT-02 Allow-Path + Explicit-Deny Live Attach ----
            pol_dat02 = load_policy_template(os.path.join(args.policy_dir, "policy_DAT02_deny_modify.json"), bucket_name)
            pol_dat02_allow = build_dat02_companion_allow(bucket_name, disposable_key)

            def run_2c():
                sess = assume_clean_role(sts, role_arn, "apt-clean-2c")
                a1, c1 = call_s3_op(sess, bucket_name, "get_object", {"Key": disposable_key})
                m1 = "Yes" if a1 == "Allowed" else "NO — MISMATCH"
                print(f"  [2C-1] s3:get_object (DAT-02 Allow-path): Expected=Allowed | Actual={a1} ({c1}) | Match={m1}")
                rows.append(["2C-1", "DAT-02", "Live Attach (Clean Role)", "s3:get_object",
                             "Allow-path GetObject on disposable object alongside DAT-02 Deny policy",
                             "Allowed", a1, c1, m1])

                a2, c2 = call_s3_op(sess, bucket_name, "put_object", {"Key": disposable_key, "Body": b"overwrite-attempt"})
                m2 = "Yes" if a2 == "Denied" else "NO — MISMATCH"
                print(f"  [2C-2] s3:put_object (DAT-02 explicit Deny vs companion Allow): Expected=Denied | Actual={a2} ({c2}) | Match={m2}")
                rows.append(["2C-2", "DAT-02", "Live Attach (Clean Role)", "s3:put_object",
                             "Explicit Deny PutObject overriding scoped companion Allow on disposable object",
                             "Denied", a2, c2, m2])

                a3, c3 = call_s3_op(sess, bucket_name, "delete_object", {"Key": disposable_key})
                m3 = "Yes" if a3 == "Denied" else "NO — MISMATCH"
                print(f"  [2C-3] s3:delete_object (DAT-02 explicit Deny vs companion Allow): Expected=Denied | Actual={a3} ({c3}) | Match={m3}")
                rows.append(["2C-3", "DAT-02", "Live Attach (Clean Role)", "s3:delete_object",
                             "Explicit Deny DeleteObject overriding scoped companion Allow on disposable object",
                             "Denied", a3, c3, m3])

            attach_and_run("2C", {"apt-clean-dat02-deny": pol_dat02, "apt-clean-dat02-companion": pol_dat02_allow}, run_2c)

        # ---- TEST 2D: IAM-03 Allow-Path + DryRun Explicit-Deny Live Attach ----
        pol_iam03 = load_policy_template(os.path.join(args.policy_dir, "policy_IAM03_deny_terminate.json"), bucket_name)
        pol_iam03_allow = build_iam03_companion_allow()

        def run_2d():
            sess = assume_clean_role(sts, role_arn, "apt-clean-2d")
            a1, c1 = call_ec2_describe(sess)
            m1 = "Yes" if a1 == "Allowed" else "NO — MISMATCH"
            print(f"  [2D-1] ec2:describe_instances (IAM-03 Allow-path): Expected=Allowed | Actual={a1} ({c1}) | Match={m1}")
            rows.append(["2D-1", "IAM-03", "Live Attach (Clean Role)", "ec2:DescribeInstances",
                         "Allow-path read-only DescribeInstances alongside IAM-03 Deny policy",
                         "Allowed", a1, c1, m1])

            a2, c2 = call_ec2_terminate_dryrun(sess)
            m2 = "Yes" if (a2 == "Denied" and c2 == "UnauthorizedOperation") else "NO — MISMATCH"
            print(f"  [2D-2] ec2:terminate_instances(DryRun=True) (IAM-03 explicit Deny): Expected=Denied(UnauthorizedOperation) | Actual={a2} ({c2}) | Match={m2}")
            rows.append(["2D-2", "IAM-03", "Live Attach (Clean Role)", "ec2:TerminateInstances (DryRun)",
                         "Explicit Deny TerminateInstances (DryRun=True on nonexistent ID) overriding companion Allow",
                         "Denied", a2, c2, m2])

        attach_and_run("2D", {"apt-clean-iam03-deny": pol_iam03, "apt-clean-iam03-companion": pol_iam03_allow}, run_2d)

    finally:
        print("\n[CLEANUP] Executing strict cleanup of ONLY resources created by this run...")
        if role_created:
            for pname in list(created_policies):
                try:
                    iam.delete_role_policy(RoleName=CLEAN_ROLE_NAME, PolicyName=pname)
                    cleanup_report["inline_policies_deleted"].append(pname)
                except ClientError:
                    pass
            # Also sweep any leftover inline policy on CLEAN_ROLE_NAME only
            for pname in iam.list_role_policies(RoleName=CLEAN_ROLE_NAME)["PolicyNames"]:
                iam.delete_role_policy(RoleName=CLEAN_ROLE_NAME, PolicyName=pname)
            iam.delete_role(RoleName=CLEAN_ROLE_NAME)
            try:
                iam.get_role(RoleName=CLEAN_ROLE_NAME)
            except ClientError as e:
                if e.response["Error"]["Code"] == "NoSuchEntity":
                    cleanup_report["clean_role_deleted_verified"] = True
                    print(f"[VERIFY] Confirmed '{CLEAN_ROLE_NAME}' deleted (NoSuchEntity).")

        if obj_created:
            s3.delete_object(Bucket=bucket_name, Key=disposable_key)
            try:
                s3.head_object(Bucket=bucket_name, Key=disposable_key)
            except ClientError as e:
                if e.response["Error"]["Code"] in ("404", "NoSuchKey", "NotFound"):
                    cleanup_report["disposable_object_deleted_verified"] = True
                    print(f"[VERIFY] Confirmed disposable object '{disposable_key}' deleted (HTTP 404).")

        post_head = s3.head_object(Bucket=bucket_name, Key="testfile.txt")
        cleanup_report["existing_testfile_untouched"] = (
            post_head["ETag"] == orig_etag and post_head["ContentLength"] == orig_size
        )
        existing_role_policies_after = sorted(iam.list_role_policies(RoleName="APT-Test-Role")["PolicyNames"])
        cleanup_report["existing_apt_test_role_untouched"] = (
            existing_role_policies_after == existing_role_policies_before
        )
        print(f"[VERIFY] Existing testfile.txt untouched: {cleanup_report['existing_testfile_untouched']}")
        print(f"[VERIFY] Existing APT-Test-Role untouched: {cleanup_report['existing_apt_test_role_untouched']} ({existing_role_policies_after})")

    end_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(csv_path, "x", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["Test ID", "Scenario", "Method", "Action Tested", "Description", "Expected", "Actual", "AWS Response Code", "Match"])
        w.writerows(rows)

    record = {
        "start_utc": ts_iso,
        "end_utc": end_iso,
        "git_commit": git_commit,
        "python_version": platform.python_version(),
        "boto3_version": boto3.__version__,
        "profile": args.profile,
        "region": "us-east-1",
        "account": "[redacted]",
        "bucket": "[redacted]",
        "runner_ip": "[redacted]/32",
        "clean_role_name": CLEAN_ROLE_NAME,
        "disposable_key": disposable_key,
        "matched": sum(1 for r in rows if r[-1] == "Yes"),
        "total": len(rows),
        "rows": rows,
        "cleanup": cleanup_report,
    }
    with open(log_path, "x", encoding="utf-8") as f:
        json.dump(record, f, indent=2)

    print(f"\nDONE — Matched {record['matched']}/{record['total']} | CSV: {csv_path} | Record: {log_path}")


if __name__ == "__main__":
    main()
