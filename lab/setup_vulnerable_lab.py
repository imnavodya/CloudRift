#!/usr/bin/env python3
"""
CloudRift Lab — Sets up an intentionally vulnerable IAM environment
for testing and demonstrating CloudRift.

WARNING: This creates real IAM resources with known misconfigurations.
         Only run this in a dedicated test/lab AWS account.
         Run teardown_lab.py when done to clean up.

Usage:
    python3 setup_vulnerable_lab.py --profile <your-profile>

What it creates:
    Users:
    - cloudrift-scanner     → Read-only IAM access (runs CloudRift)
    - lab-developer         → iam:PassRole + Lambda perms (cross-service escalation)
    - lab-audit-user        → iam:AttachUserPolicy (direct escalation)
    - lab-deploy-user       → iam:CreatePolicyVersion (policy version escalation)
    - lab-readonly-user     → ReadOnlyAccess only (clean — no escalation)

    Roles:
    - lab-admin-role        → AdministratorAccess (escalation target)
    - lab-lambda-role       → Lambda execution role with S3 + Secrets access
    - lab-dev-role          → Can assume lab-admin-role (role chain)

    Groups:
    - lab-developers        → Group with overprivileged inline policy

    Policies:
    - lab-developer-policy  → PassRole + Lambda + Logs
    - lab-deploy-policy     → CreatePolicyVersion + SetDefaultPolicyVersion
    - lab-scanner-policy    → IAM read-only for CloudRift
"""

import argparse
import json
import sys
import time

import boto3
from botocore.exceptions import ClientError


def get_account_id(session):
    return session.client("sts").get_caller_identity()["Account"]


def create_policy(iam, name, document, account_id):
    arn = f"arn:aws:iam::{account_id}:policy/{name}"
    try:
        iam.get_policy(PolicyArn=arn)
        print(f"  [exists] Policy {name}")
        return arn
    except ClientError:
        pass
    resp = iam.create_policy(
        PolicyName=name,
        PolicyDocument=json.dumps(document),
        Description=f"CloudRift lab policy — {name}",
    )
    print(f"  [created] Policy {name}")
    return resp["Policy"]["Arn"]


def create_user(iam, name):
    try:
        iam.get_user(UserName=name)
        print(f"  [exists] User {name}")
    except ClientError:
        iam.create_user(UserName=name)
        print(f"  [created] User {name}")


def create_role(iam, name, trust_policy, description=""):
    try:
        iam.get_role(RoleName=name)
        print(f"  [exists] Role {name}")
    except ClientError:
        iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=json.dumps(trust_policy),
            Description=description,
        )
        print(f"  [created] Role {name}")


def create_group(iam, name):
    try:
        iam.get_group(GroupName=name)
        print(f"  [exists] Group {name}")
    except ClientError:
        iam.create_group(GroupName=name)
        print(f"  [created] Group {name}")


def setup(profile):
    session = boto3.Session(profile_name=profile)
    iam = session.client("iam")
    account_id = get_account_id(session)

    print(f"\n[*] Setting up CloudRift lab in account {account_id}")
    print(f"[*] Profile: {profile}\n")

    # --- Policies ---
    print("[*] Creating policies...")

    scanner_policy_arn = create_policy(iam, "lab-scanner-policy", {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["iam:List*", "iam:Get*", "sts:GetCallerIdentity"],
            "Resource": "*",
        }],
    }, account_id)

    developer_policy_arn = create_policy(iam, "lab-developer-policy", {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "iam:PassRole",
                "lambda:CreateFunction",
                "lambda:InvokeFunction",
                "lambda:UpdateFunctionCode",
                "logs:CreateLogGroup",
                "logs:CreateLogStream",
                "logs:PutLogEvents",
            ],
            "Resource": "*",
        }],
    }, account_id)

    deploy_policy_arn = create_policy(iam, "lab-deploy-policy", {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "iam:CreatePolicyVersion",
                "iam:SetDefaultPolicyVersion",
                "iam:ListPolicyVersions",
            ],
            "Resource": "*",
        }],
    }, account_id)

    dev_role_policy_arn = create_policy(iam, "lab-dev-role-policy", {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["sts:AssumeRole", "ec2:Describe*", "s3:List*"],
            "Resource": "*",
        }],
    }, account_id)

    # --- Users ---
    print("\n[*] Creating users...")

    create_user(iam, "cloudrift-scanner")
    iam.attach_user_policy(UserName="cloudrift-scanner", PolicyArn=scanner_policy_arn)

    create_user(iam, "lab-developer")
    iam.attach_user_policy(UserName="lab-developer", PolicyArn=developer_policy_arn)

    create_user(iam, "lab-audit-user")
    iam.put_user_policy(
        UserName="lab-audit-user",
        PolicyName="audit-inline-escalation",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "iam:AttachUserPolicy",
                "Resource": "*",
            }],
        }),
    )
    print(f"  [attached] Inline policy on lab-audit-user")

    create_user(iam, "lab-deploy-user")
    iam.attach_user_policy(UserName="lab-deploy-user", PolicyArn=deploy_policy_arn)

    create_user(iam, "lab-readonly-user")
    iam.attach_user_policy(
        UserName="lab-readonly-user",
        PolicyArn="arn:aws:iam::aws:policy/ReadOnlyAccess",
    )

    # --- Roles ---
    print("\n[*] Creating roles...")

    account_trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
            "Action": "sts:AssumeRole",
        }],
    }

    lambda_trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }

    create_role(iam, "lab-admin-role", account_trust, "Admin role — escalation target")
    iam.attach_role_policy(
        RoleName="lab-admin-role",
        PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess",
    )

    create_role(iam, "lab-lambda-role", lambda_trust, "Lambda execution role with secrets access")
    iam.attach_role_policy(
        RoleName="lab-lambda-role",
        PolicyArn="arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
    )
    iam.put_role_policy(
        RoleName="lab-lambda-role",
        PolicyName="secrets-access",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["secretsmanager:GetSecretValue", "ssm:GetParameter"],
                "Resource": "*",
            }],
        }),
    )
    print(f"  [attached] Inline secrets policy on lab-lambda-role")

    create_role(iam, "lab-dev-role", account_trust, "Dev role — can chain to admin")
    iam.attach_role_policy(RoleName="lab-dev-role", PolicyArn=dev_role_policy_arn)

    # --- Groups ---
    print("\n[*] Creating groups...")

    create_group(iam, "lab-developers")
    iam.put_group_policy(
        GroupName="lab-developers",
        PolicyName="dev-group-overprivileged",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": [
                    "iam:AddUserToGroup",
                    "ec2:*",
                    "s3:*",
                ],
                "Resource": "*",
            }],
        }),
    )
    print(f"  [attached] Overprivileged inline policy on lab-developers")

    iam.add_user_to_group(GroupName="lab-developers", UserName="lab-developer")
    print(f"  [added] lab-developer to lab-developers group")

    # --- Create access key for scanner ---
    print("\n[*] Creating access key for cloudrift-scanner...")
    try:
        keys = iam.list_access_keys(UserName="cloudrift-scanner")
        for key in keys["AccessKeyMetadata"]:
            iam.delete_access_key(
                UserName="cloudrift-scanner", AccessKeyId=key["AccessKeyId"]
            )
        key = iam.create_access_key(UserName="cloudrift-scanner")["AccessKey"]
        print(f"\n{'='*60}")
        print(f"  Scanner credentials (save these!):")
        print(f"  Access Key ID:     {key['AccessKeyId']}")
        print(f"  Secret Access Key: {key['SecretAccessKey']}")
        print(f"{'='*60}")
        print(f"\n  Configure with:")
        print(f"  aws configure --profile cloudrift-scanner")
        print(f"  (paste the keys above when prompted)\n")
    except ClientError as e:
        print(f"  [!] Could not create access key: {e}")

    print("[+] Lab setup complete!")
    print(f"[+] Account: {account_id}")
    print(f"[+] Created: 5 users, 3 roles, 1 group, 4 policies")
    print(f"\n[*] Run CloudRift with:")
    print(f"    python3 cloudrift.py --profile cloudrift-scanner")
    print(f"\n[*] When done, clean up with:")
    print(f"    python3 lab/teardown_lab.py --profile {profile}\n")


def main():
    parser = argparse.ArgumentParser(description="Set up CloudRift vulnerable IAM lab")
    parser.add_argument("--profile", required=True, help="AWS CLI profile with admin access")
    args = parser.parse_args()
    setup(args.profile)


if __name__ == "__main__":
    main()
