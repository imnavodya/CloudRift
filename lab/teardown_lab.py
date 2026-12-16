#!/usr/bin/env python3
"""
CloudRift Lab — Tears down the vulnerable IAM lab environment.
Removes all users, roles, groups, and policies created by setup_vulnerable_lab.py.

Usage:
    python3 teardown_lab.py --profile <your-profile>
"""

import argparse
import json
import sys

import boto3
from botocore.exceptions import ClientError


LAB_USERS = [
    "cloudrift-scanner",
    "lab-developer",
    "lab-audit-user",
    "lab-deploy-user",
    "lab-readonly-user",
]

LAB_ROLES = [
    "lab-admin-role",
    "lab-lambda-role",
    "lab-dev-role",
]

LAB_GROUPS = [
    "lab-developers",
]

LAB_POLICIES = [
    "lab-scanner-policy",
    "lab-developer-policy",
    "lab-deploy-policy",
    "lab-dev-role-policy",
]


def safe(func, *args, **kwargs):
    try:
        func(*args, **kwargs)
        return True
    except ClientError:
        return False


def teardown(profile):
    session = boto3.Session(profile_name=profile)
    iam = session.client("iam")
    account_id = session.client("sts").get_caller_identity()["Account"]

    print(f"\n[*] Tearing down CloudRift lab in account {account_id}")
    print(f"[*] Profile: {profile}\n")

    # Remove users from groups first
    print("[*] Removing users from groups...")
    for group in LAB_GROUPS:
        try:
            members = iam.get_group(GroupName=group).get("Users", [])
            for user in members:
                safe(iam.remove_user_from_group,
                     GroupName=group, UserName=user["UserName"])
                print(f"  [removed] {user['UserName']} from {group}")
        except ClientError:
            pass

    # Delete users
    print("\n[*] Deleting users...")
    for user in LAB_USERS:
        try:
            iam.get_user(UserName=user)
        except ClientError:
            continue

        # Remove access keys
        try:
            keys = iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
            for key in keys:
                safe(iam.delete_access_key,
                     UserName=user, AccessKeyId=key["AccessKeyId"])
        except ClientError:
            pass

        # Detach managed policies
        try:
            policies = iam.list_attached_user_policies(UserName=user)["AttachedPolicies"]
            for p in policies:
                safe(iam.detach_user_policy, UserName=user, PolicyArn=p["PolicyArn"])
        except ClientError:
            pass

        # Delete inline policies
        try:
            inline = iam.list_user_policies(UserName=user)["PolicyNames"]
            for name in inline:
                safe(iam.delete_user_policy, UserName=user, PolicyName=name)
        except ClientError:
            pass

        # Delete login profile
        safe(iam.delete_login_profile, UserName=user)

        safe(iam.delete_user, UserName=user)
        print(f"  [deleted] User {user}")

    # Delete roles
    print("\n[*] Deleting roles...")
    for role in LAB_ROLES:
        try:
            iam.get_role(RoleName=role)
        except ClientError:
            continue

        # Detach managed policies
        try:
            policies = iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]
            for p in policies:
                safe(iam.detach_role_policy, RoleName=role, PolicyArn=p["PolicyArn"])
        except ClientError:
            pass

        # Delete inline policies
        try:
            inline = iam.list_role_policies(RoleName=role)["PolicyNames"]
            for name in inline:
                safe(iam.delete_role_policy, RoleName=role, PolicyName=name)
        except ClientError:
            pass

        safe(iam.delete_role, RoleName=role)
        print(f"  [deleted] Role {role}")

    # Delete groups
    print("\n[*] Deleting groups...")
    for group in LAB_GROUPS:
        try:
            iam.get_group(GroupName=group)
        except ClientError:
            continue

        # Delete inline policies
        try:
            inline = iam.list_group_policies(GroupName=group)["PolicyNames"]
            for name in inline:
                safe(iam.delete_group_policy, GroupName=group, PolicyName=name)
        except ClientError:
            pass

        # Detach managed policies
        try:
            policies = iam.list_attached_group_policies(GroupName=group)["AttachedPolicies"]
            for p in policies:
                safe(iam.detach_group_policy, GroupName=group, PolicyArn=p["PolicyArn"])
        except ClientError:
            pass

        safe(iam.delete_group, GroupName=group)
        print(f"  [deleted] Group {group}")

    # Delete custom policies
    print("\n[*] Deleting policies...")
    for policy_name in LAB_POLICIES:
        arn = f"arn:aws:iam::{account_id}:policy/{policy_name}"
        try:
            iam.get_policy(PolicyArn=arn)
        except ClientError:
            continue

        # Delete non-default versions
        try:
            versions = iam.list_policy_versions(PolicyArn=arn)["Versions"]
            for v in versions:
                if not v["IsDefaultVersion"]:
                    safe(iam.delete_policy_version,
                         PolicyArn=arn, VersionId=v["VersionId"])
        except ClientError:
            pass

        safe(iam.delete_policy, PolicyArn=arn)
        print(f"  [deleted] Policy {policy_name}")

    print(f"\n[+] Lab teardown complete!")
    print(f"[+] Account {account_id} cleaned up.\n")


def main():
    parser = argparse.ArgumentParser(description="Tear down CloudRift vulnerable IAM lab")
    parser.add_argument("--profile", required=True, help="AWS CLI profile with admin access")
    args = parser.parse_args()
    teardown(args.profile)


if __name__ == "__main__":
    main()
