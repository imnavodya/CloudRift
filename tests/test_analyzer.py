"""
Test the analyzer with mock IAM data — no AWS account needed.
Demonstrates how CloudRift detects escalation paths.
"""

import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cloudrift.core.analyzer import Analyzer
from cloudrift.output.console import ConsoleOutput
from cloudrift.output.json_output import JSONOutput


def build_mock_iam_data():
    """
    Simulates an AWS account with realistic IAM misconfigurations:

    - dev-user: Has iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction
                → Can create Lambda with admin role (CRITICAL cross-service)
    - audit-user: Has iam:AttachUserPolicy on *
                  → Can attach AdministratorAccess to themselves (CRITICAL direct)
    - readonly-user: Clean, no escalation paths
    - deploy-role: Has iam:CreatePolicyVersion
                   → Can create a new admin policy version (CRITICAL direct)
    - dev-role: Has sts:AssumeRole on admin-role + trust allows it
                → Can assume admin-role (CRITICAL role chain)
    - admin-role: Full admin, trust allows dev-role
    """
    return {
        "account_id": "123456789012",
        "users": [
            {
                "UserName": "dev-user",
                "Arn": "arn:aws:iam::123456789012:user/dev-user",
                "UserId": "AIDA1234567890DEV",
                "has_mfa": False,
                "has_console_access": True,
                "access_keys": [{"AccessKeyId": "AKIA_DEV", "Status": "Active"}],
                "groups": [],
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::123456789012:policy/DevLambdaPolicy"},
                ],
                "inline_policies": [],
            },
            {
                "UserName": "audit-user",
                "Arn": "arn:aws:iam::123456789012:user/audit-user",
                "UserId": "AIDA1234567890AUD",
                "has_mfa": True,
                "has_console_access": True,
                "access_keys": [],
                "groups": [{"GroupName": "auditors"}],
                "attached_policies": [],
                "inline_policies": [
                    {
                        "PolicyName": "AuditInline",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": "iam:AttachUserPolicy",
                                    "Resource": "*",
                                }
                            ],
                        },
                    }
                ],
            },
            {
                "UserName": "readonly-user",
                "Arn": "arn:aws:iam::123456789012:user/readonly-user",
                "UserId": "AIDA1234567890RO",
                "has_mfa": True,
                "has_console_access": True,
                "access_keys": [],
                "groups": [],
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
                ],
                "inline_policies": [],
            },
        ],
        "roles": [
            {
                "RoleName": "deploy-role",
                "Arn": "arn:aws:iam::123456789012:role/deploy-role",
                "RoleId": "AROA1234567890DEPLOY",
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "codebuild.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "attached_policies": [],
                "inline_policies": [
                    {
                        "PolicyName": "DeployInline",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": [
                                        "iam:CreatePolicyVersion",
                                        "iam:SetDefaultPolicyVersion",
                                    ],
                                    "Resource": "*",
                                }
                            ],
                        },
                    }
                ],
            },
            {
                "RoleName": "dev-role",
                "Arn": "arn:aws:iam::123456789012:role/dev-role",
                "RoleId": "AROA1234567890DEVROLE",
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {
                                "AWS": "arn:aws:iam::123456789012:root"
                            },
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::123456789012:policy/DevRolePolicy"},
                ],
                "inline_policies": [],
            },
            {
                "RoleName": "admin-role",
                "Arn": "arn:aws:iam::123456789012:role/admin-role",
                "RoleId": "AROA1234567890ADMIN",
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {
                                "AWS": "arn:aws:iam::123456789012:root"
                            },
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
                ],
                "inline_policies": [],
            },
        ],
        "groups": [
            {
                "GroupName": "auditors",
                "Arn": "arn:aws:iam::123456789012:group/auditors",
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::aws:policy/SecurityAudit"},
                ],
                "inline_policies": [],
                "members": [
                    {"UserName": "audit-user"},
                ],
            },
        ],
        "policies": {
            "arn:aws:iam::123456789012:policy/DevLambdaPolicy": {
                "Arn": "arn:aws:iam::123456789012:policy/DevLambdaPolicy",
                "PolicyName": "DevLambdaPolicy",
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "iam:PassRole",
                                "lambda:CreateFunction",
                                "lambda:InvokeFunction",
                                "lambda:UpdateFunctionCode",
                                "logs:*",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
                "IsAWSManaged": False,
            },
            "arn:aws:iam::123456789012:policy/DevRolePolicy": {
                "Arn": "arn:aws:iam::123456789012:policy/DevRolePolicy",
                "PolicyName": "DevRolePolicy",
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "sts:AssumeRole",
                                "ec2:Describe*",
                                "s3:List*",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
                "IsAWSManaged": False,
            },
            "arn:aws:iam::aws:policy/AdministratorAccess": {
                "Arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                "PolicyName": "AdministratorAccess",
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "*",
                            "Resource": "*",
                        }
                    ],
                },
                "IsAWSManaged": True,
            },
            "arn:aws:iam::aws:policy/ReadOnlyAccess": {
                "Arn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
                "PolicyName": "ReadOnlyAccess",
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "acm:Describe*",
                                "acm:Get*",
                                "acm:List*",
                                "s3:Get*",
                                "s3:List*",
                                "ec2:Describe*",
                                "iam:Get*",
                                "iam:List*",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
                "IsAWSManaged": True,
            },
            "arn:aws:iam::aws:policy/SecurityAudit": {
                "Arn": "arn:aws:iam::aws:policy/SecurityAudit",
                "PolicyName": "SecurityAudit",
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "iam:Get*",
                                "iam:List*",
                                "cloudtrail:*",
                                "config:*",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
                "IsAWSManaged": True,
            },
        },
    }


def main():
    print("=" * 60)
    print("  CloudRift — Test with Mock IAM Data")
    print("=" * 60)
    print()

    iam_data = build_mock_iam_data()

    print(f"[*] Mock account: {iam_data['account_id']}")
    print(f"[*] Users: {len(iam_data['users'])}")
    print(f"[*] Roles: {len(iam_data['roles'])}")
    print(f"[*] Groups: {len(iam_data['groups'])}")
    print()

    analyzer = Analyzer(iam_data)
    findings = analyzer.analyze()

    account_info = {
        "account_id": iam_data["account_id"],
        "caller_arn": "arn:aws:iam::123456789012:user/scanner",
    }

    console = ConsoleOutput(no_color=False)
    console.render(findings, account_info, 0.42)

    print()
    print("=" * 60)
    print("  Graph Statistics")
    print("=" * 60)
    graph = analyzer.get_graph()
    stats = graph.stats()
    print(f"  Nodes: {stats['nodes']}")
    print(f"  Edges: {stats['edges']}")
    print(f"  Admin nodes: {stats['admin_nodes']}")
    print()

    dot = graph.to_dot()
    dot_path = "/tmp/claude-1000/s/125821859485/scratchpad/cloudrift_test_graph.dot"
    os.makedirs(os.path.dirname(dot_path), exist_ok=True)
    with open(dot_path, "w") as f:
        f.write(dot)
    print(f"  Graph DOT file: {dot_path}")
    print()

    return len(findings)


if __name__ == "__main__":
    count = main()
    print(f"Test complete: {count} findings detected.")
