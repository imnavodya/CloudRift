"""
Mock IAM data for demonstration and testing.
Simulates an AWS account with realistic IAM misconfigurations.
"""


def build_mock_iam_data():
    """
    Returns a mock IAM dataset with these escalation paths:

    - dev-user: iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction
                -> CRITICAL cross-service via Lambda
    - audit-user: iam:AttachUserPolicy on *
                  -> CRITICAL direct escalation
    - readonly-user: Clean, no escalation paths
    - deploy-role: iam:CreatePolicyVersion + iam:SetDefaultPolicyVersion
                   -> CRITICAL direct escalation
    - dev-role: sts:AssumeRole on admin-role (trust allows it)
                -> CRITICAL role chain
    - admin-role: Full admin (*:* on *)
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
