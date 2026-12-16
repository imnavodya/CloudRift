"""
Built-in demo environment for CloudRift.

Simulates a realistic AWS account (Acme Corp) with common IAM
misconfigurations found during real security assessments.
Run with: python3 cloudrift.py --demo
"""


def build_demo_environment():
    """
    Simulates Acme Corp's AWS account with 6 users, 4 roles, 2 groups,
    and multiple privilege escalation paths across all categories.
    """
    account_id = "491578032104"

    return {
        "account_id": account_id,
        "users": [
            {
                "UserName": "sarah.chen",
                "Arn": f"arn:aws:iam::{account_id}:user/sarah.chen",
                "UserId": "AIDA491578SARAHCHEN",
                "has_mfa": True,
                "has_console_access": True,
                "access_keys": [{"AccessKeyId": "AKIA49157SARAH", "Status": "Active"}],
                "groups": [{"GroupName": "platform-engineers"}],
                "attached_policies": [
                    {"PolicyArn": f"arn:aws:iam::{account_id}:policy/PlatformDeployPolicy"},
                ],
                "inline_policies": [],
            },
            {
                "UserName": "james.kumar",
                "Arn": f"arn:aws:iam::{account_id}:user/james.kumar",
                "UserId": "AIDA491578JAMESKUMAR",
                "has_mfa": False,
                "has_console_access": True,
                "access_keys": [{"AccessKeyId": "AKIA49157JAMES", "Status": "Active"}],
                "groups": [{"GroupName": "developers"}],
                "attached_policies": [
                    {"PolicyArn": f"arn:aws:iam::{account_id}:policy/DevLambdaAccess"},
                ],
                "inline_policies": [],
            },
            {
                "UserName": "mike.ops",
                "Arn": f"arn:aws:iam::{account_id}:user/mike.ops",
                "UserId": "AIDA491578MIKEOPS",
                "has_mfa": True,
                "has_console_access": True,
                "access_keys": [],
                "groups": [],
                "attached_policies": [],
                "inline_policies": [
                    {
                        "PolicyName": "OpsInlinePolicy",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": [
                                        "iam:AttachUserPolicy",
                                        "iam:AttachRolePolicy",
                                    ],
                                    "Resource": "*",
                                }
                            ],
                        },
                    }
                ],
            },
            {
                "UserName": "ci-deploy-user",
                "Arn": f"arn:aws:iam::{account_id}:user/ci-deploy-user",
                "UserId": "AIDA491578CIDEPLOY",
                "has_mfa": False,
                "has_console_access": False,
                "access_keys": [{"AccessKeyId": "AKIA49157CIDEP", "Status": "Active"}],
                "groups": [],
                "attached_policies": [
                    {"PolicyArn": f"arn:aws:iam::{account_id}:policy/CIDeployPolicy"},
                ],
                "inline_policies": [],
            },
            {
                "UserName": "intern.access",
                "Arn": f"arn:aws:iam::{account_id}:user/intern.access",
                "UserId": "AIDA491578INTERN",
                "has_mfa": False,
                "has_console_access": True,
                "access_keys": [],
                "groups": [{"GroupName": "developers"}],
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
                ],
                "inline_policies": [],
            },
            {
                "UserName": "backup-svc",
                "Arn": f"arn:aws:iam::{account_id}:user/backup-svc",
                "UserId": "AIDA491578BACKUP",
                "has_mfa": False,
                "has_console_access": False,
                "access_keys": [{"AccessKeyId": "AKIA49157BKUP", "Status": "Active"}],
                "groups": [],
                "attached_policies": [],
                "inline_policies": [
                    {
                        "PolicyName": "BackupAccess",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": [
                                        "s3:GetObject",
                                        "s3:PutObject",
                                        "s3:ListBucket",
                                        "secretsmanager:GetSecretValue",
                                        "ssm:GetParameter",
                                    ],
                                    "Resource": "*",
                                }
                            ],
                        },
                    }
                ],
            },
        ],
        "roles": [
            {
                "RoleName": "admin-operations-role",
                "Arn": f"arn:aws:iam::{account_id}:role/admin-operations-role",
                "RoleId": "AROA491578ADMINOPS",
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
                ],
                "inline_policies": [],
            },
            {
                "RoleName": "lambda-processor-role",
                "Arn": f"arn:aws:iam::{account_id}:role/lambda-processor-role",
                "RoleId": "AROA491578LAMBDAPROC",
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::aws:policy/AmazonS3FullAccess"},
                ],
                "inline_policies": [
                    {
                        "PolicyName": "SecretsReadAccess",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": [
                                        "secretsmanager:GetSecretValue",
                                        "kms:Decrypt",
                                    ],
                                    "Resource": "*",
                                }
                            ],
                        },
                    }
                ],
            },
            {
                "RoleName": "staging-deploy-role",
                "Arn": f"arn:aws:iam::{account_id}:role/staging-deploy-role",
                "RoleId": "AROA491578STAGDEPLOY",
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::{account_id}:root"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "attached_policies": [
                    {"PolicyArn": f"arn:aws:iam::{account_id}:policy/StagingDeployAccess"},
                ],
                "inline_policies": [],
            },
            {
                "RoleName": "ec2-webserver-role",
                "Arn": f"arn:aws:iam::{account_id}:role/ec2-webserver-role",
                "RoleId": "AROA491578EC2WEB",
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "ec2.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "attached_policies": [],
                "inline_policies": [
                    {
                        "PolicyName": "WebServerAccess",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": [
                                        "s3:GetObject",
                                        "ssm:GetParameter",
                                        "logs:*",
                                    ],
                                    "Resource": "*",
                                }
                            ],
                        },
                    }
                ],
            },
        ],
        "groups": [
            {
                "GroupName": "developers",
                "Arn": f"arn:aws:iam::{account_id}:group/developers",
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::aws:policy/AmazonEC2ReadOnlyAccess"},
                ],
                "inline_policies": [
                    {
                        "PolicyName": "DevGroupExtras",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": [
                                        "iam:AddUserToGroup",
                                        "s3:List*",
                                        "s3:Get*",
                                    ],
                                    "Resource": "*",
                                }
                            ],
                        },
                    }
                ],
                "members": [
                    {"UserName": "james.kumar"},
                    {"UserName": "intern.access"},
                ],
            },
            {
                "GroupName": "platform-engineers",
                "Arn": f"arn:aws:iam::{account_id}:group/platform-engineers",
                "attached_policies": [
                    {"PolicyArn": "arn:aws:iam::aws:policy/PowerUserAccess"},
                ],
                "inline_policies": [],
                "members": [
                    {"UserName": "sarah.chen"},
                ],
            },
        ],
        "policies": {
            f"arn:aws:iam::{account_id}:policy/PlatformDeployPolicy": {
                "Arn": f"arn:aws:iam::{account_id}:policy/PlatformDeployPolicy",
                "PolicyName": "PlatformDeployPolicy",
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "iam:PassRole",
                                "iam:CreatePolicyVersion",
                                "iam:SetDefaultPolicyVersion",
                                "cloudformation:*",
                                "ec2:RunInstances",
                                "ec2:TerminateInstances",
                                "ecs:*",
                                "ssm:SendCommand",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
                "IsAWSManaged": False,
            },
            f"arn:aws:iam::{account_id}:policy/DevLambdaAccess": {
                "Arn": f"arn:aws:iam::{account_id}:policy/DevLambdaAccess",
                "PolicyName": "DevLambdaAccess",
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
                                "lambda:UpdateFunctionConfiguration",
                                "logs:*",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
                "IsAWSManaged": False,
            },
            f"arn:aws:iam::{account_id}:policy/CIDeployPolicy": {
                "Arn": f"arn:aws:iam::{account_id}:policy/CIDeployPolicy",
                "PolicyName": "CIDeployPolicy",
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "iam:CreateAccessKey",
                                "iam:UpdateLoginProfile",
                                "iam:CreateLoginProfile",
                                "iam:PutUserPolicy",
                                "sts:AssumeRole",
                                "ecr:*",
                                "ecs:UpdateService",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
                "IsAWSManaged": False,
            },
            f"arn:aws:iam::{account_id}:policy/StagingDeployAccess": {
                "Arn": f"arn:aws:iam::{account_id}:policy/StagingDeployAccess",
                "PolicyName": "StagingDeployAccess",
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": [
                                "sts:AssumeRole",
                                "ec2:*",
                                "s3:*",
                                "lambda:*",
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
                        {"Effect": "Allow", "Action": "*", "Resource": "*"}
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
                                "iam:Get*", "iam:List*",
                                "s3:Get*", "s3:List*",
                                "ec2:Describe*",
                            ],
                            "Resource": "*",
                        }
                    ],
                },
                "IsAWSManaged": True,
            },
            "arn:aws:iam::aws:policy/AmazonEC2ReadOnlyAccess": {
                "Arn": "arn:aws:iam::aws:policy/AmazonEC2ReadOnlyAccess",
                "PolicyName": "AmazonEC2ReadOnlyAccess",
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "ec2:Describe*",
                            "Resource": "*",
                        }
                    ],
                },
                "IsAWSManaged": True,
            },
            "arn:aws:iam::aws:policy/AmazonS3FullAccess": {
                "Arn": "arn:aws:iam::aws:policy/AmazonS3FullAccess",
                "PolicyName": "AmazonS3FullAccess",
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}
                    ],
                },
                "IsAWSManaged": True,
            },
            "arn:aws:iam::aws:policy/PowerUserAccess": {
                "Arn": "arn:aws:iam::aws:policy/PowerUserAccess",
                "PolicyName": "PowerUserAccess",
                "Document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "NotAction": ["iam:*", "organizations:*"],
                            "Resource": "*",
                        },
                        {
                            "Effect": "Allow",
                            "Action": [
                                "iam:CreateServiceLinkedRole",
                                "iam:DeleteServiceLinkedRole",
                                "iam:ListRoles",
                                "organizations:DescribeOrganization",
                            ],
                            "Resource": "*",
                        },
                    ],
                },
                "IsAWSManaged": True,
            },
        },
    }
