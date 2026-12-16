"""
Known AWS IAM privilege escalation techniques.

Each technique is a dict with:
  - name: Short identifier
  - description: What the attack does
  - category: direct | cross_service | role_chain | data_access
  - required_actions: List of IAM actions needed (all must be allowed)
  - optional_actions: Additional actions that enable the path but aren't required
  - target_resource: What resource type is targeted ("*" = any)
  - base_severity: Default severity before contextual adjustment
  - mitre_id: MITRE ATT&CK technique ID
  - references: Links for learning
"""

ESCALATION_TECHNIQUES = [
    # =========================================================================
    # DIRECT IAM ESCALATION — Modify your own or others' permissions directly
    # =========================================================================
    {
        "name": "CreateNewPolicyVersion",
        "description": "Create a new version of an existing managed policy with "
                       "escalated permissions, then set it as the default version",
        "category": "direct",
        "required_actions": ["iam:CreatePolicyVersion"],
        "target_resource": "arn:aws:iam::*:policy/*",
        "base_severity": "CRITICAL",
        "mitre_id": "T1098.001",
        "references": [
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/",
        ],
    },
    {
        "name": "SetExistingDefaultPolicyVersion",
        "description": "Set an older, more permissive policy version as the "
                       "default to restore previously removed permissions",
        "category": "direct",
        "required_actions": ["iam:SetDefaultPolicyVersion"],
        "target_resource": "arn:aws:iam::*:policy/*",
        "base_severity": "HIGH",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "AttachUserPolicy",
        "description": "Attach the AdministratorAccess managed policy (or any "
                       "other) to a user you control",
        "category": "direct",
        "required_actions": ["iam:AttachUserPolicy"],
        "target_resource": "arn:aws:iam::*:user/*",
        "base_severity": "CRITICAL",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "AttachGroupPolicy",
        "description": "Attach a managed policy to a group you belong to",
        "category": "direct",
        "required_actions": ["iam:AttachGroupPolicy"],
        "target_resource": "arn:aws:iam::*:group/*",
        "base_severity": "CRITICAL",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "AttachRolePolicy",
        "description": "Attach a managed policy to a role you can assume",
        "category": "direct",
        "required_actions": ["iam:AttachRolePolicy"],
        "target_resource": "arn:aws:iam::*:role/*",
        "base_severity": "CRITICAL",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "PutUserPolicy",
        "description": "Create or update an inline policy on a user with "
                       "escalated permissions",
        "category": "direct",
        "required_actions": ["iam:PutUserPolicy"],
        "target_resource": "arn:aws:iam::*:user/*",
        "base_severity": "CRITICAL",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "PutGroupPolicy",
        "description": "Create or update an inline policy on a group with "
                       "escalated permissions",
        "category": "direct",
        "required_actions": ["iam:PutGroupPolicy"],
        "target_resource": "arn:aws:iam::*:group/*",
        "base_severity": "CRITICAL",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "PutRolePolicy",
        "description": "Create or update an inline policy on a role with "
                       "escalated permissions",
        "category": "direct",
        "required_actions": ["iam:PutRolePolicy"],
        "target_resource": "arn:aws:iam::*:role/*",
        "base_severity": "CRITICAL",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "AddUserToGroup",
        "description": "Add yourself to a group with higher privileges",
        "category": "direct",
        "required_actions": ["iam:AddUserToGroup"],
        "target_resource": "arn:aws:iam::*:group/*",
        "base_severity": "HIGH",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "CreateAccessKey",
        "description": "Create a new access key for another IAM user to "
                       "impersonate them",
        "category": "direct",
        "required_actions": ["iam:CreateAccessKey"],
        "target_resource": "arn:aws:iam::*:user/*",
        "base_severity": "HIGH",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "CreateLoginProfile",
        "description": "Create a console login for a user that doesn't have one, "
                       "gaining console access as that user",
        "category": "direct",
        "required_actions": ["iam:CreateLoginProfile"],
        "target_resource": "arn:aws:iam::*:user/*",
        "base_severity": "HIGH",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "UpdateLoginProfile",
        "description": "Change another user's console password",
        "category": "direct",
        "required_actions": ["iam:UpdateLoginProfile"],
        "target_resource": "arn:aws:iam::*:user/*",
        "base_severity": "HIGH",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "UpdateAssumeRolePolicy",
        "description": "Modify a role's trust policy to allow yourself to assume it",
        "category": "direct",
        "required_actions": ["iam:UpdateAssumeRolePolicy"],
        "target_resource": "arn:aws:iam::*:role/*",
        "base_severity": "CRITICAL",
        "mitre_id": "T1098.001",
        "references": [],
    },

    # =========================================================================
    # STS ROLE CHAINING — Assume roles for lateral/vertical movement
    # =========================================================================
    {
        "name": "AssumeRole",
        "description": "Assume a role with higher privileges via sts:AssumeRole",
        "category": "role_chain",
        "required_actions": ["sts:AssumeRole"],
        "target_resource": "arn:aws:iam::*:role/*",
        "base_severity": "HIGH",
        "mitre_id": "T1550.001",
        "references": [],
    },

    # =========================================================================
    # CROSS-SERVICE ESCALATION — Leverage PassRole + service features
    # =========================================================================
    {
        "name": "PassRole_Lambda",
        "description": "Pass a privileged role to a new Lambda function, invoke "
                       "it to execute code with that role's permissions",
        "category": "cross_service",
        "required_actions": [
            "iam:PassRole",
            "lambda:CreateFunction",
            "lambda:InvokeFunction",
        ],
        "target_resource": "*",
        "base_severity": "CRITICAL",
        "mitre_id": "T1098.001",
        "references": [
            "https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/",
        ],
    },
    {
        "name": "UpdateLambdaCode",
        "description": "Modify an existing Lambda function's code to hijack its "
                       "execution role permissions",
        "category": "cross_service",
        "required_actions": ["lambda:UpdateFunctionCode"],
        "target_resource": "arn:aws:lambda:*:*:function:*",
        "base_severity": "HIGH",
        "mitre_id": "T1525",
        "references": [],
    },
    {
        "name": "UpdateLambdaConfig",
        "description": "Change a Lambda function's execution role to a more "
                       "privileged one, then invoke it",
        "category": "cross_service",
        "required_actions": [
            "lambda:UpdateFunctionConfiguration",
            "iam:PassRole",
        ],
        "target_resource": "arn:aws:lambda:*:*:function:*",
        "base_severity": "CRITICAL",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "PassRole_EC2",
        "description": "Launch an EC2 instance with a privileged instance profile "
                       "and access its role via IMDS",
        "category": "cross_service",
        "required_actions": [
            "iam:PassRole",
            "ec2:RunInstances",
        ],
        "target_resource": "*",
        "base_severity": "CRITICAL",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "PassRole_CloudFormation",
        "description": "Create a CloudFormation stack with a privileged service "
                       "role to provision resources you couldn't directly",
        "category": "cross_service",
        "required_actions": [
            "iam:PassRole",
            "cloudformation:CreateStack",
        ],
        "target_resource": "*",
        "base_severity": "CRITICAL",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "PassRole_Glue",
        "description": "Create a Glue development endpoint with a privileged "
                       "role and SSH into it",
        "category": "cross_service",
        "required_actions": [
            "iam:PassRole",
            "glue:CreateDevEndpoint",
        ],
        "target_resource": "*",
        "base_severity": "HIGH",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "PassRole_ECS",
        "description": "Register an ECS task definition with a privileged role "
                       "and run the task to get those permissions",
        "category": "cross_service",
        "required_actions": [
            "iam:PassRole",
            "ecs:RegisterTaskDefinition",
            "ecs:RunTask",
        ],
        "target_resource": "*",
        "base_severity": "HIGH",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "PassRole_SageMaker",
        "description": "Create a SageMaker notebook with a privileged role and "
                       "execute code in it",
        "category": "cross_service",
        "required_actions": [
            "iam:PassRole",
            "sagemaker:CreateNotebookInstance",
        ],
        "target_resource": "*",
        "base_severity": "HIGH",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "SSM_SendCommand",
        "description": "Send a command to an EC2 instance via SSM to execute "
                       "code with its instance profile role",
        "category": "cross_service",
        "required_actions": ["ssm:SendCommand"],
        "target_resource": "*",
        "base_severity": "HIGH",
        "mitre_id": "T1569.002",
        "references": [],
    },
    {
        "name": "SSM_StartSession",
        "description": "Start an SSM session on an EC2 instance to access its "
                       "instance profile credentials",
        "category": "cross_service",
        "required_actions": ["ssm:StartSession"],
        "target_resource": "*",
        "base_severity": "HIGH",
        "mitre_id": "T1569.002",
        "references": [],
    },
    {
        "name": "PassRole_CodeBuild",
        "description": "Create a CodeBuild project with a privileged role and "
                       "start a build to execute code with it",
        "category": "cross_service",
        "required_actions": [
            "iam:PassRole",
            "codebuild:CreateProject",
            "codebuild:StartBuild",
        ],
        "target_resource": "*",
        "base_severity": "HIGH",
        "mitre_id": "T1098.001",
        "references": [],
    },
    {
        "name": "PassRole_DataPipeline",
        "description": "Create a Data Pipeline with a privileged role to execute "
                       "arbitrary commands",
        "category": "cross_service",
        "required_actions": [
            "iam:PassRole",
            "datapipeline:CreatePipeline",
            "datapipeline:PutPipelineDefinition",
            "datapipeline:ActivatePipeline",
        ],
        "target_resource": "*",
        "base_severity": "HIGH",
        "mitre_id": "T1098.001",
        "references": [],
    },

    # =========================================================================
    # DATA ACCESS — Not full escalation but sensitive data exposure
    # =========================================================================
    {
        "name": "SecretsManagerAccess",
        "description": "Read secrets from Secrets Manager that may contain "
                       "credentials for further escalation",
        "category": "data_access",
        "required_actions": ["secretsmanager:GetSecretValue"],
        "target_resource": "arn:aws:secretsmanager:*:*:secret:*",
        "base_severity": "MEDIUM",
        "mitre_id": "T1552.005",
        "references": [],
    },
    {
        "name": "SSMParameterStoreAccess",
        "description": "Read SSM Parameter Store values that may contain "
                       "credentials or tokens",
        "category": "data_access",
        "required_actions": ["ssm:GetParameter"],
        "target_resource": "arn:aws:ssm:*:*:parameter/*",
        "base_severity": "MEDIUM",
        "mitre_id": "T1552.005",
        "references": [],
    },
    {
        "name": "S3SensitiveBucketAccess",
        "description": "Access S3 buckets that may contain credentials, backups, "
                       "or sensitive configuration",
        "category": "data_access",
        "required_actions": ["s3:GetObject"],
        "target_resource": "arn:aws:s3:::*",
        "base_severity": "LOW",
        "mitre_id": "T1530",
        "references": [],
    },
]


def get_techniques_by_category(category):
    return [t for t in ESCALATION_TECHNIQUES if t["category"] == category]


def get_all_required_actions():
    """Get a unique set of all IAM actions checked across all techniques."""
    actions = set()
    for tech in ESCALATION_TECHNIQUES:
        for action in tech["required_actions"]:
            actions.add(action)
    return actions
