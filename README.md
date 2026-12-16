# CloudRift

**AWS IAM Privilege Escalation Path Finder**

CloudRift maps your AWS account's IAM attack surface by enumerating every user, role, group, and policy, then correlating permissions against 27+ known privilege escalation techniques to find paths from low-privilege principals to admin access.

Think of it as [BloodHound](https://github.com/BloodHoundAD/BloodHound) for AWS IAM.

```
  ██████╗██╗      ██████╗ ██╗   ██╗██████╗ ██████╗ ██╗███████╗████████╗
 ██╔════╝██║     ██╔═══██╗██║   ██║██╔══██╗██╔══██╗██║██╔════╝╚══██╔══╝
 ██║     ██║     ██║   ██║██║   ██║██║  ██║██████╔╝██║█████╗     ██║
 ██║     ██║     ██║   ██║██║   ██║██║  ██║██╔══██╗██║██╔══╝     ██║
 ╚██████╗███████╗╚██████╔╝╚██████╔╝██████╔╝██║  ██║██║██║        ██║
  ╚═════╝╚══════╝ ╚═════╝  ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝╚═╝        ╚═╝
```

## What It Does

1. **Enumerates** all IAM users, roles, groups, and their attached/inline policies
2. **Parses** IAM policy documents to determine effective permissions per principal
3. **Detects** 27+ privilege escalation techniques across 4 categories:
   - Direct IAM escalation (CreatePolicyVersion, AttachPolicy, PutPolicy, etc.)
   - Cross-service escalation (PassRole+Lambda, PassRole+EC2, SSM, etc.)
   - Role chain analysis (AssumeRole paths to admin)
   - Sensitive data access (Secrets Manager, SSM Parameter Store, S3)
4. **Builds a graph** of principal → technique → target relationships
5. **Finds multi-step chains** (e.g., User → AssumeRole → PassRole+Lambda → Admin)
6. **Rates severity** (CRITICAL/HIGH/MEDIUM/LOW) based on target privilege, chain depth, and context
7. **Outputs** results in console, JSON, CSV, Markdown, or Graphviz DOT format

## Architecture

```
┌─────────────┐     ┌──────────────┐     ┌───────────────┐
│  AWS APIs   │────▶│  Collector   │────▶│ Policy Parser │
│  (boto3)    │     │  (IAM + STS) │     │  (Evaluator)  │
└─────────────┘     └──────────────┘     └───────┬───────┘
                                                  │
                    ┌──────────────┐     ┌────────▼───────┐
                    │   Severity   │◀────│   Analyzer     │
                    │  Classifier  │     │  (27+ techs)   │
                    └──────┬───────┘     └────────┬───────┘
                           │                      │
                    ┌──────▼──────────────────────▼──────┐
                    │          Escalation Graph           │
                    │   (nodes=principals, edges=paths)   │
                    └──────────────────┬─────────────────┘
                                       │
              ┌────────────────────────┼────────────────┐
              │            │           │          │     │
          ┌───▼──┐    ┌───▼──┐   ┌───▼──┐  ┌───▼──┐  ┌▼──┐
          │ JSON │    │ CSV  │   │  MD  │  │ DOT  │  │CLI│
          └──────┘    └──────┘   └──────┘  └──────┘  └───┘
```

## Escalation Techniques Detected

### Direct IAM Escalation
| Technique | Required Actions | Severity |
|-----------|-----------------|----------|
| CreateNewPolicyVersion | `iam:CreatePolicyVersion` | CRITICAL |
| SetExistingDefaultPolicyVersion | `iam:SetDefaultPolicyVersion` | HIGH |
| AttachUserPolicy | `iam:AttachUserPolicy` | CRITICAL |
| AttachGroupPolicy | `iam:AttachGroupPolicy` | CRITICAL |
| AttachRolePolicy | `iam:AttachRolePolicy` | CRITICAL |
| PutUserPolicy | `iam:PutUserPolicy` | CRITICAL |
| PutGroupPolicy | `iam:PutGroupPolicy` | CRITICAL |
| PutRolePolicy | `iam:PutRolePolicy` | CRITICAL |
| AddUserToGroup | `iam:AddUserToGroup` | HIGH |
| CreateAccessKey | `iam:CreateAccessKey` | HIGH |
| CreateLoginProfile | `iam:CreateLoginProfile` | HIGH |
| UpdateLoginProfile | `iam:UpdateLoginProfile` | HIGH |
| UpdateAssumeRolePolicy | `iam:UpdateAssumeRolePolicy` | CRITICAL |

### Cross-Service Escalation
| Technique | Required Actions | Severity |
|-----------|-----------------|----------|
| PassRole + Lambda | `iam:PassRole`, `lambda:CreateFunction`, `lambda:InvokeFunction` | CRITICAL |
| Update Lambda Code | `lambda:UpdateFunctionCode` | HIGH |
| Update Lambda Config | `lambda:UpdateFunctionConfiguration`, `iam:PassRole` | CRITICAL |
| PassRole + EC2 | `iam:PassRole`, `ec2:RunInstances` | CRITICAL |
| PassRole + CloudFormation | `iam:PassRole`, `cloudformation:CreateStack` | CRITICAL |
| PassRole + Glue | `iam:PassRole`, `glue:CreateDevEndpoint` | HIGH |
| PassRole + ECS | `iam:PassRole`, `ecs:RegisterTaskDefinition`, `ecs:RunTask` | HIGH |
| PassRole + SageMaker | `iam:PassRole`, `sagemaker:CreateNotebookInstance` | HIGH |
| SSM SendCommand | `ssm:SendCommand` | HIGH |
| SSM StartSession | `ssm:StartSession` | HIGH |
| PassRole + CodeBuild | `iam:PassRole`, `codebuild:CreateProject`, `codebuild:StartBuild` | HIGH |
| PassRole + DataPipeline | `iam:PassRole`, `datapipeline:CreatePipeline`, `datapipeline:PutPipelineDefinition`, `datapipeline:ActivatePipeline` | HIGH |

### Role Chain & Data Access
| Technique | Description | Severity |
|-----------|------------|----------|
| AssumeRole | Assume a more privileged role | CRITICAL-MEDIUM |
| Secrets Manager Access | Read secrets that may contain credentials | MEDIUM |
| SSM Parameter Store | Read parameters with potential credentials | MEDIUM |
| S3 Sensitive Buckets | Access S3 data for credential harvesting | LOW |

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/CloudRift.git
cd CloudRift
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

### Basic Scan
```bash
python -m cloudrift.cli --profile myaccount
```

### Scan with JSON Output
```bash
python -m cloudrift.cli --profile myaccount --output json --outfile results.json
```

### Filter by Severity
```bash
python -m cloudrift.cli --profile myaccount --severity HIGH
```

### Scan a Specific Principal
```bash
python -m cloudrift.cli --principal arn:aws:iam::123456789012:user/dev-user
```

### All Output Formats at Once
```bash
python -m cloudrift.cli --profile myaccount --output all --outfile cloudrift_report
```

### Quick Scan (Skip Cross-Service Checks)
```bash
python -m cloudrift.cli --profile myaccount --skip-service-checks
```

### Test with Mock Data (No AWS Account Needed)
```bash
python tests/test_analyzer.py
```

## Required AWS Permissions

CloudRift needs read-only IAM permissions. The `SecurityAudit` managed policy works, or use this minimal policy:

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "iam:List*",
                "iam:Get*",
                "sts:GetCallerIdentity"
            ],
            "Resource": "*"
        }
    ]
}
```

## Example Output

```
==============================================================================
  CloudRift Scan Results — Account 123456789012
  9 escalation paths found in 0.4s
==============================================================================

[CRITICAL] — 6 finding(s)
------------------------------------------------------------------------------
  Principal:  dev-user (user)
  Technique:  PassRole_Lambda
  Target:     lambda:execution-role
  Actions:    iam:PassRole, lambda:CreateFunction, lambda:InvokeFunction
  Description: Pass a privileged role to a new Lambda function, invoke it
               to execute code with that role's permissions

  Principal:  dev-role (role)
  Technique:  AssumeRole
  Target:     arn:aws:iam::123456789012:role/admin-role
  Description: Can assume role admin-role for admin access
```

## Responsible Use

This tool is for **authorized security assessments only**. It performs read-only API calls and does not modify any resources, but it enumerates sensitive IAM configuration. Always ensure you have written authorization before scanning an AWS account.

## Roadmap

- [ ] Permission boundary analysis
- [ ] Service Control Policy (SCP) evaluation
- [ ] Cross-account role trust analysis
- [ ] Resource-based policy checks (S3, KMS, Lambda)
- [ ] Interactive graph visualization (web UI)
- [ ] Azure and GCP support
- [ ] CI/CD integration mode (diff-based, exit code on new CRITICAL)

## References

- [Rhino Security Labs — AWS Privilege Escalation Methods](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/)
- [Bishop Fox — IAM Vulnerable](https://github.com/BishopFox/iam-vulnerable)
- [MITRE ATT&CK Cloud Matrix](https://attack.mitre.org/matrices/enterprise/cloud/)
- [Pacu — AWS Exploitation Framework](https://github.com/RhinoSecurityLabs/pacu)
- [PMapper — Principal Mapper](https://github.com/nccgroup/PMapper)