"""
Core analysis engine — correlates IAM data with escalation techniques,
builds the privilege escalation graph, and produces findings.
"""

from dataclasses import dataclass, field

from cloudrift.aws.policy_parser import PolicyParser
from cloudrift.aws.escalation_paths import ESCALATION_TECHNIQUES
from cloudrift.core.graph import EscalationGraph
from cloudrift.core.severity import classify_severity


ADMIN_POLICIES = {
    "arn:aws:iam::aws:policy/AdministratorAccess",
}

ADMIN_ACTION_PATTERNS = ["*"]

HIGH_PRIV_POLICIES = {
    "arn:aws:iam::aws:policy/IAMFullAccess",
    "arn:aws:iam::aws:policy/PowerUserAccess",
    "arn:aws:iam::aws:policy/AmazonS3FullAccess",
    "arn:aws:iam::aws:policy/SecurityAudit",
}


@dataclass
class Finding:
    principal_arn: str
    principal_name: str
    principal_type: str
    technique: str
    technique_description: str
    category: str
    severity: str
    required_actions: list
    target: str = ""
    chain: list = field(default_factory=list)
    chain_depth: int = 1
    has_mfa: bool = False
    has_conditions: bool = False
    mitre_id: str = ""

    def to_dict(self):
        return {
            "principal_arn": self.principal_arn,
            "principal_name": self.principal_name,
            "principal_type": self.principal_type,
            "technique": self.technique,
            "description": self.technique_description,
            "category": self.category,
            "severity": self.severity,
            "required_actions": self.required_actions,
            "target": self.target,
            "chain_depth": self.chain_depth,
            "chain": [
                {
                    "step": i + 1,
                    "technique": step["technique"],
                    "from": step["source"],
                    "to": step["target"],
                }
                for i, step in enumerate(self.chain)
            ] if self.chain else [],
            "has_mfa": self.has_mfa,
            "has_conditions": self.has_conditions,
            "mitre_id": self.mitre_id,
        }


class Analyzer:

    def __init__(self, iam_data, skip_service=False):
        self.iam_data = iam_data
        self.skip_service = skip_service
        self.parser = PolicyParser(iam_data)
        self.graph = EscalationGraph()
        self.findings = []

    def analyze(self):
        self._build_graph()
        self._find_direct_escalations()
        if not self.skip_service:
            self._find_cross_service_escalations()
        self._find_role_chains()
        self._find_multi_step_paths()
        self._deduplicate()
        self._sort_findings()
        return self.findings

    def get_graph(self):
        return self.graph

    def _build_graph(self):
        for user in self.iam_data["users"]:
            perms = self.parser.get_effective_permissions(user)
            self.graph.add_node(
                user["Arn"],
                label=user["UserName"],
                type="user",
                is_admin=perms.has_admin(),
                has_mfa=user.get("has_mfa", False),
            )

        for role in self.iam_data["roles"]:
            perms = self.parser.get_effective_permissions(role)
            is_admin = perms.has_admin() or self._has_admin_policy(role)
            self.graph.add_node(
                role["Arn"],
                label=role["RoleName"],
                type="role",
                is_admin=is_admin,
                trust_policy=role.get("AssumeRolePolicyDocument", {}),
            )

    def _has_admin_policy(self, principal):
        for p in principal.get("attached_policies", []):
            if p["PolicyArn"] in ADMIN_POLICIES:
                return True
        return False

    def _find_direct_escalations(self):
        techniques = [
            t for t in ESCALATION_TECHNIQUES if t["category"] == "direct"
        ]
        for principal in self._all_principals():
            perms = self.parser.get_effective_permissions(principal)
            if perms.has_admin():
                continue

            for tech in techniques:
                if perms.can_all(tech["required_actions"]):
                    targets = self._find_targets_for_technique(
                        principal, tech, perms
                    )
                    for target_arn in targets:
                        severity = classify_severity(
                            tech, principal, target_arn, self.graph
                        )
                        self.graph.add_edge(
                            principal["Arn"],
                            target_arn,
                            tech["name"],
                            severity=severity,
                            category=tech["category"],
                        )
                        self.findings.append(Finding(
                            principal_arn=principal["Arn"],
                            principal_name=self._principal_name(principal),
                            principal_type=self._principal_type(principal),
                            technique=tech["name"],
                            technique_description=tech["description"],
                            category=tech["category"],
                            severity=severity,
                            required_actions=tech["required_actions"],
                            target=target_arn,
                            has_mfa=principal.get("has_mfa", False),
                            mitre_id=tech.get("mitre_id", ""),
                        ))

    def _find_cross_service_escalations(self):
        techniques = [
            t for t in ESCALATION_TECHNIQUES if t["category"] == "cross_service"
        ]
        for principal in self._all_principals():
            perms = self.parser.get_effective_permissions(principal)
            if perms.has_admin():
                continue

            for tech in techniques:
                if perms.can_all(tech["required_actions"]):
                    target = self._cross_service_target(principal, tech)
                    severity = classify_severity(
                        tech, principal, target, self.graph
                    )
                    self.graph.add_edge(
                        principal["Arn"],
                        target,
                        tech["name"],
                        severity=severity,
                        category=tech["category"],
                    )
                    self.findings.append(Finding(
                        principal_arn=principal["Arn"],
                        principal_name=self._principal_name(principal),
                        principal_type=self._principal_type(principal),
                        technique=tech["name"],
                        technique_description=tech["description"],
                        category=tech["category"],
                        severity=severity,
                        required_actions=tech["required_actions"],
                        target=target,
                        has_mfa=principal.get("has_mfa", False),
                        mitre_id=tech.get("mitre_id", ""),
                    ))

    def _find_role_chains(self):
        """Find roles that a principal can assume for privilege escalation."""
        for principal in self._all_principals():
            perms = self.parser.get_effective_permissions(principal)
            if perms.has_admin():
                continue

            for role in self.iam_data["roles"]:
                if role["Arn"] == principal.get("Arn"):
                    continue

                if not perms.can("sts:AssumeRole", role["Arn"]):
                    continue

                if not self._trust_allows(role, principal):
                    continue

                role_perms = self.parser.get_effective_permissions(role)
                if role_perms.has_admin() or self._has_admin_policy(role):
                    severity = "CRITICAL"
                elif self._has_high_priv_policy(role):
                    severity = "HIGH"
                else:
                    severity = "MEDIUM"

                self.graph.add_edge(
                    principal["Arn"],
                    role["Arn"],
                    "AssumeRole",
                    severity=severity,
                    category="role_chain",
                )
                self.findings.append(Finding(
                    principal_arn=principal["Arn"],
                    principal_name=self._principal_name(principal),
                    principal_type=self._principal_type(principal),
                    technique="AssumeRole",
                    technique_description=(
                        f"Can assume role {role['RoleName']} for "
                        f"{'admin' if role_perms.has_admin() else 'elevated'} access"
                    ),
                    category="role_chain",
                    severity=severity,
                    required_actions=["sts:AssumeRole"],
                    target=role["Arn"],
                    has_mfa=principal.get("has_mfa", False),
                    mitre_id="T1550.001",
                ))

    def _find_multi_step_paths(self):
        """Find multi-step chains through the graph to admin nodes."""
        admin_nodes = self.graph.get_admin_nodes()
        for admin_arn in admin_nodes:
            paths = self.graph.find_paths_to(admin_arn, max_depth=4)
            for path in paths:
                if path["depth"] <= 1:
                    continue
                source = path["source"]
                source_node = self.graph.get_node(source)
                if source_node.get("is_admin"):
                    continue

                worst_severity = "LOW"
                for edge in path["chain"]:
                    edge_sev = edge.get("severity", "LOW")
                    if _sev_rank(edge_sev) < _sev_rank(worst_severity):
                        worst_severity = edge_sev

                self.findings.append(Finding(
                    principal_arn=source,
                    principal_name=source_node.get("label", source),
                    principal_type=source_node.get("type", "unknown"),
                    technique="MultiStepChain",
                    technique_description=(
                        f"{path['depth']}-step chain to admin via "
                        f"{' -> '.join(e['technique'] for e in path['chain'])}"
                    ),
                    category="chain",
                    severity=worst_severity,
                    required_actions=[],
                    target=admin_arn,
                    chain=path["chain"],
                    chain_depth=path["depth"],
                    mitre_id="T1078",
                ))

    def _trust_allows(self, role, principal):
        """Check if a role's trust policy allows a principal to assume it."""
        trust = role.get("AssumeRolePolicyDocument", {})
        statements = trust.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]

        account_id = self.iam_data.get("account_id", "")
        principal_arn = principal["Arn"]

        for stmt in statements:
            if stmt.get("Effect") != "Allow":
                continue
            trust_principal = stmt.get("Principal", {})
            allowed = self._extract_trust_arns(trust_principal, account_id)
            for arn in allowed:
                if arn == "*":
                    return True
                if arn == principal_arn:
                    return True
                if arn == f"arn:aws:iam::{account_id}:root":
                    return True
                if principal_arn.startswith(arn):
                    return True
        return False

    @staticmethod
    def _extract_trust_arns(principal_block, account_id):
        arns = []
        if isinstance(principal_block, str):
            return [principal_block]
        for key in ("AWS", "Service", "Federated"):
            val = principal_block.get(key, [])
            if isinstance(val, str):
                val = [val]
            arns.extend(val)
        return arns

    def _find_targets_for_technique(self, principal, technique, perms):
        """Determine which resources a technique can target."""
        targets = []
        name = technique["name"]

        if "User" in name:
            for user in self.iam_data["users"]:
                if user["Arn"] != principal["Arn"]:
                    targets.append(user["Arn"])
            if not targets:
                targets.append(f"arn:aws:iam::{self.iam_data['account_id']}:user/*")

        elif "Group" in name:
            for group in self.iam_data["groups"]:
                targets.append(group["Arn"])
            if not targets:
                targets.append(f"arn:aws:iam::{self.iam_data['account_id']}:group/*")

        elif "Role" in name or name == "UpdateAssumeRolePolicy":
            for role in self.iam_data["roles"]:
                targets.append(role["Arn"])
            if not targets:
                targets.append(f"arn:aws:iam::{self.iam_data['account_id']}:role/*")

        elif "PolicyVersion" in name:
            for arn in self.iam_data["policies"]:
                if not arn.startswith("arn:aws:iam::aws:"):
                    targets.append(arn)
            if not targets:
                targets.append(f"arn:aws:iam::{self.iam_data['account_id']}:policy/*")

        else:
            targets.append("*")

        return targets

    def _cross_service_target(self, principal, technique):
        """For cross-service techniques, identify the effective target."""
        name = technique["name"]
        if "Lambda" in name:
            return "lambda:execution-role"
        if "EC2" in name:
            return "ec2:instance-profile"
        if "CloudFormation" in name:
            return "cloudformation:stack-role"
        if "Glue" in name:
            return "glue:dev-endpoint-role"
        if "ECS" in name:
            return "ecs:task-role"
        if "SageMaker" in name:
            return "sagemaker:notebook-role"
        if "SSM" in name:
            return "ssm:target-instance"
        if "CodeBuild" in name:
            return "codebuild:project-role"
        if "DataPipeline" in name:
            return "datapipeline:pipeline-role"
        return "*"

    def _has_high_priv_policy(self, principal):
        for p in principal.get("attached_policies", []):
            if p["PolicyArn"] in HIGH_PRIV_POLICIES:
                return True
        return False

    def _all_principals(self):
        yield from self.iam_data["users"]
        yield from self.iam_data["roles"]

    @staticmethod
    def _principal_name(principal):
        return principal.get("UserName", principal.get("RoleName", "unknown"))

    @staticmethod
    def _principal_type(principal):
        if "UserName" in principal:
            return "user"
        if "RoleName" in principal:
            return "role"
        return "unknown"

    def _deduplicate(self):
        seen = set()
        unique = []
        for f in self.findings:
            key = (f.principal_arn, f.technique, f.target)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        self.findings = unique

    def _sort_findings(self):
        self.findings.sort(key=lambda f: _sev_rank(f.severity))


def _sev_rank(severity):
    return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(severity, 4)
