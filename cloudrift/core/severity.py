"""
Severity classification for escalation findings.

Adjusts base severity from the technique definition based on context:
- Target is admin/high-priv → escalate
- Principal has MFA → might de-escalate
- Technique has conditions/resource constraints → de-escalate
- Target is a service-linked role → de-escalate (can't be assumed)
"""

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

ADMIN_POLICY_ARNS = {
    "arn:aws:iam::aws:policy/AdministratorAccess",
}

SERVICE_LINKED_PREFIX = "arn:aws:iam::*:role/aws-service-role/"


def classify_severity(technique, principal, target_arn, graph):
    base = technique["base_severity"]
    score = SEVERITY_ORDER.index(base)

    target_node = graph.get_node(target_arn)
    if target_node.get("is_admin"):
        score = min(score, SEVERITY_ORDER.index("CRITICAL"))

    if _is_service_linked_role(target_arn):
        score = max(score, SEVERITY_ORDER.index("LOW"))

    if technique["category"] == "data_access":
        score = max(score, SEVERITY_ORDER.index("MEDIUM"))

    if technique["category"] == "cross_service":
        if "PassRole" in technique["name"]:
            score = min(score, SEVERITY_ORDER.index("HIGH"))

    score = max(0, min(score, len(SEVERITY_ORDER) - 1))
    return SEVERITY_ORDER[score]


def _is_service_linked_role(arn):
    if not arn:
        return False
    return "/aws-service-role/" in arn
