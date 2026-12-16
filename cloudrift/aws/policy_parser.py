import fnmatch
import re


class PolicyParser:
    """Parses IAM policy documents and evaluates effective permissions."""

    def __init__(self, iam_data):
        self.iam_data = iam_data
        self.policies = iam_data["policies"]
        self._cache = {}

    def get_effective_permissions(self, principal):
        """Get all allowed actions for a principal, considering denies."""
        arn = principal["Arn"]
        if arn in self._cache:
            return self._cache[arn]

        statements = self._gather_statements(principal)

        allows = []
        denies = []
        for stmt in statements:
            effect = stmt.get("Effect", "")
            actions = self._normalize_actions(stmt)
            resources = self._normalize_list(stmt.get("Resource", ["*"]))
            conditions = stmt.get("Condition", {})

            entry = {
                "actions": actions,
                "resources": resources,
                "conditions": conditions,
            }

            if effect == "Allow":
                allows.append(entry)
            elif effect == "Deny":
                denies.append(entry)

        result = EffectivePermissions(allows=allows, denies=denies)
        self._cache[arn] = result
        return result

    def _gather_statements(self, principal):
        """Collect all policy statements that apply to a principal."""
        statements = []

        for inline in principal.get("inline_policies", []):
            doc = inline.get("PolicyDocument", {})
            statements.extend(self._extract_statements(doc))

        for attached in principal.get("attached_policies", []):
            arn = attached["PolicyArn"]
            if arn in self.policies:
                doc = self.policies[arn]["Document"]
                statements.extend(self._extract_statements(doc))

        if "groups" in principal:
            for group_ref in principal["groups"]:
                group_name = group_ref.get("GroupName", "")
                group = self._find_group(group_name)
                if group:
                    for inline in group.get("inline_policies", []):
                        doc = inline.get("PolicyDocument", {})
                        statements.extend(self._extract_statements(doc))
                    for attached in group.get("attached_policies", []):
                        arn = attached["PolicyArn"]
                        if arn in self.policies:
                            doc = self.policies[arn]["Document"]
                            statements.extend(self._extract_statements(doc))

        return statements

    def _find_group(self, group_name):
        for group in self.iam_data.get("groups", []):
            if group["GroupName"] == group_name:
                return group
        return None

    def _extract_statements(self, document):
        stmts = document.get("Statement", [])
        if isinstance(stmts, dict):
            stmts = [stmts]
        return stmts

    def _normalize_actions(self, statement):
        actions = statement.get("Action", [])
        not_actions = statement.get("NotAction", [])
        if not_actions:
            return [{"not_action": a} for a in self._normalize_list(not_actions)]
        return self._normalize_list(actions)

    @staticmethod
    def _normalize_list(value):
        if isinstance(value, str):
            return [value]
        return list(value)


class EffectivePermissions:
    """Represents resolved permissions with allow/deny evaluation."""

    def __init__(self, allows, denies):
        self.allows = allows
        self.denies = denies

    def can(self, action, resource="*"):
        """Check if a specific action on a resource is allowed."""
        if self._is_denied(action, resource):
            return False
        return self._is_allowed(action, resource)

    def can_any(self, actions, resource="*"):
        """Check if any of the given actions are allowed."""
        return any(self.can(a, resource) for a in actions)

    def can_all(self, actions, resource="*"):
        """Check if all of the given actions are allowed."""
        return all(self.can(a, resource) for a in actions)

    def has_admin(self):
        """Check if principal has effective admin (*:*)."""
        return self.can("*", "*")

    def get_allowed_actions_matching(self, pattern):
        """Get all explicitly allowed action patterns matching a service prefix."""
        matched = []
        for entry in self.allows:
            for action in entry["actions"]:
                if isinstance(action, dict):
                    continue
                if _action_matches(action, pattern) or _action_matches(pattern, action):
                    matched.append({
                        "action": action,
                        "resources": entry["resources"],
                        "conditions": entry["conditions"],
                    })
        return matched

    def _is_allowed(self, action, resource):
        for entry in self.allows:
            if self._actions_match(entry["actions"], action):
                if self._resource_matches(entry["resources"], resource):
                    return True
        return False

    def _is_denied(self, action, resource):
        for entry in self.denies:
            if self._actions_match(entry["actions"], action):
                if self._resource_matches(entry["resources"], resource):
                    return True
        return False

    @staticmethod
    def _actions_match(action_list, target):
        for action in action_list:
            if isinstance(action, dict) and "not_action" in action:
                if not _action_matches(action["not_action"], target):
                    return True
            elif _action_matches(action, target):
                return True
        return False

    @staticmethod
    def _resource_matches(resource_list, target):
        if "*" in resource_list:
            return True
        for res in resource_list:
            if _arn_matches(res, target):
                return True
        return False


def _action_matches(pattern, action):
    """IAM action matching with wildcards. Case-insensitive."""
    pattern = pattern.lower()
    action = action.lower()
    if pattern == "*":
        return True
    return fnmatch.fnmatch(action, pattern)


def _arn_matches(pattern, arn):
    """ARN matching with wildcards."""
    if pattern == "*" or arn == "*":
        return True
    return fnmatch.fnmatch(arn, pattern)
