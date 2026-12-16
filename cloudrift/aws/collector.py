import json
from concurrent.futures import ThreadPoolExecutor, as_completed

import boto3
from botocore.exceptions import ClientError


class AWSCollector:
    def __init__(self, profile=None, region=None, access_key=None,
                 secret_key=None, session_token=None):
        kwargs = {}
        if profile:
            kwargs["profile_name"] = profile
        if region:
            kwargs["region_name"] = region

        self.session = boto3.Session(**kwargs)

        iam_kwargs = {}
        if access_key and secret_key:
            iam_kwargs["aws_access_key_id"] = access_key
            iam_kwargs["aws_secret_access_key"] = secret_key
            if session_token:
                iam_kwargs["aws_session_token"] = session_token

        self.iam = self.session.client("iam", **iam_kwargs)
        self.sts = self.session.client("sts", **iam_kwargs)

    def get_account_info(self):
        identity = self.sts.get_caller_identity()
        return {
            "account_id": identity["Account"],
            "caller_arn": identity["Arn"],
            "user_id": identity["UserId"],
        }

    def collect_all(self, threads=10, principal_filter=None):
        data = {
            "users": [],
            "roles": [],
            "groups": [],
            "policies": {},
            "account_id": self.get_account_info()["account_id"],
        }

        data["users"] = self._collect_users(threads)
        data["roles"] = self._collect_roles(threads)
        data["groups"] = self._collect_groups(threads)

        policy_arns = set()
        for user in data["users"]:
            for p in user.get("attached_policies", []):
                policy_arns.add(p["PolicyArn"])
        for role in data["roles"]:
            for p in role.get("attached_policies", []):
                policy_arns.add(p["PolicyArn"])
        for group in data["groups"]:
            for p in group.get("attached_policies", []):
                policy_arns.add(p["PolicyArn"])

        data["policies"] = self._collect_policy_documents(policy_arns, threads)

        if principal_filter:
            data["users"] = [u for u in data["users"] if u["Arn"] == principal_filter]
            data["roles"] = [r for r in data["roles"] if r["Arn"] == principal_filter]

        return data

    def _paginate(self, method, key, **kwargs):
        results = []
        paginator = self.iam.get_paginator(method)
        for page in paginator.paginate(**kwargs):
            results.extend(page.get(key, []))
        return results

    def _collect_users(self, threads):
        users = self._paginate("list_users", "Users")

        def enrich_user(user):
            name = user["UserName"]
            user["attached_policies"] = self._paginate(
                "list_attached_user_policies", "AttachedPolicies", UserName=name
            )
            user["inline_policies"] = self._get_inline_policies("user", name)
            user["groups"] = self._paginate(
                "list_groups_for_user", "Groups", UserName=name
            )
            user["access_keys"] = self._paginate(
                "list_access_keys", "AccessKeyMetadata", UserName=name
            )
            try:
                self.iam.get_login_profile(UserName=name)
                user["has_console_access"] = True
            except ClientError:
                user["has_console_access"] = False
            try:
                mfa = self._paginate(
                    "list_mfa_devices", "MFADevices", UserName=name
                )
                user["has_mfa"] = len(mfa) > 0
            except ClientError:
                user["has_mfa"] = False
            return user

        return self._parallel(enrich_user, users, threads)

    def _collect_roles(self, threads):
        roles = self._paginate("list_roles", "Roles")

        def enrich_role(role):
            name = role["RoleName"]
            role["attached_policies"] = self._paginate(
                "list_attached_role_policies", "AttachedPolicies", RoleName=name
            )
            role["inline_policies"] = self._get_inline_policies("role", name)
            if "AssumeRolePolicyDocument" in role:
                if isinstance(role["AssumeRolePolicyDocument"], str):
                    role["AssumeRolePolicyDocument"] = json.loads(
                        role["AssumeRolePolicyDocument"]
                    )
            return role

        return self._parallel(enrich_role, roles, threads)

    def _collect_groups(self, threads):
        groups = self._paginate("list_groups", "Groups")

        def enrich_group(group):
            name = group["GroupName"]
            group["attached_policies"] = self._paginate(
                "list_attached_group_policies", "AttachedPolicies", GroupName=name
            )
            group["inline_policies"] = self._get_inline_policies("group", name)
            group["members"] = self._paginate(
                "get_group", "Users", GroupName=name
            )
            return group

        return self._parallel(enrich_group, groups, threads)

    def _get_inline_policies(self, entity_type, name):
        list_method = f"list_{entity_type}_policies"
        get_method = f"get_{entity_type}_policy"

        policy_names = self._paginate(list_method, "PolicyNames", **{
            f"{entity_type.capitalize()}Name": name
        })

        policies = []
        for policy_name in policy_names:
            try:
                kwargs = {
                    f"{entity_type.capitalize()}Name": name,
                    "PolicyName": policy_name,
                }
                resp = getattr(self.iam, get_method)(**kwargs)
                doc = resp["PolicyDocument"]
                if isinstance(doc, str):
                    doc = json.loads(doc)
                policies.append({
                    "PolicyName": policy_name,
                    "PolicyDocument": doc,
                })
            except ClientError:
                continue
        return policies

    def _collect_policy_documents(self, arns, threads):
        policies = {}

        def fetch_policy(arn):
            try:
                meta = self.iam.get_policy(PolicyArn=arn)["Policy"]
                version_id = meta["DefaultVersionId"]
                version = self.iam.get_policy_version(
                    PolicyArn=arn, VersionId=version_id
                )["PolicyVersion"]
                doc = version["Document"]
                if isinstance(doc, str):
                    doc = json.loads(doc)
                return arn, {
                    "Arn": arn,
                    "PolicyName": meta["PolicyName"],
                    "Document": doc,
                    "IsAWSManaged": arn.startswith("arn:aws:iam::aws:"),
                }
            except ClientError:
                return arn, None

        results = self._parallel_keyed(fetch_policy, arns, threads)
        for arn, data in results:
            if data:
                policies[arn] = data
        return policies

    def _parallel(self, func, items, threads):
        results = []
        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(func, item): item for item in items}
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception:
                    results.append(futures[future])
        return results

    def _parallel_keyed(self, func, items, threads):
        results = []
        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(func, item): item for item in items}
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception:
                    results.append((futures[future], None))
        return results
