import sys

try:
    from colorama import init, Fore, Style
    init()
except ImportError:
    class _Stub:
        def __getattr__(self, _):
            return ""
    Fore = Style = _Stub()


SEVERITY_COLORS = {
    "CRITICAL": Fore.RED + Style.BRIGHT,
    "HIGH": Fore.YELLOW + Style.BRIGHT,
    "MEDIUM": Fore.YELLOW,
    "LOW": Fore.GREEN,
}


class ConsoleOutput:

    def __init__(self, no_color=False):
        self.no_color = no_color

    def render(self, findings, account_info, elapsed):
        if not findings:
            print("[+] No privilege escalation paths found. Environment looks clean.")
            return

        print("=" * 78)
        print(f"  CloudRift Scan Results — Account {account_info['account_id']}")
        print(f"  {len(findings)} escalation paths found in {elapsed:.1f}s")
        print("=" * 78)
        print()

        by_severity = {}
        for f in findings:
            by_severity.setdefault(f.severity, []).append(f)

        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            group = by_severity.get(severity, [])
            if not group:
                continue

            color = "" if self.no_color else SEVERITY_COLORS.get(severity, "")
            reset = "" if self.no_color else Style.RESET_ALL

            print(f"{color}[{severity}] — {len(group)} finding(s){reset}")
            print("-" * 78)

            for f in group:
                print(f"  Principal:  {f.principal_name} ({f.principal_type})")
                print(f"  ARN:        {f.principal_arn}")
                print(f"  Technique:  {f.technique}")
                print(f"  Category:   {f.category}")
                print(f"  Target:     {f.target}")
                print(f"  Actions:    {', '.join(f.required_actions)}")
                if f.mitre_id:
                    print(f"  MITRE:      {f.mitre_id}")
                if f.chain:
                    print(f"  Chain:      {f.chain_depth} steps")
                    for i, step in enumerate(f.chain):
                        print(f"    Step {i+1}: {step['source']} "
                              f"—[{step['technique']}]→ {step['target']}")
                print(f"  Description: {f.technique_description}")
                if f.has_mfa:
                    print(f"  Note:       Principal has MFA enabled")
                print()

            print()

        self._print_summary(findings)

    def _print_summary(self, findings):
        print("=" * 78)
        print("  SUMMARY")
        print("=" * 78)
        counts = {}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if sev in counts:
                color = "" if self.no_color else SEVERITY_COLORS.get(sev, "")
                reset = "" if self.no_color else Style.RESET_ALL
                print(f"  {color}{sev}: {counts[sev]}{reset}")

        principals = set(f.principal_arn for f in findings)
        admin_paths = [f for f in findings if f.severity == "CRITICAL"]
        print(f"\n  Unique principals with escalation paths: {len(principals)}")
        print(f"  Direct paths to admin: {len(admin_paths)}")
        print("=" * 78)
