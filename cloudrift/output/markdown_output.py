import sys
from datetime import datetime, timezone


class MarkdownOutput:

    def __init__(self, outfile=None):
        self.outfile = outfile

    def render(self, findings, account_info, elapsed):
        lines = self._build(findings, account_info, elapsed)
        output = "\n".join(lines)

        if self.outfile:
            path = self.outfile if self.outfile.endswith(".md") else f"{self.outfile}.md"
            with open(path, "w") as f:
                f.write(output)
            print(f"[+] Markdown report written to {path}")
        else:
            print(output)

    def _build(self, findings, account_info, elapsed):
        lines = []
        lines.append("# CloudRift Scan Report")
        lines.append("")
        lines.append(f"**Account:** {account_info['account_id']}")
        lines.append(f"**Scanned by:** {account_info['caller_arn']}")
        lines.append(f"**Date:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
        lines.append(f"**Duration:** {elapsed:.1f}s")
        lines.append(f"**Total findings:** {len(findings)}")
        lines.append("")

        lines.append("## Summary")
        lines.append("")
        lines.append("| Severity | Count |")
        lines.append("|----------|-------|")
        counts = {}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            if sev in counts:
                lines.append(f"| {sev} | {counts[sev]} |")
        lines.append("")

        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            group = [f for f in findings if f.severity == severity]
            if not group:
                continue

            lines.append(f"## {severity} ({len(group)})")
            lines.append("")

            for f in group:
                lines.append(f"### {f.technique} — {f.principal_name}")
                lines.append("")
                lines.append(f"- **Principal:** `{f.principal_arn}`")
                lines.append(f"- **Type:** {f.principal_type}")
                lines.append(f"- **Category:** {f.category}")
                lines.append(f"- **Target:** `{f.target}`")
                lines.append(f"- **Required actions:** `{', '.join(f.required_actions)}`")
                if f.mitre_id:
                    lines.append(f"- **MITRE ATT&CK:** {f.mitre_id}")
                if f.chain:
                    lines.append(f"- **Chain depth:** {f.chain_depth} steps")
                    for i, step in enumerate(f.chain):
                        lines.append(
                            f"  - Step {i+1}: `{step['source']}` "
                            f"→ `{step['target']}` via **{step['technique']}**"
                        )
                lines.append(f"- **Description:** {f.technique_description}")
                if f.has_mfa:
                    lines.append(f"- **Note:** Principal has MFA enabled")
                lines.append("")

        return lines
