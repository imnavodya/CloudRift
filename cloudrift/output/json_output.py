import json
import sys
from datetime import datetime, timezone


class JSONOutput:

    def __init__(self, outfile=None):
        self.outfile = outfile

    def render(self, findings, account_info, elapsed):
        report = {
            "tool": "CloudRift",
            "version": "0.1.0",
            "scan_time": datetime.now(timezone.utc).isoformat(),
            "elapsed_seconds": round(elapsed, 2),
            "account_id": account_info["account_id"],
            "caller_arn": account_info["caller_arn"],
            "total_findings": len(findings),
            "severity_counts": self._count_severities(findings),
            "findings": [f.to_dict() for f in findings],
        }

        output = json.dumps(report, indent=2, default=str)

        if self.outfile:
            path = self.outfile if self.outfile.endswith(".json") else f"{self.outfile}.json"
            with open(path, "w") as f:
                f.write(output)
            print(f"[+] JSON report written to {path}")
        else:
            print(output)

    @staticmethod
    def _count_severities(findings):
        counts = {}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts
