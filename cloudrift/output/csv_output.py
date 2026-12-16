import csv
import io
import sys


class CSVOutput:

    HEADERS = [
        "severity",
        "principal_name",
        "principal_type",
        "principal_arn",
        "technique",
        "category",
        "target",
        "required_actions",
        "chain_depth",
        "has_mfa",
        "mitre_id",
        "description",
    ]

    def __init__(self, outfile=None):
        self.outfile = outfile

    def render(self, findings, account_info, elapsed):
        if self.outfile:
            path = self.outfile if self.outfile.endswith(".csv") else f"{self.outfile}.csv"
            with open(path, "w", newline="") as f:
                self._write(f, findings)
            print(f"[+] CSV report written to {path}")
        else:
            buf = io.StringIO()
            self._write(buf, findings)
            print(buf.getvalue())

    def _write(self, f, findings):
        writer = csv.DictWriter(f, fieldnames=self.HEADERS)
        writer.writeheader()
        for finding in findings:
            writer.writerow({
                "severity": finding.severity,
                "principal_name": finding.principal_name,
                "principal_type": finding.principal_type,
                "principal_arn": finding.principal_arn,
                "technique": finding.technique,
                "category": finding.category,
                "target": finding.target,
                "required_actions": "; ".join(finding.required_actions),
                "chain_depth": finding.chain_depth,
                "has_mfa": finding.has_mfa,
                "mitre_id": finding.mitre_id,
                "description": finding.technique_description,
            })
