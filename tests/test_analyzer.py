"""
Test the analyzer with mock IAM data — no AWS account needed.
Demonstrates how CloudRift detects escalation paths.
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cloudrift.mock_data import build_mock_iam_data
from cloudrift.core.analyzer import Analyzer
from cloudrift.output.console import ConsoleOutput


def main():
    print("=" * 60)
    print("  CloudRift — Test with Mock IAM Data")
    print("=" * 60)
    print()

    iam_data = build_mock_iam_data()

    print(f"[*] Mock account: {iam_data['account_id']}")
    print(f"[*] Users: {len(iam_data['users'])}")
    print(f"[*] Roles: {len(iam_data['roles'])}")
    print(f"[*] Groups: {len(iam_data['groups'])}")
    print()

    analyzer = Analyzer(iam_data)
    findings = analyzer.analyze()

    account_info = {
        "account_id": iam_data["account_id"],
        "caller_arn": "arn:aws:iam::123456789012:user/scanner",
    }

    console = ConsoleOutput(no_color=False)
    console.render(findings, account_info, 0.42)

    print()
    print("=" * 60)
    print("  Graph Statistics")
    print("=" * 60)
    graph = analyzer.get_graph()
    stats = graph.stats()
    print(f"  Nodes: {stats['nodes']}")
    print(f"  Edges: {stats['edges']}")
    print(f"  Admin nodes: {stats['admin_nodes']}")
    print()

    dot = graph.to_dot()
    dot_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cloudrift_graph.dot")
    dot_path = os.path.normpath(dot_path)
    with open(dot_path, "w") as f:
        f.write(dot)
    print(f"  Graph DOT file: {dot_path}")
    print()

    return len(findings)


if __name__ == "__main__":
    count = main()
    print(f"Test complete: {count} findings detected.")
