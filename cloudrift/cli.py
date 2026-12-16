import argparse
import sys
import time

from cloudrift import __version__
from cloudrift.core.analyzer import Analyzer
from cloudrift.aws.collector import AWSCollector
from cloudrift.output.console import ConsoleOutput
from cloudrift.output.json_output import JSONOutput
from cloudrift.output.csv_output import CSVOutput
from cloudrift.output.markdown_output import MarkdownOutput


BANNER = r"""
  ██████╗██╗      ██████╗ ██╗   ██╗██████╗ ██████╗ ██╗███████╗████████╗
 ██╔════╝██║     ██╔═══██╗██║   ██║██╔══██╗██╔══██╗██║██╔════╝╚══██╔══╝
 ██║     ██║     ██║   ██║██║   ██║██║  ██║██████╔╝██║█████╗     ██║
 ██║     ██║     ██║   ██║██║   ██║██║  ██║██╔══██╗██║██╔══╝     ██║
 ╚██████╗███████╗╚██████╔╝╚██████╔╝██████╔╝██║  ██║██║██║        ██║
  ╚═════╝╚══════╝ ╚═════╝  ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝╚═╝        ╚═╝

  AWS IAM Privilege Escalation Path Finder v{version}
  https://github.com/imnavodya/CloudRift
""".format(version=__version__)


def build_parser():
    parser = argparse.ArgumentParser(
        description="CloudRift — AWS IAM Privilege Escalation Path Finder",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  cloudrift --profile myaccount\n"
               "  cloudrift --profile myaccount --output json --outfile results.json\n"
               "  cloudrift --profile myaccount --severity HIGH --output markdown\n"
               "  cloudrift --principal arn:aws:iam::123456789012:user/dev-user\n",
    )

    auth_group = parser.add_argument_group("Authentication")
    auth_group.add_argument(
        "--profile", default=None,
        help="AWS CLI profile name (default: default profile or env vars)",
    )
    auth_group.add_argument(
        "--region", default=None,
        help="AWS region (default: profile default or us-east-1)",
    )
    auth_group.add_argument(
        "--access-key", default=None, dest="access_key",
        help="AWS access key ID (alternative to --profile)",
    )
    auth_group.add_argument(
        "--secret-key", default=None, dest="secret_key",
        help="AWS secret access key",
    )
    auth_group.add_argument(
        "--session-token", default=None, dest="session_token",
        help="AWS session token (for temporary credentials)",
    )

    scan_group = parser.add_argument_group("Scan Options")
    scan_group.add_argument(
        "--principal", default=None,
        help="Only analyze a specific principal ARN (user/role)",
    )
    scan_group.add_argument(
        "--severity", default=None,
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Only show findings at or above this severity",
    )
    scan_group.add_argument(
        "--skip-service-checks", action="store_true", dest="skip_service",
        help="Skip cross-service escalation checks (faster scan)",
    )
    scan_group.add_argument(
        "--threads", type=int, default=10,
        help="Number of concurrent threads (default: 10)",
    )

    output_group = parser.add_argument_group("Output")
    output_group.add_argument(
        "--output", "-o", default="console",
        choices=["console", "json", "csv", "markdown", "all"],
        help="Output format (default: console)",
    )
    output_group.add_argument(
        "--outfile", default=None,
        help="Output file path (default: stdout or auto-named)",
    )
    output_group.add_argument(
        "--quiet", "-q", action="store_true",
        help="Suppress banner and progress output",
    )
    output_group.add_argument(
        "--no-color", action="store_true", dest="no_color",
        help="Disable colored output",
    )

    parser.add_argument(
        "--demo", action="store_true",
        help="Run against a built-in demo environment (no AWS account needed)",
    )

    parser.add_argument(
        "--version", "-v", action="version",
        version=f"CloudRift v{__version__}",
    )

    return parser


def get_output_handler(fmt, outfile, no_color):
    handlers = {
        "console": lambda: ConsoleOutput(no_color=no_color),
        "json": lambda: JSONOutput(outfile=outfile),
        "csv": lambda: CSVOutput(outfile=outfile),
        "markdown": lambda: MarkdownOutput(outfile=outfile),
    }
    return handlers[fmt]()


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.quiet:
        print(BANNER)

    start_time = time.time()

    try:
        if args.demo:
            from cloudrift.demo import build_demo_environment
            iam_data = build_demo_environment()
            account_info = {
                "account_id": iam_data["account_id"],
                "caller_arn": f"arn:aws:iam::{iam_data['account_id']}:user/security-auditor",
            }
            if not args.quiet:
                print("[*] Loading demo environment (Acme Corp)...")
                print(f"[+] Account: {account_info['account_id']} (demo)")
                print(f"[+] Loaded {len(iam_data['users'])} users, "
                      f"{len(iam_data['roles'])} roles, "
                      f"{len(iam_data['groups'])} groups, "
                      f"{len(iam_data['policies'])} policies")
                print()
        else:
            collector = AWSCollector(
                profile=args.profile,
                region=args.region,
                access_key=args.access_key,
                secret_key=args.secret_key,
                session_token=args.session_token,
            )

            if not args.quiet:
                print("[*] Authenticating to AWS...")
            account_info = collector.get_account_info()
            if not args.quiet:
                print(f"[+] Account: {account_info['account_id']} ({account_info['caller_arn']})")
                print()

            if not args.quiet:
                print("[*] Enumerating IAM principals and policies...")
            iam_data = collector.collect_all(
                threads=args.threads,
                principal_filter=args.principal,
            )
            if not args.quiet:
                print(f"[+] Found {len(iam_data['users'])} users, "
                      f"{len(iam_data['roles'])} roles, "
                      f"{len(iam_data['groups'])} groups, "
                      f"{len(iam_data['policies'])} policies")
                print()

        if not args.quiet:
            print("[*] Analyzing privilege escalation paths...")
        analyzer = Analyzer(iam_data, skip_service=args.skip_service)
        findings = analyzer.analyze()

        if args.severity:
            severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            cutoff = severity_order.index(args.severity)
            findings = [f for f in findings if severity_order.index(f.severity) <= cutoff]

        elapsed = time.time() - start_time

        if not args.quiet:
            print(f"[+] Found {len(findings)} escalation paths in {elapsed:.1f}s")
            print()

        if args.output == "all":
            for fmt in ["console", "json", "csv", "markdown"]:
                handler = get_output_handler(fmt, args.outfile, args.no_color)
                handler.render(findings, account_info, elapsed)
        else:
            handler = get_output_handler(args.output, args.outfile, args.no_color)
            handler.render(findings, account_info, elapsed)

    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        sys.exit(130)
    except Exception as e:
        print(f"\n[!] Error: {e}", file=sys.stderr)
        if "--debug" in sys.argv:
            raise
        sys.exit(1)


if __name__ == "__main__":
    main()
