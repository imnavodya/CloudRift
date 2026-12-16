"""
Interactive terminal mode — run CloudRift and answer prompts step by step.
"""

import sys
import os
import time

try:
    from colorama import init, Fore, Style
    init()
except ImportError:
    class _Stub:
        def __getattr__(self, _):
            return ""
    Fore = Style = _Stub()

from cloudrift import __version__
from cloudrift.aws.collector import AWSCollector
from cloudrift.core.analyzer import Analyzer
from cloudrift.output.console import ConsoleOutput
from cloudrift.output.json_output import JSONOutput
from cloudrift.output.csv_output import CSVOutput
from cloudrift.output.markdown_output import MarkdownOutput


BANNER = rf"""
{Fore.CYAN}{Style.BRIGHT}
  ██████╗██╗      ██████╗ ██╗   ██╗██████╗ ██████╗ ██╗███████╗████████╗
 ██╔════╝██║     ██╔═══██╗██║   ██║██╔══██╗██╔══██╗██║██╔════╝╚══██╔══╝
 ██║     ██║     ██║   ██║██║   ██║██║  ██║██████╔╝██║█████╗     ██║
 ██║     ██║     ██║   ██║██║   ██║██║  ██║██╔══██╗██║██╔══╝     ██║
 ╚██████╗███████╗╚██████╔╝╚██████╔╝██████╔╝██║  ██║██║██║        ██║
  ╚═════╝╚══════╝ ╚═════╝  ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚═╝╚═╝        ╚═╝
{Style.RESET_ALL}
  {Fore.WHITE}{Style.BRIGHT}AWS IAM Privilege Escalation Path Finder{Style.RESET_ALL}
  {Fore.CYAN}Version {__version__}{Style.RESET_ALL}
  {Fore.WHITE}Author: fury{Style.RESET_ALL}
"""


def prompt(text, default=None):
    if default:
        raw = input(f"  {Fore.GREEN}[?]{Style.RESET_ALL} {text} [{Fore.YELLOW}{default}{Style.RESET_ALL}]: ").strip()
        return raw if raw else default
    return input(f"  {Fore.GREEN}[?]{Style.RESET_ALL} {text}: ").strip()


def menu(title, options):
    print()
    print(f"  {Fore.CYAN}{Style.BRIGHT}{title}{Style.RESET_ALL}")
    print(f"  {'-' * len(title)}")
    for i, (label, desc) in enumerate(options, 1):
        print(f"  {Fore.YELLOW}[{i}]{Style.RESET_ALL} {label:<25} {Fore.WHITE}{desc}{Style.RESET_ALL}")
    print()
    while True:
        choice = prompt("Select an option", "1")
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(options):
                return idx
        except ValueError:
            pass
        print(f"  {Fore.RED}[!] Invalid choice. Enter 1-{len(options)}{Style.RESET_ALL}")


def section(text):
    print()
    print(f"  {Fore.CYAN}{Style.BRIGHT}{'=' * 60}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}{Style.BRIGHT}  {text}{Style.RESET_ALL}")
    print(f"  {Fore.CYAN}{Style.BRIGHT}{'=' * 60}{Style.RESET_ALL}")
    print()


def info(text):
    print(f"  {Fore.BLUE}[*]{Style.RESET_ALL} {text}")


def success(text):
    print(f"  {Fore.GREEN}[+]{Style.RESET_ALL} {text}")


def error(text):
    print(f"  {Fore.RED}[!]{Style.RESET_ALL} {text}")


def warning(text):
    print(f"  {Fore.YELLOW}[!]{Style.RESET_ALL} {text}")


def run_interactive():
    print(BANNER)

    section("AUTHENTICATION")

    auth_mode = menu("How do you want to authenticate?", [
        ("AWS CLI Profile", "Use a configured AWS CLI profile"),
        ("Access Keys", "Enter AWS access key and secret key"),
        ("Environment Variables", "Use AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY"),
        ("Demo Environment", "Run against built-in demo data (no AWS needed)"),
    ])

    profile = None
    region = None
    access_key = None
    secret_key = None
    session_token = None
    use_demo = False

    if auth_mode == 3:
        use_demo = True
        success("Demo environment selected — no AWS credentials needed")
    elif auth_mode == 0:
        profile = prompt("AWS profile name", "default")
        region = prompt("AWS region", "us-east-1")
    elif auth_mode == 1:
        access_key = prompt("AWS Access Key ID")
        secret_key = prompt("AWS Secret Access Key")
        session_token_input = input(f"  {Fore.GREEN}[?]{Style.RESET_ALL} Session Token (press Enter to skip): ").strip()
        if session_token_input:
            session_token = session_token_input
        region = prompt("AWS region", "us-east-1")
    elif auth_mode == 2:
        region = prompt("AWS region", "us-east-1")
        if not os.environ.get("AWS_ACCESS_KEY_ID"):
            error("AWS_ACCESS_KEY_ID not set in environment")
            sys.exit(1)
        success("Found AWS credentials in environment variables")

    section("SCAN OPTIONS")

    severity_choice = menu("Minimum severity to report", [
        ("All findings", "Show CRITICAL, HIGH, MEDIUM, and LOW"),
        ("HIGH and above", "Show only CRITICAL and HIGH"),
        ("CRITICAL only", "Show only CRITICAL findings"),
    ])

    severity_filter = {0: None, 1: "HIGH", 2: "CRITICAL"}[severity_choice]

    scan_choice = menu("Scan type", [
        ("Full Scan", "All escalation checks including cross-service"),
        ("Quick Scan", "IAM-only checks, skip cross-service (faster)"),
    ])

    skip_service = scan_choice == 1

    principal_input = input(f"  {Fore.GREEN}[?]{Style.RESET_ALL} Scan specific principal ARN (press Enter for all): ").strip()
    principal_filter = principal_input if principal_input else None

    threads = int(prompt("Scanner threads", "10"))

    section("OUTPUT FORMAT")

    output_choice = menu("How do you want the results?", [
        ("Console", "Print results to terminal with colors"),
        ("JSON", "Save as JSON file"),
        ("CSV", "Save as CSV file"),
        ("Markdown", "Save as Markdown report"),
        ("All formats", "Generate all output formats"),
    ])

    output_formats = {
        0: ["console"],
        1: ["json"],
        2: ["csv"],
        3: ["markdown"],
        4: ["console", "json", "csv", "markdown"],
    }[output_choice]

    outfile = None
    if output_choice > 0:
        outfile = prompt("Output file path (without extension)", "cloudrift_report")

    section("STARTING SCAN")

    start_time = time.time()

    try:
        if use_demo:
            from cloudrift.demo import build_demo_environment
            info("Loading demo environment (Acme Corp)...")
            iam_data = build_demo_environment()
            account_info = {
                "account_id": iam_data["account_id"],
                "caller_arn": f"arn:aws:iam::{iam_data['account_id']}:user/security-auditor",
            }
            success(f"Account: {account_info['account_id']} (demo)")
        else:
            info("Connecting to AWS...")
            collector = AWSCollector(
                profile=profile,
                region=region,
                access_key=access_key,
                secret_key=secret_key,
                session_token=session_token,
            )
            account_info = collector.get_account_info()
            success(f"Account: {account_info['account_id']} ({account_info['caller_arn']})")
            print()

            info("Enumerating IAM principals and policies...")
            iam_data = collector.collect_all(
                threads=threads,
                principal_filter=principal_filter,
            )
        success(f"Found {len(iam_data['users'])} users, "
                f"{len(iam_data['roles'])} roles, "
                f"{len(iam_data['groups'])} groups, "
                f"{len(iam_data['policies'])} policies")
    except Exception as e:
        error(f"AWS connection failed: {e}")
        sys.exit(1)

    print()
    info("Analyzing privilege escalation paths...")
    analyzer = Analyzer(iam_data, skip_service=skip_service)
    findings = analyzer.analyze()

    if severity_filter:
        severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        cutoff = severity_order.index(severity_filter)
        findings = [f for f in findings if severity_order.index(f.severity) <= cutoff]

    elapsed = time.time() - start_time
    success(f"Analysis complete — {len(findings)} escalation paths found in {elapsed:.1f}s")

    section("RESULTS")

    for fmt in output_formats:
        if fmt == "console":
            ConsoleOutput(no_color=False).render(findings, account_info, elapsed)
        elif fmt == "json":
            JSONOutput(outfile=outfile).render(findings, account_info, elapsed)
        elif fmt == "csv":
            CSVOutput(outfile=outfile).render(findings, account_info, elapsed)
        elif fmt == "markdown":
            MarkdownOutput(outfile=outfile).render(findings, account_info, elapsed)

    graph = analyzer.get_graph()
    stats = graph.stats()

    print()
    section("GRAPH EXPORT")

    export_graph = menu("Export escalation graph?", [
        ("Yes — DOT file", "Export as Graphviz DOT for visualization"),
        ("No — skip", "Don't export the graph"),
    ])

    if export_graph == 0:
        dot_path = prompt("DOT file path", "cloudrift_graph.dot")
        dot = graph.to_dot()
        with open(dot_path, "w") as f:
            f.write(dot)
        success(f"Graph exported to {dot_path}")
        info(f"Visualize with: dot -Tpng {dot_path} -o graph.png")

    section("SCAN COMPLETE")

    print(f"  {Fore.WHITE}Nodes:       {stats['nodes']}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Edges:       {stats['edges']}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Admin nodes: {stats['admin_nodes']}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Findings:    {len(findings)}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Duration:    {elapsed:.1f}s{Style.RESET_ALL}")
    print()
    success("Done. Stay ethical. Stay curious.")
    print()
