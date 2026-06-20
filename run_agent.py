#!/usr/bin/env python3
"""Run the SQL injection scanner against an authorized target."""

import argparse
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from sqli_agent.agent import SQLiDetectionAgent
from sqli_agent.classifier import ClassificationError
from sqli_agent.utils import normalize_base_url


def main():
    parser = argparse.ArgumentParser(description="SQL Injection Detection Agent")
    parser.add_argument(
        "--target",
        "-t",
        default="http://127.0.0.1:5001",
        help="Authorized target URL",
    )
    args = parser.parse_args()
    target = normalize_base_url(args.target)

    print()
    print("=" * 62)
    print("  SQL INJECTION DETECTION AGENT")
    print("=" * 62)
    print(f"  Target: {target}")
    print()

    findings = SQLiDetectionAgent(target).run()

    print()
    print("=" * 62)
    if findings:
        print(f"  RESULT: {len(findings)} VULNERABILITIES DETECTED")
        print("=" * 62)
        print(f"\n  {'#':<4} {'Type':<25} {'Severity':<10} {'CVSS':<6} {'Endpoint'}")
        print(f"  {'-' * 58}")
        for index, finding in enumerate(findings, 1):
            print(
                f"  {index:<4} {finding.vuln_type:<25} "
                f"{finding.severity:<10} {finding.cvss:<6} {finding.endpoint}"
            )
    else:
        print("  RESULT: NO VULNERABILITIES DETECTED")
        print("=" * 62)

    report_dir = os.path.abspath("reports")
    print(f"\n  Reports: {report_dir}")
    try:
        os.makedirs("dashboard", exist_ok=True)
        shutil.copy("reports/sqli_report.json", "dashboard/sqli_report.json")
    except OSError:
        pass
    print()
    return len(findings)


if __name__ == "__main__":
    try:
        count = main()
        sys.exit(0 if count > 0 else 1)
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted")
        sys.exit(130)
    except ClassificationError as exc:
        print("\n[!] Scan incomplete after Gemini retries and model fallback.")
        print(f"    {exc}")
        print(f"    Partial reports: {os.path.abspath('reports')}")
        try:
            os.makedirs("dashboard", exist_ok=True)
            shutil.copy(
                "reports/sqli_report.json",
                "dashboard/sqli_report.json",
            )
        except OSError:
            pass
        sys.exit(2)
    except Exception as exc:
        print(f"\n[!] Fatal error: {exc}")
        sys.exit(2)
