"""Command-line entry point: python -m iam_analyzer.cli <policy.json> [...]"""
from __future__ import annotations

import argparse
import json
import logging
import sys

from .analyzer import (PolicyError, analyze_identity_policy, analyze_trust_policy,
                       load_policy, sort_findings, SEVERITY_ORDER)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Find least-privilege risks in IAM policy JSON.")
    parser.add_argument("paths", nargs="+", help="policy JSON files")
    parser.add_argument("--trust", action="store_true", help="treat files as role trust policies")
    parser.add_argument("--trusted-account", action="append", default=[],
                        help="12-digit account ID that is approved for cross-account trust")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default="HIGH",
                        help="exit 1 if any finding is at or above this severity (for CI)")
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING,
                        format="%(levelname)s %(message)s")

    report, worst, errors = {}, 99, 0
    for path in args.paths:
        try:
            doc = load_policy(path)
        except (OSError, PolicyError) as exc:
            logging.error("%s", exc)
            errors += 1
            continue
        findings = (analyze_trust_policy(doc, args.trusted_account) if args.trust
                    else analyze_identity_policy(doc))
        findings = sort_findings(findings)
        report[path] = [f.to_dict() for f in findings]
        for f in findings:
            worst = min(worst, SEVERITY_ORDER[f.severity])

    if args.format == "json":
        print(json.dumps(report, indent=2))
    else:
        for path, items in report.items():
            print(f"\n{path}: {len(items)} finding(s)")
            for f in items:
                print(f"  [{f['severity']}] {f['rule_id']} stmt {f['statement_index']}: {f['message']}")
                print(f"      fix: {f['recommendation']}")
    if errors:
        return 2
    return 1 if worst <= SEVERITY_ORDER[args.fail_on] else 0


if __name__ == "__main__":
    sys.exit(main())
