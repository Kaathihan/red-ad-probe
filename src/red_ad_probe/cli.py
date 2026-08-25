"""Command-line interface for red-ad-probe."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from red_ad_probe import __version__
from red_ad_probe.cloud_probe import (
    analyze_tenant_posture,
    load_tenant_posture,
    probe_live_graph,
)
from red_ad_probe.external_recon import run_external_recon
from red_ad_probe.fixtures import write_sample_posture
from red_ad_probe.models import AssessmentReport
from red_ad_probe.report import render_markdown, write_outputs


def build_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="red-ad-probe",
        description=(
            "Read-only external & cloud identity attack-surface prober for "
            "authorized security assessments."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # init-sample
    init_p = subparsers.add_parser(
        "init-sample",
        help="Write a sanitized sample Entra/M365 tenant posture JSON file.",
    )
    init_p.add_argument(
        "--out",
        default="tenant-posture.json",
        help="Output path for the sample JSON fixture (default: tenant-posture.json).",
    )

    # recon
    recon_p = subparsers.add_parser(
        "recon",
        help="Run passive/authorized external identity & domain reconnaissance.",
    )
    recon_p.add_argument("--domain", required=True, help="Target domain (e.g., example.com).")
    recon_p.add_argument("--md", dest="md_path", help="Write Markdown report to path.")
    recon_p.add_argument("--json", dest="json_path", help="Write JSON report to path.")
    recon_p.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Network timeout in seconds (default: 10.0).",
    )

    # probe-tenant
    probe_p = subparsers.add_parser(
        "probe-tenant",
        help="Analyze Entra/M365 tenant posture from JSON or live read-only Microsoft Graph.",
    )
    source_group = probe_p.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--input",
        dest="input_path",
        help="Path to exported tenant posture JSON file.",
    )
    source_group.add_argument(
        "--live-graph",
        action="store_true",
        help="Query live Microsoft Graph v1.0 (read-only) using GRAPH_TOKEN env var.",
    )
    probe_p.add_argument("--md", dest="md_path", help="Write Markdown report to path.")
    probe_p.add_argument("--json", dest="json_path", help="Write JSON report to path.")
    probe_p.add_argument(
        "--stale-days",
        type=int,
        default=90,
        help="Inactivity threshold in days for privileged accounts (default: 90).",
    )
    probe_p.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Network timeout in seconds for --live-graph (default: 15.0).",
    )

    return parser


def _print_summary(report: AssessmentReport) -> None:
    counts = report.summary_counts()
    print(
        f"[{report.mode}] target={report.target} "
        f"findings={len(report.findings)} "
        f"(critical={counts['critical']}, high={counts['high']}, "
        f"medium={counts['medium']}, low={counts['low']}, info={counts['info']})"
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "init-sample":
            out_path = write_sample_posture(args.out)
            print(f"Wrote sample tenant posture fixture to {out_path}")
            return 0

        if args.command == "recon":
            report = run_external_recon(args.domain, timeout=args.timeout)
            write_outputs(report, md_path=args.md_path, json_path=args.json_path)
            _print_summary(report)
            if not args.md_path and not args.json_path:
                print()
                print(render_markdown(report))
            return 0

        if args.command == "probe-tenant":
            if args.live_graph:
                report = probe_live_graph(
                    stale_days=args.stale_days, timeout=args.timeout
                )
            else:
                data = load_tenant_posture(args.input_path)
                report = analyze_tenant_posture(data, stale_days=args.stale_days)
            write_outputs(report, md_path=args.md_path, json_path=args.json_path)
            _print_summary(report)
            if not args.md_path and not args.json_path:
                print()
                print(render_markdown(report))
            return 0
    except (ValueError, PermissionError, FileNotFoundError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
