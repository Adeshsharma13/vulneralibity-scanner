#!/usr/bin/env python3
"""
vuln_scanner.py
----------------
A simple command-line vulnerability scanner (mini project).

Scans a target host for open ports, grabs service banners, flags
outdated software versions and inherently risky/misconfigured
services, and generates a report.

DISCLAIMER: Use this tool only against hosts you own or have explicit
written permission to test. Unauthorized scanning of systems is
illegal in most jurisdictions.

Usage:
    python vuln_scanner.py <target> [options]

Examples:
    python vuln_scanner.py 127.0.0.1
    python vuln_scanner.py scanme.nmap.org --ports 20-100
    python vuln_scanner.py 192.168.1.10 --format json --output report.json
"""

import argparse
import sys
from datetime import datetime

from scanner.port_scanner import scan_host, COMMON_PORTS
from scanner.version_checker import analyze_results
from scanner.report_generator import build_text_report, build_json_report, save_report


def parse_port_range(port_arg):
    """
    Parse a --ports argument like '20-100', '22,80,443', or a mix like
    '20-100,3306,6379' into a {port: name} dict for the scanner.
    """
    ports = {}
    for chunk in port_arg.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, end = chunk.split("-")
            for p in range(int(start), int(end) + 1):
                ports[p] = COMMON_PORTS.get(p, "unknown")
        else:
            p = int(chunk)
            ports[p] = COMMON_PORTS.get(p, "unknown")
    return ports


def print_progress(done, total):
    pct = int((done / total) * 100)
    bar_len = 30
    filled = int(bar_len * done / total)
    bar = "#" * filled + "-" * (bar_len - filled)
    sys.stdout.write(f"\r  Scanning [{bar}] {pct:3d}% ({done}/{total})")
    sys.stdout.flush()
    if done == total:
        sys.stdout.write("\n")


def main():
    parser = argparse.ArgumentParser(
        description="A simple mini vulnerability scanner: open ports, "
                    "outdated versions, and basic misconfigurations.",
    )
    parser.add_argument("target", help="Hostname or IP address to scan")
    parser.add_argument(
        "--ports", default=None,
        help="Port range/list to scan, e.g. '20-100' or '22,80,443'. "
             "Defaults to a curated list of common ports."
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0,
        help="Per-connection timeout in seconds (default: 1.0)"
    )
    parser.add_argument(
        "--workers", type=int, default=50,
        help="Number of concurrent scan threads (default: 50)"
    )
    parser.add_argument(
        "--format", choices=["text", "json"], default="text",
        help="Report output format (default: text)"
    )
    parser.add_argument(
        "--output", default=None,
        help="Path to save the report. If omitted, prints to console only."
    )
    args = parser.parse_args()

    ports = parse_port_range(args.ports) if args.ports else None

    print(f"\nTarget: {args.target}")
    print(f"Ports:  {len(ports) if ports else len(COMMON_PORTS)} to scan\n")

    started_at = datetime.now().isoformat(timespec="seconds")
    try:
        results = scan_host(
            args.target,
            ports=ports,
            max_workers=args.workers,
            timeout=args.timeout,
            progress_callback=print_progress,
        )
    except ValueError as e:
        print(f"\nError: {e}")
        sys.exit(1)

    finished_at = datetime.now().isoformat(timespec="seconds")
    results = analyze_results(results)

    if args.format == "json":
        report = build_json_report(args.target, results, started_at, finished_at)
    else:
        report = build_text_report(args.target, results, started_at, finished_at)

    print("\n" + report)

    if args.output:
        save_report(report, args.output)
        print(f"\nReport saved to: {args.output}")


if __name__ == "__main__":
    main()
