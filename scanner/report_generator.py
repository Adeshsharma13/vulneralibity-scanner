"""
report_generator.py
--------------------
Turns raw scan + analysis results into human-readable reports.
Supports plain text (console + .txt file) and JSON output.
"""

import json
from datetime import datetime

SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}


def _severity_counts(results):
    counts = {"High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for r in results:
        for f in r.get("findings", []):
            counts[f["severity"]] += 1
    return counts


def build_text_report(host, results, started_at, finished_at):
    open_ports = [r for r in results if r["open"]]
    all_findings = [(r, f) for r in results for f in r.get("findings", [])]
    all_findings.sort(key=lambda pair: SEVERITY_ORDER.get(pair[1]["severity"], 9))
    counts = _severity_counts(results)

    lines = []
    lines.append("=" * 60)
    lines.append(" VULNERABILITY SCAN REPORT")
    lines.append("=" * 60)
    lines.append(f"Target:        {host}")
    lines.append(f"Started:       {started_at}")
    lines.append(f"Finished:      {finished_at}")
    lines.append(f"Ports scanned: {len(results)}")
    lines.append(f"Ports open:    {len(open_ports)}")
    lines.append(
        f"Findings:      {counts['High']} High, {counts['Medium']} Medium, "
        f"{counts['Low']} Low, {counts['Info']} Info"
    )
    lines.append("-" * 60)

    lines.append("\nOPEN PORTS")
    lines.append("-" * 60)
    if not open_ports:
        lines.append("No open ports found in the scanned range.")
    for r in open_ports:
        banner = f" | Banner: {r['banner']}" if r["banner"] else ""
        lines.append(f"  [{r['port']:>5}] {r['service']:<12} OPEN{banner}")

    lines.append("\nFINDINGS (sorted by severity)")
    lines.append("-" * 60)
    if not all_findings:
        lines.append("No issues flagged by the current rule set. This does NOT")
        lines.append("guarantee the target is secure -- it only means nothing in")
        lines.append("this tool's limited, offline ruleset matched.")
    for r, f in all_findings:
        lines.append(f"\n  Severity: {f['severity']}")
        lines.append(f"  Port:     {r['port']} ({r['service']})")
        if f["type"] == "outdated_version":
            lines.append(f"  Issue:    Outdated {f['software']} detected "
                          f"(found {f['version_found']}, recommended >= {f['min_safe_version']})")
        elif f["type"] == "unknown_version":
            lines.append(f"  Issue:    {f['software']} detected, version unclear")
        elif f["type"] == "risky_service":
            lines.append("  Issue:    Inherently risky service exposed")
        lines.append(f"  Detail:   {f['note']}")

    lines.append("\n" + "=" * 60)
    lines.append(" DISCLAIMER: For educational use on systems you own or have")
    lines.append(" explicit written permission to test. Unauthorized scanning")
    lines.append(" of systems you do not own may be illegal.")
    lines.append("=" * 60)

    return "\n".join(lines)


def build_json_report(host, results, started_at, finished_at):
    counts = _severity_counts(results)
    return json.dumps(
        {
            "target": host,
            "started_at": started_at,
            "finished_at": finished_at,
            "ports_scanned": len(results),
            "ports_open": len([r for r in results if r["open"]]),
            "finding_counts": counts,
            "results": results,
        },
        indent=2,
    )


def save_report(content, path):
    with open(path, "w") as f:
        f.write(content)
    return path
