"""
version_checker.py
-------------------
Very lightweight, offline heuristics for flagging:
  1. Outdated / risky software versions found in service banners
  2. Inherently weak or dangerous configurations (e.g. Telnet enabled,
     anonymous-friendly services, default ports for sensitive DBs
     exposed on the network)

This is intentionally rule-based and offline (no CVE database calls)
so the mini-project runs anywhere with zero external dependencies.
It's meant to demonstrate the *approach* used by real scanners like
Nessus/OpenVAS, not to replace them.
"""

import re

# Minimal "known outdated below this version" rules for common
# services. Real tools pull this from a live CVE feed; here it's a
# small illustrative table.
OUTDATED_VERSION_RULES = [
    # (service substring to match in banner, regex to pull version, min safe version)
    {"match": "OpenSSH", "regex": r"OpenSSH[_\s]([\d.]+)", "min_safe": "9.0", "note": "Older OpenSSH releases carry known CVEs (e.g. auth bypass, RCE)."},
    {"match": "Apache", "regex": r"Apache/([\d.]+)", "min_safe": "2.4.58", "note": "Older Apache HTTPD versions are affected by multiple published CVEs."},
    {"match": "nginx", "regex": r"nginx/([\d.]+)", "min_safe": "1.24.0", "note": "Older nginx releases have known vulnerabilities in HTTP/2 and resolver handling."},
    {"match": "vsftpd", "regex": r"vsftpd\s([\d.]+)", "min_safe": "3.0.5", "note": "vsftpd 2.3.4 famously shipped a backdoor; older builds should be replaced."},
    {"match": "ProFTPD", "regex": r"ProFTPD\s([\d.]+)", "min_safe": "1.3.8", "note": "Older ProFTPD builds are affected by remote code execution CVEs."},
    {"match": "MySQL", "regex": r"([\d.]+)-MySQL", "min_safe": "8.0", "note": "MySQL 5.x is EOL and missing years of security patches."},
]

# Ports/services that are considered risky simply by being open,
# regardless of version (weak-by-design or frequently misconfigured).
RISKY_OPEN_SERVICES = {
    21: "FTP often transmits credentials in plaintext; prefer SFTP/FTPS.",
    23: "Telnet transmits everything, including credentials, unencrypted.",
    111: "RPCbind exposure can leak service info useful for further attacks.",
    135: "MSRPC exposed externally has a long history of exploitation (e.g. worms).",
    139: "NetBIOS exposure can allow enumeration and legacy SMB attacks.",
    445: "SMB exposed to the internet is a common ransomware entry point (e.g. EternalBlue).",
    1433: "MSSQL exposed externally invites brute-force and known exploits.",
    3306: "MySQL exposed externally invites brute-force and data exfiltration.",
    3389: "RDP exposed to the internet is one of the top ransomware entry vectors.",
    5432: "PostgreSQL exposed externally invites brute-force and data exfiltration.",
    5900: "VNC is frequently run with weak/no authentication.",
    6379: "Redis has no auth by default and is a common target for hijacking.",
    27017: "MongoDB has historically shipped with no auth enabled by default.",
}


def _version_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def check_banner(banner):
    """
    Inspect a single banner string against the outdated-version rules.
    Returns a finding dict or None if nothing matched.
    """
    if not banner:
        return None

    for rule in OUTDATED_VERSION_RULES:
        if rule["match"].lower() in banner.lower():
            m = re.search(rule["regex"], banner, re.IGNORECASE)
            if not m:
                # Matched the software but couldn't confidently parse a version
                return {
                    "type": "unknown_version",
                    "software": rule["match"],
                    "note": f"{rule['match']} detected but version could not be parsed from the banner; verify manually.",
                    "severity": "Info",
                }

            found_version = m.group(1)
            try:
                if _version_tuple(found_version) < _version_tuple(rule["min_safe"]):
                    return {
                        "type": "outdated_version",
                        "software": rule["match"],
                        "version_found": found_version,
                        "min_safe_version": rule["min_safe"],
                        "note": rule["note"],
                        "severity": "High",
                    }
                # Version parsed fine and meets the minimum -- no finding.
                return None
            except ValueError:
                return {
                    "type": "unknown_version",
                    "software": rule["match"],
                    "note": f"{rule['match']} version '{found_version}' could not be compared; verify manually.",
                    "severity": "Info",
                }
    return None


def check_risky_service(port):
    """Return a finding dict if the given open port is inherently risky."""
    if port in RISKY_OPEN_SERVICES:
        return {
            "type": "risky_service",
            "port": port,
            "note": RISKY_OPEN_SERVICES[port],
            "severity": "Medium",
        }
    return None


def analyze_results(scan_results):
    """
    Run all checks against a list of port_scanner results.
    Returns the same list with a "findings" key added to each entry.
    """
    for result in scan_results:
        findings = []
        if result["open"]:
            risky = check_risky_service(result["port"])
            if risky:
                findings.append(risky)

            banner_finding = check_banner(result["banner"])
            if banner_finding:
                findings.append(banner_finding)

        result["findings"] = findings

    return scan_results
