# Vulnerability Scanner (Mini Project)

This is a mini project I built where the script scans a target (like your own PC or a device on your network) to find open ports and check for outdated or risky software/services running on them. It then creates a simple report showing what was found.

The goal of this project was to understand the basics of how penetration testing / vulnerability assessment tools work, at a beginner level.

> Note: Only use this on your own devices or devices you have permission to scan. Scanning devices you don't own without permission is illegal.

## What it does

- Scans common ports on a target IP/host to see which ones are open
- Tries to grab the "banner" (basically what the service says when you connect to it) to figure out what software/version is running
- Checks that banner against a small list of known outdated versions
- Also flags certain ports as risky just because they're open (like Telnet or SMB), since those are commonly abused
- Puts everything into a report, either as plain text or JSON, sorted by how serious each finding is

## Project Files

```
vuln-scanner/
├── vuln_scanner.py         -> the main file you run
├── scanner/
│   ├── port_scanner.py     -> scans ports + grabs banners
│   ├── version_checker.py  -> checks for outdated versions / risky ports
│   └── report_generator.py -> builds the final report
├── reports/
│   └── sample_report.txt   -> example of what the output looks like
└── requirements.txt
```

## How to run it

You need Python installed (3.8 or higher). No extra libraries needed, it just uses Python's built-in stuff.

```bash
python vuln_scanner.py <ip-address>
```

Example (scanning your own PC):
```bash
python vuln_scanner.py 127.0.0.1
```

You can also scan a custom port range:
```bash
python vuln_scanner.py 127.0.0.1 --ports 1-1000
```

Or save the report to a file:
```bash
python vuln_scanner.py 127.0.0.1 --output myreport.txt
```

## Example Output

```
OPEN PORTS
------------------------------------------------------------
  [ 445] SMB          OPEN

FINDINGS (sorted by severity)
------------------------------------------------------------
  Severity: Medium
  Port:     445 (SMB)
  Issue:    Inherently risky service exposed
  Detail:   SMB exposed to the internet is a common ransomware entry point.
```

(Full sample in `reports/sample_report.txt`)

## What I Learned

- How port scanning actually works under the hood (basically just trying to connect to each port and seeing if it responds)
- What "banner grabbing" means and how services reveal their version info
- Why some open ports (like Telnet, SMB) are considered risky even without checking their version
- That an open port isn't automatically dangerous — it depends on things like whether it's exposed to the public internet or just a private home network

## Limitations

- Only checks a small list of ports, not the full 65535 range (though you can specify a custom range)
- The list of "outdated" software versions is small and just for demonstration, not a real up-to-date vulnerability database
- Doesn't do deep exploitation testing, just surface-level checks

## Tools Used

- Python 3
- Standard library only (socket, concurrent.futures, argparse, json)
