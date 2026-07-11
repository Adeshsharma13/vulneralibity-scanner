# Vulnerability Scanner (Mini Project)

A simple Python command-line tool that scans a target host for open ports
and weak/outdated configurations, then generates a vulnerability report.
Built as a mini-project to learn the fundamentals behind tools like Nmap
and Nessus/OpenVAS.

> ⚠️ **Disclaimer:** Only scan hosts you own or have explicit written
> permission to test. Unauthorized scanning of systems is illegal in most
> jurisdictions. This project is for educational use.

## Key Features

- **Port scanning** — multi-threaded TCP connect scan across a curated list
  of common ports (or a custom range you specify)
- **Banner grabbing** — reads service banners, including a lightweight HTTP
  probe for web servers that stay silent until spoken to
- **Outdated software detection** — flags known-old versions of OpenSSH,
  Apache, nginx, vsftpd, ProFTPD, and MySQL against a minimum "safe" version
- **Weak configuration detection** — flags inherently risky exposed services
  (Telnet, unauthenticated Redis/MongoDB, RDP, SMB, etc.)
- **Report generation** — clean text report or machine-readable JSON, with
  findings sorted by severity (High / Medium / Low / Info)

## Expected Outcome

Running this project gives hands-on insight into how basic penetration
testing and vulnerability assessment tools work under the hood: enumerating
attack surface (open ports), fingerprinting software (banners), and mapping
that information to known risks.

## Project Structure

```
vuln-scanner/
├── vuln_scanner.py           # CLI entry point
├── scanner/
│   ├── port_scanner.py       # TCP port scanning + banner grabbing
│   ├── version_checker.py    # Outdated version / risky service rules
│   └── report_generator.py   # Text & JSON report building
├── reports/
│   └── sample_report.txt     # Example output
├── requirements.txt
└── README.md
```

## Requirements

- Python 3.8+
- No third-party dependencies (standard library only)

## Usage

```bash
# Scan common ports on a target
python vuln_scanner.py 127.0.0.1

# Scan a custom port range
python vuln_scanner.py scanme.nmap.org --ports 20-100

# Scan specific ports (mix ranges and individual ports)
python vuln_scanner.py 192.168.1.10 --ports 22,80,443,8080

# Save a JSON report
python vuln_scanner.py 192.168.1.10 --format json --output reports/scan.json

# Tune performance
python vuln_scanner.py 192.168.1.10 --timeout 0.5 --workers 100
```

### CLI Options

| Flag         | Description                                             | Default |
|--------------|----------------------------------------------------------|---------|
| `target`     | Hostname or IP to scan (required)                        | —       |
| `--ports`    | Port range/list, e.g. `20-100` or `22,80,443`             | curated common ports |
| `--timeout`  | Per-connection timeout in seconds                         | `1.0`   |
| `--workers`  | Concurrent scan threads                                   | `50`    |
| `--format`   | `text` or `json`                                           | `text`  |
| `--output`   | File path to save the report                              | none (console only) |

### Sample Output

See [`reports/sample_report.txt`](reports/sample_report.txt) for a full
example, or the excerpt below:

```
OPEN PORTS
------------------------------------------------------------
  [   21] FTP          OPEN | Banner: 220 (vsFTPd 2.3.4)
  [   22] SSH          OPEN | Banner: SSH-2.0-OpenSSH_7.4

FINDINGS (sorted by severity)
------------------------------------------------------------
  Severity: High
  Port:     21 (FTP)
  Issue:    Outdated vsftpd detected (found 2.3.4, recommended >= 3.0.5)
  Detail:   vsftpd 2.3.4 famously shipped a backdoor; older builds should be replaced.
```

## How It Works

1. **`port_scanner.py`** opens a TCP connection to each target port using a
   thread pool. Open ports get a follow-up attempt to read a banner
   (and, for HTTP/HTTPS ports, a minimal `HEAD /` request to pull the
   `Server` header).
2. **`version_checker.py`** matches banners against a small rule table of
   known software and minimum "safe" versions, and separately flags ports
   that are risky simply by being exposed (e.g. Telnet, Redis with no auth).
3. **`report_generator.py`** assembles the results into a readable text
   report or structured JSON, sorted by severity.

## Limitations (by design, for a mini project)

- Only does a TCP connect scan (no SYN/stealth scanning, no UDP)
- Version rules are a small illustrative table, not a live CVE feed
- Banner-based fingerprinting can be spoofed or masked by the target
- Not a replacement for production tools like Nmap, Nessus, or OpenVAS

## Ideas for Extending This Project

- Add UDP scanning
- Pull real-time CVE data from the NVD API
- Add SSL/TLS certificate expiry and weak-cipher checks
- Export an HTML report with charts
- Add a `--threads-safe` rate limiter to avoid tripping IDS/IPS on real networks

## License

MIT — free to use for learning and coursework.
