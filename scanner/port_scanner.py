"""
port_scanner.py
----------------
Handles TCP port scanning against a target host using a thread pool
for speed. Also performs basic banner grabbing so the version_checker
module can look for outdated / risky software versions.
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

# A reasonably small "common ports" list keeps scans fast and focused.
# Feel free to extend this or swap in a full 1-65535 range scan.
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    111: "RPCbind",
    135: "MSRPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle DB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}


def _grab_banner(sock):
    """Try to read a service banner from an already-connected socket."""
    try:
        sock.settimeout(1.0)
        banner = sock.recv(1024).decode(errors="ignore").strip()
        return banner if banner else None
    except Exception:
        return None


def _probe_http(host, port, use_ssl=False):
    """
    Send a minimal HTTP request to pull the Server header, since many
    web servers don't send a banner until spoken to.
    """
    import ssl as ssl_lib
    try:
        raw = socket.create_connection((host, port), timeout=1.5)
        s = ssl_lib.wrap_socket(raw) if use_ssl else raw
        s.settimeout(1.5)
        s.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = s.recv(2048).decode(errors="ignore")
        s.close()
        for line in data.split("\r\n"):
            if line.lower().startswith("server:"):
                return line.split(":", 1)[1].strip()
        return None
    except Exception:
        return None


def scan_port(host, port, service_name, timeout=1.0):
    """
    Attempt a TCP connect to a single port. Returns a result dict
    describing whether it's open and any banner/version info found.
    """
    result = {
        "port": port,
        "service": service_name,
        "open": False,
        "banner": None,
    }

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            conn_result = sock.connect_ex((host, port))
            if conn_result == 0:
                result["open"] = True
                banner = _grab_banner(sock)

                # Fall back to an HTTP probe for web ports, which usually
                # stay silent until you send a request.
                if not banner and port in (80, 8080):
                    banner = _probe_http(host, port, use_ssl=False)
                elif not banner and port in (443, 8443):
                    banner = _probe_http(host, port, use_ssl=True)

                result["banner"] = banner
    except socket.gaierror:
        raise ValueError(f"Could not resolve host: {host}")
    except Exception:
        pass

    return result


def scan_host(host, ports=None, max_workers=50, timeout=1.0, progress_callback=None):
    """
    Scan a host across a set of ports concurrently.

    Args:
        host: hostname or IP to scan
        ports: dict of {port: service_name}; defaults to COMMON_PORTS
        max_workers: thread pool size
        timeout: per-connection timeout in seconds
        progress_callback: optional fn(done, total) called after each port

    Returns:
        list of result dicts, open ports first, sorted by port number
    """
    ports = ports or COMMON_PORTS
    results = []
    total = len(ports)
    done = 0

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(scan_port, host, port, name, timeout): port
            for port, name in ports.items()
        }
        for future in as_completed(futures):
            results.append(future.result())
            done += 1
            if progress_callback:
                progress_callback(done, total)

    results.sort(key=lambda r: (not r["open"], r["port"]))
    return results
