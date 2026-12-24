#!/usr/bin/env python3
"""
XenLab v0.1 — Simple TCP Port Scanner
Usage:
    python xenlab_v01.py <target>
    python xenlab_v01.py 127.0.0.1
    python xenlab_v01.py 192.168.1.1 -p 22,80,443
    python xenlab_v01.py 127.0.0.1 -p 1-1024 -w 200 -b
"""

import argparse
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed


# ---------- Core scanner ----------

def scan_port(host: str, port: int, timeout: float = 1.0) -> bool:
    """Return True if TCP port is open on host."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False
    finally:
        sock.close()


def grab_banner(host: str, port: int, timeout: float = 1.0) -> str:
    """Try to grab a service banner from an open port."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        sock.sendall(b"\r\n")
        data = sock.recv(1024)
        return data.decode(errors="ignore").strip()
    except OSError:
        return ""
    finally:
        sock.close()


def parse_ports(port_spec: str) -> list:
    """Parse '22,80,443' or '1-1024' or mixed into list of ints."""
    ports = []
    for part in port_spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return ports


def scan_host(host: str, ports: list, timeout: float,
              workers: int, banners: bool) -> list:
    """Scan all ports on a host using thread pool."""
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(scan_port, host, p, timeout): p for p in ports}
        for fut in as_completed(futures):
            port = futures[fut]
            if fut.result():
                info = {"port": port, "banner": ""}
                if banners:
                    info["banner"] = grab_banner(host, port, timeout)
                results.append(info)
    return sorted(results, key=lambda r: r["port"])


# ---------- CLI ----------

BANNER_ART = r"""
 __  __              _          _
 \ \/ /___ _ __     | |    __ _| |__
  \  // _ \ '_ \    | |   / _` | '_ \
  /  \  __/ | | |   | |__| (_| | |_) |
 /_/\_\___|_| |_|   |_____\__,_|_.__/
        XenLab v0.1 — Port Scanner
"""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="xenlab",
        description="XenLab v0.1 — Simple TCP port scanner",
    )
    parser.add_argument("target", help="Target IP or domain")
    parser.add_argument(
        "-p", "--ports", default="1-1024",
        help="Ports to scan: '22,80,443' or '1-1024' (default: 1-1024)",
    )
    parser.add_argument(
        "-t", "--timeout", type=float, default=1.0,
        help="Timeout per port in seconds (default: 1.0)",
    )
    parser.add_argument(
        "-w", "--workers", type=int, default=100,
        help="Number of parallel workers (default: 100)",
    )
    parser.add_argument(
        "-b", "--banners", action="store_true",
        help="Try to grab service banners from open ports",
    )
    parser.add_argument("--no-banner", action="store_true",
                        help="Hide ASCII banner")

    args = parser.parse_args(argv)

    if not args.no_banner:
        print(BANNER_ART)

    try:
        ports = parse_ports(args.ports)
    except ValueError:
        print(f"[!] Invalid port spec: {args.ports}", file=sys.stderr)
        return 1

    if not ports:
        print("[!] No ports to scan.", file=sys.stderr)
        return 1

    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[!] Could not resolve host: {args.target}", file=sys.stderr)
        return 1

    print(f"[*] Target    : {args.target} ({target_ip})")
    print(f"[*] Ports     : {len(ports)} ports")
    print(f"[*] Workers   : {args.workers}")
    print(f"[*] Timeout   : {args.timeout}s")
    print(f"[*] Banners   : {'on' if args.banners else 'off'}")
    print("[*] Scanning...\n")

    start = time.time()
    results = scan_host(
        target_ip, ports,
        timeout=args.timeout,
        workers=args.workers,
        banners=args.banners,
    )
    elapsed = time.time() - start

    print(f"[*] Scan complete in {elapsed:.2f}s\n")

    if not results:
        print("[!] No open ports found.")
        return 0

    print(f"[+] Open ports ({len(results)}):")
    print("-" * 50)
    for r in results:
        line = f"  [+] {r['port']}/tcp open"
        if r["banner"]:
            banner = r["banner"].replace("\n", " ")[:60]
            line += f"   — {banner}"
        print(line)

    return 0


if __name__ == "__main__":
    sys.exit(main())
