import argparse
import json
import sys
import time
from .scanner import scan_all, parse_ports, expand_targets

BANNER = r"""
 __  __              _          _
 \ \/ /___ _ __     | |    __ _| |__
  \  // _ \ '_ \    | |   / _` | '_ \
  /  \  __/ | | |   | |__| (_| | |_) |
 /_/\_\___|_| |_|   |_____\__,_|_.__/
        XenLab v0.2 — Port Scanner
"""

def main(argv=None):
    p = argparse.ArgumentParser(prog="xenlab", description="XenLab TCP Port Scanner")
    p.add_argument("target", help="IP, domain, or CIDR (e.g. 192.168.1.0/24)")
    p.add_argument("-p", "--ports", default="1-1024", help="Ports: 22,80 or 1-1024")
    p.add_argument("-t", "--timeout", type=float, default=0.5)
    p.add_argument("-w", "--workers", type=int, default=100)
    p.add_argument("-b", "--banners", action="store_true")
    p.add_argument("-o", "--output", choices=["text", "json"], default="text")
    p.add_argument("--no-banner", action="store_true")
    p.add_argument("-v", "--version", action="version", version="xenlab 0.2.0")

    a = p.parse_args(argv)

    if not a.no_banner:
        print(BANNER)

    ports = parse_ports(a.ports)
    targets = expand_targets(a.target)

    print(f"[*] Target(s) : {a.target} ({len(targets)} host)")
    print(f"[*] Ports     : {len(ports)} (total {len(targets)*len(ports)} checks)")
    print(f"[*] Workers   : {a.workers}")
    print(f"[*] Timeout   : {a.timeout}s")
    print("[*] Scanning... (Ctrl+C to stop)\n")

    t0 = time.time()
    try:
        all_results = scan_all(targets, ports, a.timeout, a.workers, a.banners)
    except KeyboardInterrupt:
        print("\n[!] Scan cancelled by user.")
        sys.exit(1)

    print(f"[*] Done in {time.time() - t0:.2f}s\n")

    if a.output == "json":
        print(json.dumps(all_results, indent=2))
    else:
        if not all_results:
            print("[!] No open ports found.")
        else:
            for r in all_results:
                line = f"  [+] {r['host']}:{r['port']}/tcp open ({r['service']})"
                if r["banner"]:
                    line += f"  — {r['banner']}"
                print(line)
    return 0
