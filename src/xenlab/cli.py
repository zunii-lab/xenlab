import argparse
import json
import sys
import time
from .scanner import (
    TOP_PORTS, parse_ports, expand_targets,
    scan_all, ping_sweep, save_results
)

BANNER = r"""
 __  __              _          _
 \ \/ /___ _ __     | |    __ _| |__
  \  // _ \ '_ \    | |   / _` | '_ \
  /  \  __/ | | |   | |__| (_| | |_) |
 /_/\_\___|_| |_|   |_____\__,_|_.__/
        XenLab v0.4 — Port Scanner
"""

def main(argv=None):
    p = argparse.ArgumentParser(prog="xenlab", description="XenLab v0.4")
    p.add_argument("target", help="IP, domain, or CIDR (e.g. 192.168.1.0/24)")
    p.add_argument("-p", "--ports", default=None, help="Ports: 22,80 or 1-1024")
    p.add_argument("--top", action="store_true", help="Scan common top ports")
    p.add_argument("-sn", "--ping-sweep", action="store_true", help="Discover live hosts only")
    p.add_argument("-sC", "--scripts", action="store_true", help="Run service scripts (title, TLS, redis)")
    p.add_argument("-A", "--aggressive", action="store_true", help="Aggressive: ping + top ports + banners + scripts")
    p.add_argument("-t", "--timeout", type=float, default=0.5)
    p.add_argument("-w", "--workers", type=int, default=100)
    p.add_argument("-b", "--banners", action="store_true")
    p.add_argument("-o", "--output", choices=["text", "json"], default="text")
    p.add_argument("--save", default=None, help="Save to .txt, .json, .csv, or .html")
    p.add_argument("--no-banner", action="store_true")
    p.add_argument("-v", "--version", action="version", version="xenlab 0.4.0")

    a = p.parse_args(argv)

    if not a.no_banner:
        print(BANNER)

    try:
        targets = expand_targets(a.target)
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 1

    t0 = time.time()

    if a.ping_sweep:
        print(f"[*] Ping sweep on {a.target} ({len(targets)} hosts)\n")
        alive = ping_sweep(
            targets, a.timeout, a.workers,
            on_alive=lambda r: print(f"  [+] {r['host']} alive (TTL={r['ttl']}, OS~{r['os']})", flush=True)
        )
        print(f"\n[*] Done in {time.time() - t0:.2f}s — {len(alive)} alive")
        return 0

    scan_targets = targets
    if a.aggressive and len(targets) > 1:
        print(f"[*] Aggressive mode: ping sweep on {len(targets)} hosts first...\n")
        alive = ping_sweep(
            targets, a.timeout, a.workers,
            on_alive=lambda r: print(f"  [Host] {r['host']} alive (TTL={r['ttl']}, OS~{r['os']})", flush=True)
        )
        scan_targets = [r["host"] for r in alive]
        if not scan_targets:
            print("[!] No live hosts found.")
            return 0
        print(f"\n[*] Scanning {len(scan_targets)} live host(s)...\n")

    if a.ports:
        ports = parse_ports(a.ports)
    elif a.top or a.aggressive:
        ports = TOP_PORTS
    else:
        ports = list(range(1, 1025))

    banners = a.banners or a.aggressive
    scripts = a.scripts or a.aggressive

    print(f"[*] Target(s) : {a.target} ({len(scan_targets)} host)")
    print(f"[*] Ports     : {len(ports)} (total {len(scan_targets)*len(ports)} checks)")
    print(f"[*] Workers   : {a.workers} | Timeout: {a.timeout}s | Scripts: {'on' if scripts else 'off'}\n")

    live_cb = None
    if a.output == "text":
        def live_cb(r):
            sc = " ".join(f"[{k}={v}]" for k, v in r.get("scripts", {}).items())
            line = f"  [+] {r['host']}:{r['port']}/tcp open ({r['service']})"
            if r["banner"]:
                line += f"  — {r['banner']}"
            if sc:
                line += f"  {sc}"
            print(line, flush=True)

    def prog_cb(done, total):
        if total >= 200:
            pct = int(done * 100 / total)
            print(f"[Progress] {done}/{total} ({pct}%)", flush=True)

    results = scan_all(
        scan_targets, ports, a.timeout, a.workers, banners, scripts,
        on_result=live_cb, on_progress=prog_cb
    )

    print(f"\n[*] Done in {time.time() - t0:.2f}s — {len(results)} open port(s)")

    if a.save:
        save_results(results, a.save)
        print(f"[*] Saved to {a.save}")

    if a.output == "json" and not a.save:
        print(json.dumps(results, indent=2))

    return 0
