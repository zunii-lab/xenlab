import argparse, json, socket, sys, time
from . import __version__
from .scanner import scan_host, parse_ports

def main(argv=None):
    p = argparse.ArgumentParser(prog="xenlab", description="XenLab Port Scanner")
    p.add_argument("target")
    p.add_argument("-p", "--ports", default="1-1024")
    p.add_argument("-t", "--timeout", type=float, default=1.0)
    p.add_argument("-w", "--workers", type=int, default=100)
    p.add_argument("-b", "--banners", action="store_true")
    p.add_argument("-o", "--output", choices=["text", "json"], default="text")
    a = p.parse_args(argv)

    ports = parse_ports(a.ports)
    ip = socket.gethostbyname(a.target)
    print(f"[*] Target: {a.target} ({ip}) | Ports: {len(ports)}")
    t0 = time.time()
    res = scan_host(ip, ports, a.timeout, a.workers, a.banners)
    print(f"[*] Done in {time.time()-t0:.2f}s\n")

    if a.output == "json":
        print(json.dumps(res, indent=2))
    else:
        for r in res:
            b = f"  — {r['banner']}" if r["banner"] else ""
            print(f"  [+] {r['port']}/tcp open{b}")
    return 0
