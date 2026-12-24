import csv
import ipaddress
import json
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
    1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgres",
    6379: "redis", 8000: "http-alt", 8080: "http-alt", 8443: "https-alt",
    27017: "mongodb"
}

TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
             1433, 3306, 3389, 5432, 6379, 8000, 8080, 8443, 27017]

def parse_ports(spec):
    ports = []
    for p in spec.split(","):
        p = p.strip()
        if not p:
            continue
        if "-" in p:
            a, b = p.split("-", 1)
            ports.extend(range(int(a), int(b) + 1))
        else:
            ports.append(int(p))
    return ports

def expand_targets(target):
    if "/" in target:
        net = ipaddress.ip_network(target, strict=False)
        return [str(ip) for ip in net.hosts()]
    return [socket.gethostbyname(target)]

def scan_port(host, port, timeout=0.5):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(min(timeout, 0.5))
    try:
        return s.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        s.close()

def grab_banner(host, port, timeout=0.5):
    if port in (80, 8000, 8080):
        probes = [b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n"]
    elif port in (443, 8443):
        probes = [b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"]
    elif port == 6379:
        probes = [b"PING\r\n"]
    else:
        probes = [b"", b"\r\n"]
    read_timeout = min(timeout, 0.4)
    for probe in probes:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(read_timeout)
        try:
            s.connect((host, port))
            if probe:
                s.sendall(probe)
            data = s.recv(1024)
            if data:
                text = data.decode(errors="ignore").strip()
                return text.split("\n")[0].strip()[:80]
        except OSError:
            continue
        finally:
            s.close()
    return ""

def ping_host(host, timeout=1):
    try:
        r = subprocess.run(
            ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host],
            capture_output=True, text=True, timeout=timeout + 1
        )
        if r.returncode == 0:
            m = re.search(r"ttl=(\d+)", r.stdout, re.I)
            ttl = int(m.group(1)) if m else 0
            os_hint = "Linux/Android" if 0 < ttl <= 64 else ("Windows" if 64 < ttl <= 128 else "Network/Other")
            return {"host": host, "alive": True, "ttl": ttl, "os": os_hint}
    except Exception:
        pass
    return {"host": host, "alive": False, "ttl": 0, "os": ""}

def ping_sweep(targets, timeout=1, workers=100, on_alive=None):
    alive = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(ping_host, ip, timeout) for ip in targets]
        for f in as_completed(futs):
            res = f.result()
            if res["alive"]:
                alive.append(res)
                if on_alive:
                    on_alive(res)
    return sorted(alive, key=lambda x: x["host"])

def scan_all(targets, ports, timeout, workers, banners, on_result=None):
    tasks = [(ip, p) for ip in targets for p in ports]
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(scan_port, ip, p, timeout): (ip, p) for ip, p in tasks}
        for f in as_completed(futs):
            ip, p = futs[f]
            if f.result():
                svc = COMMON_PORTS.get(p, "unknown")
                banner = grab_banner(ip, p, timeout) if banners else ""
                item = {"host": ip, "port": p, "service": svc, "banner": banner}
                results.append(item)
                if on_result:
                    on_result(item)
    return sorted(results, key=lambda x: (x["host"], x["port"]))

def save_results(results, filename):
    if filename.endswith(".json"):
        with open(filename, "w") as f:
            json.dump(results, f, indent=2)
    elif filename.endswith(".csv"):
        with open(filename, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["host", "port", "service", "banner"])
            w.writeheader()
            w.writerows(results)
    else:
        with open(filename, "w") as f:
            for r in results:
                f.write(f"{r['host']}:{r['port']}/tcp open ({r.get('service','')}) {r.get('banner','')}\n")
