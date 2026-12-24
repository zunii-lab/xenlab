import csv
import html
import ipaddress
import json
import re
import socket
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
    1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgres",
    6379: "redis", 8000: "http-alt", 8080: "http-alt", 8443: "https-alt",
    27017: "mongodb"
}

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
    1433, 3306, 3389, 5432, 6379, 8000, 8080, 8443, 27017
]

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
    try:
        return [socket.gethostbyname(target)]
    except socket.gaierror:
        raise ValueError(f"Could not resolve host: {target}")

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

def run_scripts(host, port, timeout=0.5):
    out = {}
    t = min(timeout, 0.5)
    if port in (80, 8000, 8080):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(t)
        try:
            s.connect((host, port))
            s.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = s.recv(4096).decode(errors="ignore")
            m = re.search(r"<title>(.*?)</title>", data, re.I | re.S)
            if m:
                out["title"] = " ".join(m.group(1).split())[:60]
        except OSError:
            pass
        finally:
            s.close()
    elif port in (443, 8443):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=t) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as ss:
                    ver = ss.version() or "TLS"
                    cipher = ss.cipher()[0] if ss.cipher() else ""
                    out["tls"] = f"{ver} {cipher}".strip()
        except Exception:
            pass
    elif port == 6379:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(t)
        try:
            s.connect((host, port))
            s.sendall(b"INFO server\r\n")
            data = s.recv(2048).decode(errors="ignore")
            m = re.search(r"redis_version:([^\r\n]+)", data)
            if m:
                out["redis"] = m.group(1).strip()
        except OSError:
            pass
        finally:
            s.close()
    return out

def ping_host(host, timeout=1):
    try:
        r = subprocess.run(
            ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host],
            capture_output=True, text=True, timeout=timeout + 1
        )
        if r.returncode == 0:
            m = re.search(r"ttl=(\d+)", r.stdout, re.I)
            ttl = int(m.group(1)) if m else 0
            if 0 < ttl <= 64:
                os_hint = "Linux/Android"
            elif 64 < ttl <= 128:
                os_hint = "Windows"
            else:
                os_hint = "Network/Other"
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

def scan_all(targets, ports, timeout, workers, banners, scripts=False, on_result=None, on_progress=None):
    tasks = [(ip, p) for ip in targets for p in ports]
    total = len(tasks)
    done = 0
    results = []
    step = max(50, total // 10)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(scan_port, ip, p, timeout): (ip, p) for ip, p in tasks}
        for f in as_completed(futs):
            done += 1
            ip, p = futs[f]
            if f.result():
                svc = COMMON_PORTS.get(p, "unknown")
                banner = grab_banner(ip, p, timeout) if (banners or scripts) else ""
                sc = run_scripts(ip, p, timeout) if scripts else {}
                item = {"host": ip, "port": p, "service": svc, "banner": banner, "scripts": sc}
                results.append(item)
                if on_result:
                    on_result(item)
            if on_progress and (done % step == 0 or done == total):
                on_progress(done, total)
    return sorted(results, key=lambda x: (x["host"], x["port"]))

def save_results(results, filename):
    if filename.endswith(".json"):
        with open(filename, "w") as f:
            json.dump(results, f, indent=2)
    elif filename.endswith(".csv"):
        with open(filename, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["host", "port", "service", "banner", "scripts"])
            w.writeheader()
            for r in results:
                w.writerow({
                    "host": r["host"],
                    "port": r["port"],
                    "service": r["service"],
                    "banner": r["banner"],
                    "scripts": " ".join(f"{k}={v}" for k, v in r.get("scripts", {}).items())
                })
    elif filename.endswith(".html"):
        rows = ""
        for r in results:
            sc = ", ".join(f"{k}: {v}" for k, v in r.get("scripts", {}).items())
            rows += (
                f"<tr><td>{html.escape(r['host'])}</td>"
                f"<td>{r['port']}</td>"
                f"<td>{html.escape(r['service'])}</td>"
                f"<td>{html.escape(r['banner'])}</td>"
                f"<td>{html.escape(sc)}</td></tr>\n"
            )
        doc = (
            "<!DOCTYPE html><html><head><meta charset='utf-8'>"
            "<title>XenLab Report</title>"
            "<style>"
            "body{font-family:sans-serif;background:#111;color:#eee;padding:20px}"
            "h1{color:#0f0}"
            "table{border-collapse:collapse;width:100%}"
            "th,td{border:1px solid #333;padding:8px;text-align:left}"
            "th{background:#222;color:#0f0}"
            "tr:nth-child(even){background:#1a1a1a}"
            "</style></head><body>"
            f"<h1>XenLab v0.4 Scan Report</h1>"
            f"<p>Total open ports: {len(results)}</p>"
            "<table><tr><th>Host</th><th>Port</th><th>Service</th><th>Banner</th><th>Scripts</th></tr>"
            f"{rows}</table></body></html>"
        )
        with open(filename, "w") as f:
            f.write(doc)
    else:
        with open(filename, "w") as f:
            for r in results:
                sc = " ".join(f"[{k}={v}]" for k, v in r.get("scripts", {}).items())
                f.write(f"{r['host']}:{r['port']}/tcp open ({r['service']}) {r['banner']} {sc}\n")
