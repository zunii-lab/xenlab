import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb",
    3306: "mysql", 3389: "rdp", 5432: "postgres", 6379: "redis",
    8000: "http-alt", 8080: "http-alt", 8443: "https-alt",
}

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
        result = s.connect_ex((host, port))
        return result == 0
    except OSError:
        return False
    finally:
        s.close()

def grab_banner(host, port, timeout=0.5):
    if port in (80, 443, 8000, 8080, 8443):
        probes = [b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n", b""]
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

def scan_all(targets, ports, timeout, workers, banners):
    tasks = [(ip, p) for ip in targets for p in ports]
    results = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(scan_port, ip, p, timeout): (ip, p) for ip, p in tasks}
        for f in as_completed(futs):
            ip, p = futs[f]
            if f.result():
                svc = COMMON_PORTS.get(p, "unknown")
                banner = grab_banner(ip, p, timeout) if banners else ""
                results.append({"host": ip, "port": p, "service": svc, "banner": banner})
    return sorted(results, key=lambda x: (x["host"], x["port"]))
