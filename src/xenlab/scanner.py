import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

def scan_port(host, port, timeout=1.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()

def grab_banner(host, port, timeout=1.0):
    for probe in [b"", b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n", b"\r\n"]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            if probe: s.sendall(probe)
            data = s.recv(1024)
            if data:
                return data.decode(errors="ignore").strip().split("\n")[0][:80]
        except OSError:
            continue
        finally:
            s.close()
    return ""

def parse_ports(spec):
    ports = []
    for p in spec.split(","):
        if "-" in p:
            a, b = p.split("-", 1)
            ports.extend(range(int(a), int(b) + 1))
        elif p.strip():
            ports.append(int(p))
    return ports

def scan_host(host, ports, timeout, workers, banners):
    res = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(scan_port, host, p, timeout): p for p in ports}
        for f in as_completed(futs):
            p = futs[f]
            if f.result():
                b = grab_banner(host, p, timeout) if banners else ""
                res.append({"port": p, "banner": b})
    return sorted(res, key=lambda x: x["port"])
