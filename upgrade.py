import subprocess, getpass
from pathlib import Path

# 1. Structure banao
for d in ["src/xenlab", "tests"]:
    Path(d).mkdir(parents=True, exist_ok=True)

# 2. pyproject.toml
Path("pyproject.toml").write_text('''[build-system]
requires = ["setuptools>=68", "wheel"]
build-backend = "setuptools.build_meta"

[project]
name = "xenlab"
version = "0.1.0"
description = "XenLab — Pure Python TCP port scanner. Zero dependencies."
readme = "README.md"
requires-python = ">=3.9"
license = { text = "MIT" }

[project.scripts]
xenlab = "xenlab.cli:main"

[tool.setuptools.packages.find]
where = ["src"]
''')

# 3. Core files
Path("src/xenlab/__init__.py").write_text('__version__ = "0.1.0"\n')

# scanner.py (banner grabbing ke saath)
Path("src/xenlab/scanner.py").write_text('''import socket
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
    for probe in [b"", b"GET / HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n", b"\\r\\n"]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            if probe: s.sendall(probe)
            data = s.recv(1024)
            if data:
                return data.decode(errors="ignore").strip().split("\\n")[0][:80]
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
''')

# cli.py
Path("src/xenlab/cli.py").write_text('''import argparse, json, socket, sys, time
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
    print(f"[*] Done in {time.time()-t0:.2f}s\\n")

    if a.output == "json":
        print(json.dumps(res, indent=2))
    else:
        for r in res:
            b = f"  — {r['banner']}" if r["banner"] else ""
            print(f"  [+] {r['port']}/tcp open{b}")
    return 0
''')

Path(".gitignore").write_text("__pycache__/\n*.pyc\n*.egg-info/\nbuild/\ndist/\n")
Path("LICENSE").write_text("MIT License\nCopyright (c) 2024\n")

# 4. Git push
print("[*] Pushing update to GitHub...")
subprocess.run(["git", "add", "."])
subprocess.run(["git", "commit", "-m", "v0.1.1 — pip package structure + banner fix"])
subprocess.run(["git", "push"])
print("[+] Done!")
