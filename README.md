# XenLab

[![PyPI version](https://img.shields.io/pypi/v/xenlab.svg)](https://pypi.org/project/xenlab/)
[![PyPI - Python Version](https://img.shields.io/pypi/pyversions/xenlab.svg)](https://pypi.org/project/xenlab/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Android%20%7C%20macOS%20%7C%20Windows-blue.svg)](https://github.com/zunii-lab/xenlab)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](https://github.com/zunii-lab/xenlab)

> **XenLab** is a fast, pure-Python TCP port scanner and network reconnaissance tool with **zero external dependencies**. Built for speed, clean output, and automation-friendly reporting.

---

## ✨ Features

- ⚡ **Blazing Fast TCP Connect Scan** — Multi-threaded (`connect_ex` + thread pool), scans 6,500 ports in ~5 seconds.
- 🌐 **CIDR / Subnet Scanning** — Scan entire networks like `192.168.1.0/24` in one command.
- 🧠 **Smart Aggressive Mode (`-A`)** — Automatically runs ping sweep first, then scans only live hosts with banners and scripts.
- 📡 **Ping Sweep & OS Hint (`-sn`)** — Discovers live hosts with TTL-based OS fingerprinting (Linux/Android, Windows, Network).
- 🏷️ **Service Mapping** — Identifies common ports (SSH, HTTP, HTTPS, DNS, Redis, MySQL, PostgreSQL, RDP, etc.).
- 🔎 **Multi-Probe Banner Grabbing (`-b`)** — Smart probes for HTTP, HTTPS, Redis, SSH, and generic services.
- 🛠️ **Mini Script Engine (`-sC`)** — Extracts HTTP page `<title>`, TLS version/cipher, and Redis server version.
- 📊 **Multi-Format Reports (`--save`)** — Save results as `.txt`, `.json`, `.csv`, or a dark-mode `.html` report.
- 📈 **Live Streaming Output** — Open ports appear immediately as they are discovered, with progress tracking.
- 📦 **Zero Dependencies** — Pure Python 3 standard library. No Nmap binary, no external packages required.

---

## 📦 Installation

### From PyPI (Recommended)

```bash
pip install xenlab
```

### From GitHub (Latest Development)

```bash
pip install git+https://github.com/zunii-lab/xenlab.git
```

### For Termux / Android

```bash
pkg update && pkg install python -y
pip install xenlab
```

---

## 🚀 Quick Usage

```bash
# Show help and all options
xenlab -h

# Show version
xenlab -v

# Basic single host scan
xenlab 127.0.0.1 -p 8080 -b

# Port range scan
xenlab 192.168.100.128 -p 1-6500

# Scan common top ports with banners
xenlab 192.168.100.1 --top -b

# Fast CIDR subnet scan
xenlab 192.168.100.0/24 -p 80,443,8080 -w 100 -t 0.4

# Ping sweep (discover live hosts + OS hint)
xenlab 192.168.100.0/24 -sn -w 100 -t 0.4

# Aggressive scan + HTML report
xenlab 192.168.100.0/24 -A --save report.html

# Save JSON report
xenlab 192.168.100.1 --top -b --save scan.json

# Clean output without ASCII banner
xenlab 127.0.0.1 -p 8080 --no-banner
```

---

## ⚙️ CLI Options

| Flag | Description | Default |
| :--- | :--- | :--- |
| `target` | Target IP, domain, or CIDR (e.g. `192.168.1.0/24`) | Required |
| `-p, --ports` | Port specification (`22,80,443` or `1-1024`) | `1-1024` |
| `--top` | Scan 19 common top ports | Off |
| `-sn, --ping-sweep` | Discover live hosts only (TTL + OS hint) | Off |
| `-b, --banners` | Grab service banners from open ports | Off |
| `-sC, --scripts` | Run mini scripts (HTTP title, TLS, Redis) | Off |
| `-A, --aggressive` | Ping sweep + top ports + banners + scripts | Off |
| `-t, --timeout` | Timeout per port/host in seconds | `0.5` |
| `-w, --workers` | Number of parallel worker threads | `100` |
| `-o, --output` | Console output format (`text` or `json`) | `text` |
| `--save FILE` | Save results to `.txt`, `.json`, `.csv`, or `.html` | None |
| `--no-banner` | Hide ASCII banner | Off |
| `-v, --version` | Show version | — |
| `-h, --help` | Show help message | — |

---

## 🖥️ Sample Output

```text
 __  __              _          _
 \ \/ /___ _ __     | |    __ _| |__
  \  // _ \ '_ \    | |   / _` | '_ \
  /  \  __/ | | |   | |__| (_| | |_) |
 /_/\_\___|_| |_|   |_____\__,_|_.__/
        XenLab v0.4 — Port Scanner

[*] Target(s) : 127.0.0.1 (1 host)
[*] Ports     : 1 (total 1 checks)
[*] Workers   : 100 | Timeout: 0.5s | Scripts: on

  [+] 127.0.0.1:8080/tcp open (http-alt)  — HTTP/1.0 200 OK  [title=Directory listing for /]

[*] Done in 0.04s — 1 open port(s)
```

---

## 🧪 Local Test Example

```bash
# Terminal 1: Start a local HTTP server
python -m http.server 8080

# Terminal 2: Scan it with XenLab
xenlab 127.0.0.1 -p 8080 -A
```

---

## ⚠️ Legal Disclaimer

XenLab is intended for **educational purposes and authorized security testing only**.  
Scanning networks or devices without explicit written permission is illegal under laws such as the Computer Fraud and Abuse Act (CFAA) and Pakistan's PECA 2016.  
**You are solely responsible for how you use this tool.**

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

## 👤 Author

**Zunii Lab**  
GitHub: [@zunii-lab](https://github.com/zunii-lab)  
PyPI: [xenlab](https://pypi.org/project/xenlab/)
