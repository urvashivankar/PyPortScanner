# Python Port Scanner

A simple **Cyber Security** project to learn port scanning, socket programming, and networking basics.

![Python 3.8+](https://img.shields.io/badge/Python-3.8+-blue) ![No dependencies](https://img.shields.io/badge/Dependencies-None-green)

---

## What does it do?

Enter an **IP address** or **domain name**, scan ports, and see which ones are **Open** or **Closed**.

**Example output:**
```
Port 22  → Open   → SSH
Port 80  → Open   → HTTP
Port 443 → Open   → HTTPS
Port 21  → Closed → FTP
```

---

## Screenshot

![Python Port Scanner GUI](docs/screenshots/gui-scan-complete.png)

---

## Features

- Scan by IP or domain name
- Common ports preset (FTP, SSH, HTTP, HTTPS, etc.)
- Custom port range (`1-1024`, `22,80,443`)
- Fast multi-threaded scanning
- Progress bar and live results
- Export to TXT or CSV
- Start time, end time, and duration

---

## Installation

**Requirements:** Python 3.8+ (no extra packages needed)

```bash
git clone <your-repo-url>
cd "port scanner"
python --version
```

**Linux only** — if GUI doesn't open:
```bash
sudo apt install python3-tk    # Ubuntu/Debian
```

---

## How to Run

```bash
python main.py
```

Or double-click `run.bat` on Windows.

**Steps:**
1. Enter target → `127.0.0.1` (safest for testing)
2. Select **Common Ports**
3. Click **Start Scan**
4. View results in the table

---

## Project Files

```
port scanner/
├── main.py       → GUI (start here)
├── scanner.py    → Port scanning logic
├── utils.py      → Validation & service names
└── README.md
```

---

## Common Ports

| Port | Service |
|------|---------|
| 21 | FTP |
| 22 | SSH |
| 23 | Telnet |
| 25 | SMTP |
| 53 | DNS |
| 80 | HTTP |
| 443 | HTTPS |
| 3306 | MySQL |

---

## What You Will Learn

- TCP/IP networking basics
- Python socket programming
- How port scanning works
- Service name identification

---

## Important

> **Only scan systems you own or have permission to test.**  
> Unauthorized scanning may be illegal. This tool is for **learning only**.


