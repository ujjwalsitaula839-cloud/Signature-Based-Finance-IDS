# 🏦 Bank Network — Signature-Based Intrusion Detection System

A Python-based IDS built with **Scapy**, purpose-designed for banking and financial services network environments. It provides real-time packet inspection across three threat-detection modules, professional NOC-grade console output, and structured log files suitable for SIEM ingestion.

---

## 🔍 Detection Modules

| # | Module | Threat Category | Severity | Trigger |
|---|--------|----------------|----------|---------|
| 1 | **ARP Spoofing Detection** | Man-in-the-Middle | `CRITICAL` | ARP reply MAC mismatches the trusted IP→MAC table |
| 2 | **Port Scan Detection** | Reconnaissance | `WARNING` | >20 unique dest ports from a single source IP within 10 s |
| 3 | **Clear-Text Protocol Audit** | Policy Violation | `WARNING` | Traffic on FTP (21), Telnet (23), or HTTP (80) — banned by PCI-DSS §4.1 |

---

## 📁 Project Structure

```
IDS/
├── ids_engine.py        # Main IDS engine (packet handler + NOC console)
├── config.py            # All tuneable settings (ARP table, thresholds, ports)
├── requirements.txt     # Python dependencies
├── bank_security.log    # Auto-generated alert log file
└── README.md
```

---

## ⚙️ Setup & Installation

### Prerequisites
- **Python 3.10+**
- **Npcap** (Windows) or **libpcap** (Linux/macOS) — required by Scapy for raw packet capture
- **Administrator / root privileges** — required for raw socket access

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Configure Your Network

Edit `config.py` and populate `TRUSTED_ARP_TABLE` with your real device mappings:

```python
TRUSTED_ARP_TABLE = {
    "10.0.1.1":  "00:1a:2b:3c:4d:5e",   # Core Router
    "10.0.1.10": "00:1a:2b:3c:4d:6f",   # App Server
    # ...
}
```

---

## 🚀 Running the IDS

> **Important:** Must be run with elevated privileges (Administrator on Windows, `sudo` on Linux).

```bash
# Windows (Run PowerShell as Administrator)
python ids_engine.py

# Linux / macOS
sudo python3 ids_engine.py
```

Once running, the interactive NOC console provides:

| Command | Action |
|---------|--------|
| `1` | Display IDS status (uptime, packet count, alert counts) |
| `2` | Show the trusted ARP table |
| `3` | Show current detection thresholds |
| `4` | Tail the last 20 lines of the log file |
| `q` | Graceful shutdown |

---

## 📋 Log Output Format

Alerts are written to `bank_security.log` with the following structure:

```
2026-05-04 20:15:33 | CRITICAL | [ARP-SPOOF] MITM ATTEMPT DETECTED — IP 192.168.1.1 claims MAC ff:ff:ff:ff:ff:ff (expected aa:bb:cc:dd:ee:01)
2026-05-04 20:15:45 | WARNING  | [PORT-SCAN] RECONNAISSANCE ALERT — Source 10.0.0.50 probed 23 unique ports in the last 10s
2026-05-04 20:16:01 | WARNING  | [POLICY-VIOLATION] CLEAR-TEXT TRAFFIC — FTP (port 21) detected 10.0.0.12 → 10.0.1.5
```

---

## 🏗️ Architecture

```
┌──────────────────────────────────────────────────────────┐
│                    Main Thread                           │
│              (Interactive NOC Console)                   │
└──────────────────────┬───────────────────────────────────┘
                       │  threading.Thread (daemon)
┌──────────────────────▼───────────────────────────────────┐
│               Scapy Packet Sniffer                       │
│            BPF Filter: "arp or tcp"                      │
└──────────────────────┬───────────────────────────────────┘
                       │ _packet_handler()
         ┌─────────────┼─────────────────┐
         ▼             ▼                 ▼
   ┌───────────┐ ┌───────────┐   ┌──────────────┐
   │ ARP Spoof │ │ Port Scan │   │ Clear-Text   │
   │ Detector  │ │ Detector  │   │ Audit        │
   └─────┬─────┘ └─────┬─────┘   └──────┬───────┘
         │             │                 │
         └─────────────┼─────────────────┘
                       ▼
              ┌────────────────┐
              │  _noc_alert()  │──▶ Console (colour-coded)
              │                │──▶ bank_security.log
              └────────────────┘
```

---

## 🔒 Compliance Alignment

| Standard | Relevant Section | How This IDS Helps |
|----------|------------------|--------------------|
| **PCI-DSS** | §4.1 — Encrypt cardholder data in transit | Clear-text audit flags FTP/Telnet/HTTP |
| **PCI-DSS** | §11.4 — Use IDS/IPS on the network | This entire system |
| **SOX** | Section 404 — Internal controls | Logging + alerting provides audit trail |
| **GLBA** | Safeguards Rule | Detects active network attacks |

---

## 📝 License

This project is provided for **educational and authorized security testing purposes only**. Unauthorized network sniffing is illegal. Always obtain proper authorization before deploying on production networks.
