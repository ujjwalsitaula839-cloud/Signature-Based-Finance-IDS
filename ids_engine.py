#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║            BANK NETWORK — SIGNATURE-BASED INTRUSION DETECTION SYSTEM       ║
║                                                                            ║
║  Modules:                                                                  ║
║    1. ARP Spoofing Detection  (Man-in-the-Middle)                          ║
║    2. Port Scan Detection     (Reconnaissance)                             ║
║    3. Clear-Text Protocol Audit (Policy Violation)                         ║
║                                                                            ║
║  Designed for Banking & Financial Network Operations Centers               ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""


import sys
import os

if os.name == "nt":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
import time
import subprocess
import logging
import threading
from collections import defaultdict
from datetime import datetime, timedelta

try:
    from scapy.all import sniff, ARP, TCP, IP, conf
except ImportError:
    print("[ERROR] Scapy is not installed. Run:  pip install scapy")
    sys.exit(1)

try:
    from colorama import init as colorama_init, Fore, Style
    colorama_init(autoreset=True)
except ImportError:

    class _NoColor:
        def __getattr__(self, _):
            return ""
    Fore = Style = _NoColor()

from config import (
    TRUSTED_ARP_TABLE,
    PORT_SCAN_THRESHOLD,
    PORT_SCAN_WINDOW_SEC,
    CLEARTEXT_PORTS,
    LOG_FILE,
    SNIFF_IFACE,
)


logger = logging.getLogger("BankIDS")
logger.setLevel(logging.DEBUG)

_file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
_file_handler.setLevel(logging.DEBUG)
_file_fmt = logging.Formatter(
    fmt="%(asctime)s | %(levelname)-8s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
_file_handler.setFormatter(_file_fmt)
logger.addHandler(_file_handler)

_LOCK = threading.Lock()
_BOOT_TIME = datetime.now()
_stats = {
    "packets":       0,
    "arp_alerts":    0,
    "scan_alerts":   0,
    "policy_alerts": 0,
}


_last_attacker_ip: str | None = None

BANNER = rf"""
{Fore.CYAN}{Style.BRIGHT}
  ██████╗  █████╗ ███╗   ██╗██╗  ██╗    ██╗██████╗ ███████╗
  ██╔══██╗██╔══██╗████╗  ██║██║ ██╔╝    ██║██╔══██╗██╔════╝
  ██████╔╝███████║██╔██╗ ██║█████╔╝     ██║██║  ██║███████╗
  ██╔══██╗██╔══██║██║╚██╗██║██╔═██╗     ██║██║  ██║╚════██║
  ██████╔╝██║  ██║██║ ╚████║██║  ██╗    ██║██████╔╝███████║
  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝    ╚═╝╚═════╝ ╚══════╝
{Style.RESET_ALL}
{Fore.WHITE}  ╔══════════════════════════════════════════════════════════╗
  ║  Signature-Based Intrusion Detection System  v1.0       ║
  ║  Environment : Banking / Financial Services Network     ║
  ║  Compliance  : PCI-DSS • SOX • GLBA                    ║
  ╚══════════════════════════════════════════════════════════╝{Style.RESET_ALL}
"""


def _timestamp() -> str:
    """Return a formatted timestamp for console output."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _noc_alert(level: str, module: str, message: str) -> None:
    """
    Print a colour-coded alert to the console and write to the log file.

    Levels:  INFO  |  WARNING  |  CRITICAL
    """
    colour_map = {
        "INFO":     Fore.GREEN,
        "WARNING":  Fore.YELLOW,
        "CRITICAL": Fore.RED + Style.BRIGHT,
    }
    icon_map = {
        "INFO":     "[i]",
        "WARNING":  "[!]",
        "CRITICAL": "[X]",
    }
    colour  = colour_map.get(level, Fore.WHITE)
    icon    = icon_map.get(level, "[-]")
    border  = f"{Fore.CYAN}{'─' * 72}{Style.RESET_ALL}"
    ts      = _timestamp()

    with _LOCK:
        print(border)
        print(
            f"  {colour}{icon}  [{level}]{Style.RESET_ALL}  "
            f"{Fore.WHITE}{ts}{Style.RESET_ALL}  │  "
            f"{Fore.MAGENTA}{module}{Style.RESET_ALL}"
        )
        print(f"     {colour}{message}{Style.RESET_ALL}")
        print(border)

    # Mirror to log file
    getattr(logger, level.lower(), logger.info)(f"[{module}] {message}")



def _check_arp(packet) -> None:
    """
    Compare the source MAC in an ARP *reply* against the trusted ARP table.
    A mismatch indicates a potential Man-in-the-Middle attack.
    """
    if not packet.haslayer(ARP):
        return
    if packet[ARP].op != 2:          
        return

    src_ip  = packet[ARP].psrc
    src_mac = packet[ARP].hwsrc

    if src_ip in TRUSTED_ARP_TABLE:
        expected_mac = TRUSTED_ARP_TABLE[src_ip]
        if src_mac.lower() != expected_mac.lower():
            _stats["arp_alerts"] += 1
            _record_attacker(src_ip)
            _noc_alert(
                "CRITICAL",
                "ARP-SPOOF",
                f"MITM ATTEMPT DETECTED — IP {src_ip} "
                f"claims MAC {src_mac} (expected {expected_mac}). "
                f"Possible ARP cache poisoning attack in progress.",
            )
        else:
            _noc_alert(
                "INFO",
                "ARP-SPOOF",
                f"ARP reply from {src_ip} ({src_mac}) — verified against trusted table.",
            )


# Data structure: { source_ip: [ (timestamp, dst_port), ... ] }
_syn_tracker: dict[str, list[tuple[float, int]]] = defaultdict(list)
_alerted_scanners: set[str] = set()     # avoid duplicate alerts within window


def _check_port_scan(packet) -> None:
    """
    Track SYN packets per source IP.  If a single source touches >
    PORT_SCAN_THRESHOLD unique destination ports within PORT_SCAN_WINDOW_SEC,
    raise a Reconnaissance alert.
    """
    if not (packet.haslayer(TCP) and packet.haslayer(IP)):
        return

    tcp = packet[TCP]

    if tcp.flags != "S":
        return

    src_ip  = packet[IP].src
    dst_port = tcp.dport
    now      = time.time()
    cutoff   = now - PORT_SCAN_WINDOW_SEC

    # Append current hit
    _syn_tracker[src_ip].append((now, dst_port))

 
    _syn_tracker[src_ip] = [
        (ts, port) for ts, port in _syn_tracker[src_ip] if ts >= cutoff
    ]

    unique_ports = {port for _, port in _syn_tracker[src_ip]}

    if len(unique_ports) > PORT_SCAN_THRESHOLD:
        if src_ip not in _alerted_scanners:
            _alerted_scanners.add(src_ip)
            _stats["scan_alerts"] += 1
            _record_attacker(src_ip)
            _noc_alert(
                "WARNING",
                "PORT-SCAN",
                f"RECONNAISSANCE ALERT — Source {src_ip} probed "
                f"{len(unique_ports)} unique ports in the last "
                f"{PORT_SCAN_WINDOW_SEC}s (threshold: {PORT_SCAN_THRESHOLD}). "
                f"Ports sampled: {sorted(list(unique_ports))[:10]}…",
            )
            # Schedule removal from alerted set after the window expires
            threading.Timer(
                PORT_SCAN_WINDOW_SEC,
                lambda ip=src_ip: _alerted_scanners.discard(ip),
            ).start()


def _check_cleartext(packet) -> None:
    """
    Flag any traffic destined for insecure, clear-text service ports
    (FTP / Telnet / HTTP).  Banking standards mandate encrypted alternatives
    (SFTP, SSH, HTTPS).
    """
    if not (packet.haslayer(TCP) and packet.haslayer(IP)):
        return

    dst_port = packet[TCP].dport
    src_ip   = packet[IP].src
    dst_ip   = packet[IP].dst

    if dst_port in CLEARTEXT_PORTS:
        protocol = CLEARTEXT_PORTS[dst_port]
        _stats["policy_alerts"] += 1
        _record_attacker(src_ip)
        _noc_alert(
            "WARNING",
            "POLICY-VIOLATION",
            f"CLEAR-TEXT TRAFFIC — {protocol} (port {dst_port}) detected  "
            f"{src_ip} → {dst_ip}.  Banking policy requires encrypted "
            f"protocols (SSH/SFTP/HTTPS).  PCI-DSS §4.1 non-compliance.",
        )


def _record_attacker(ip: str) -> None:
    """Store the most recent attacker IP for the Active Block feature."""
    global _last_attacker_ip
    _last_attacker_ip = ip


def _block_last_attacker() -> None:
    """
    Create a Windows Firewall inbound-block rule for the last attacker IP.
    Uses:  netsh advfirewall firewall add rule ...
    """
    if _last_attacker_ip is None:
        print(
            f"  {Fore.YELLOW}No attacker IP recorded yet. "
            f"Waiting for an alert to fire first.{Style.RESET_ALL}\n"
        )
        return

    ip = _last_attacker_ip
    rule_name = f"IDS-BLOCK-{ip}"
    cmd = (
        f'netsh advfirewall firewall add rule '
        f'name="{rule_name}" dir=in action=block remoteip={ip}'
    )

    print(f"\n  {Fore.CYAN}Executing:{Style.RESET_ALL} {cmd}")
    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=10,
        )
        if result.returncode == 0:
            _noc_alert(
                "CRITICAL",
                "ACTIVE-BLOCK",
                f"Firewall rule created to block {ip}.",
            )
        else:
            err = result.stderr.strip() or result.stdout.strip()
            print(
                f"  {Fore.RED}[ERROR] netsh returned code "
                f"{result.returncode}: {err}{Style.RESET_ALL}\n"
            )
            print(
                f"  {Fore.YELLOW}Hint: Make sure you are running "
                f"this console as Administrator.{Style.RESET_ALL}\n"
            )
    except Exception as exc:
        print(f"  {Fore.RED}[ERROR] {exc}{Style.RESET_ALL}\n")



def _packet_handler(packet) -> None:
    """Route each captured packet through all detection modules."""
    _stats["packets"] += 1
    _check_arp(packet)
    _check_port_scan(packet)
    _check_cleartext(packet)



def _start_sniffer() -> None:
    """Run the Scapy sniffer in an infinite loop (daemon thread)."""
    bpf_filter = "arp or tcp"
    _noc_alert(
        "INFO",
        "ENGINE",
        f"Packet capture engine started — BPF filter: '{bpf_filter}' "
        f"| Interface: {SNIFF_IFACE or 'auto'}",
    )
    sniff(
        iface=SNIFF_IFACE,
        filter=bpf_filter,
        prn=_packet_handler,
        store=False,
    )


def _show_status() -> None:
    """Print a compact status summary to the console."""
    uptime = datetime.now() - _BOOT_TIME
    hours, remainder = divmod(int(uptime.total_seconds()), 3600)
    minutes, seconds = divmod(remainder, 60)

    print(f"\n{Fore.CYAN}{'═' * 72}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}{Style.BRIGHT}IDS ENGINE STATUS{Style.RESET_ALL}")
    print(f"  {Fore.CYAN}{'─' * 68}{Style.RESET_ALL}")
    print(f"  Uptime          : {hours:02d}h {minutes:02d}m {seconds:02d}s")
    print(f"  Packets Analysed: {_stats['packets']:,}")
    print(
        f"  Alerts Raised   : "
        f"{Fore.RED}ARP Spoof: {_stats['arp_alerts']}{Style.RESET_ALL}  │  "
        f"{Fore.YELLOW}Port Scan: {_stats['scan_alerts']}{Style.RESET_ALL}  │  "
        f"{Fore.YELLOW}Policy: {_stats['policy_alerts']}{Style.RESET_ALL}"
    )
    print(f"  Log File        : {LOG_FILE}")
    print(f"{Fore.CYAN}{'═' * 72}{Style.RESET_ALL}\n")


def _console_menu() -> None:
    """
    Interactive NOC console — runs on the main thread while the sniffer
    runs in a background daemon thread.
    """
    menu = (
        f"\n  {Fore.WHITE}{Style.BRIGHT}NOC COMMAND CONSOLE{Style.RESET_ALL}\n"
        f"  {Fore.CYAN}{'─' * 40}{Style.RESET_ALL}\n"
        f"  [1] Show IDS Status\n"
        f"  [2] Show Trusted ARP Table\n"
        f"  [3] Show Detection Thresholds\n"
        f"  [4] Tail Log File (last 20 lines)\n"
        f"  {Fore.RED}[5] Block Last Attacker{Style.RESET_ALL}\n"
        f"  [q] Shutdown IDS\n"
    )
    while True:
        try:
            print(menu)
            choice = input(f"  {Fore.GREEN}ids>{Style.RESET_ALL} ").strip().lower()
            if choice == "1":
                _show_status()
            elif choice == "2":
                print(f"\n  {Fore.WHITE}{Style.BRIGHT}TRUSTED ARP TABLE{Style.RESET_ALL}")
                print(f"  {'─' * 45}")
                for ip, mac in TRUSTED_ARP_TABLE.items():
                    print(f"    {ip:<18} → {mac}")
                print()
            elif choice == "3":
                print(f"\n  {Fore.WHITE}{Style.BRIGHT}DETECTION THRESHOLDS{Style.RESET_ALL}")
                print(f"  {'─' * 45}")
                print(f"    Port Scan : >{PORT_SCAN_THRESHOLD} unique ports / {PORT_SCAN_WINDOW_SEC}s")
                print(f"    Clear-Text: Ports {list(CLEARTEXT_PORTS.keys())}")
                print()
            elif choice == "4":
                try:
                    with open(LOG_FILE, "r", encoding="utf-8") as fh:
                        lines = fh.readlines()[-20:]
                    print(f"\n  {Fore.WHITE}{Style.BRIGHT}LOG TAIL — {LOG_FILE}{Style.RESET_ALL}")
                    print(f"  {'─' * 68}")
                    for line in lines:
                        print(f"    {line.rstrip()}")
                    print()
                except FileNotFoundError:
                    print(f"  {Fore.YELLOW}Log file not created yet.{Style.RESET_ALL}\n")
            elif choice == "5":
                _block_last_attacker()
            elif choice == "q":
                _noc_alert("INFO", "ENGINE", "IDS shutdown initiated by operator.")
                print(f"\n  {Fore.RED}Shutting down Bank IDS…{Style.RESET_ALL}\n")
                break
            else:
                print(f"  {Fore.YELLOW}Unknown command.{Style.RESET_ALL}")
        except (KeyboardInterrupt, EOFError):
            _noc_alert("INFO", "ENGINE", "IDS shutdown (keyboard interrupt).")
            print(f"\n  {Fore.RED}IDS terminated.{Style.RESET_ALL}\n")
            break



def main() -> None:
    print(BANNER)

    _noc_alert("INFO", "ENGINE", "Bank Network IDS initialising…")
    _noc_alert(
        "INFO",
        "ENGINE",
        f"Loaded {len(TRUSTED_ARP_TABLE)} entries in trusted ARP table.",
    )
    _noc_alert(
        "INFO",
        "ENGINE",
        f"Port-scan threshold: {PORT_SCAN_THRESHOLD} ports / {PORT_SCAN_WINDOW_SEC}s window.",
    )
    _noc_alert(
        "INFO",
        "ENGINE",
        f"Monitoring clear-text ports: {list(CLEARTEXT_PORTS.values())}",
    )


    sniffer_thread = threading.Thread(target=_start_sniffer, daemon=True)
    sniffer_thread.start()

    _noc_alert("INFO", "ENGINE", "All modules online — monitoring commenced.")

    _console_menu()


if __name__ == "__main__":
    main()
