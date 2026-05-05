
TRUSTED_ARP_TABLE = {
    "192.168.1.1":   "aa:bb:cc:dd:ee:01",   # Core Router / Default Gateway
    "192.168.1.2":   "aa:bb:cc:dd:ee:02",   # Core Banking Application Server
    "192.168.1.3":   "aa:bb:cc:dd:ee:03",   # Database Server (Primary)
    "192.168.1.4":   "aa:bb:cc:dd:ee:04",   # Database Server (Replica)
    "192.168.1.5":   "aa:bb:cc:dd:ee:05",   # SWIFT Gateway
    "192.168.1.10":  "aa:bb:cc:dd:ee:10",   # Admin Workstation
    "192.168.1.100": "aa:bb:cc:dd:ee:64",   # ATM Controller
}


PORT_SCAN_THRESHOLD   = 20    
PORT_SCAN_WINDOW_SEC  = 10    


CLEARTEXT_PORTS = {
    21: "FTP",
    23: "Telnet",
    80: "HTTP",
}


LOG_FILE = "bank_security.log"


SNIFF_IFACE = None
