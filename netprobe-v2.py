#!/usr/bin/env python3
"""
================================================================================
  NETPROBE v2.0 — Network & Port Scanner
  PURPOSE : Tool for network & port scanning.
            Intended only for use in authorized environments only.
  AUTHOR  : Raghavendra Kumar VS
  
  DISCLAIMER:
  This tool is strictly for authorized use only.
  Always obtain explicit written permission before scanning any network.
  Unauthorized scanning may violate laws such as the CFAA (US),
  Computer Misuse Act (UK), and similar legislation worldwide.
================================================================================
 
  SCAN MODES
  ──────────
  • ARP  Scan  — Layer-2 host discovery (LAN only; requires Scapy + root/admin)
  • ICMP Sweep — Layer-3 ping sweep (requires Scapy + root/admin, or raw sockets)
  • TCP  Scan  — Connect scan across a port list / range
  • UDP  Scan  — Lightweight UDP probe with known-service payload injection

  OUTPUT
  ──────
  • Live terminal log (colour-coded, scrollable)
  • HTML Intelligence Dashboard (auto-opens in browser)
  • JSON + CSV machine-readable reports
================================================================================
"""

import socket
import ipaddress
import concurrent.futures
import threading
import json
import csv
import os
import re
import struct
import sys
import webbrowser
import time
import webbrowser
from datetime import datetime
import tkinter as tk
import ctypes

APP_ICON_PNG = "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"

def _load_private_inter_font():
    """Load the bundled Inter variable font privately for this process on Windows."""
    if os.name != "nt":
        return False
    base_dir = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    font_path = os.path.join(base_dir, "assets", "fonts", "Inter.ttf")
    if not os.path.isfile(font_path):
        return False
    try:
        # FR_PRIVATE keeps the font available to this app without installing it system-wide.
        return bool(ctypes.windll.gdi32.AddFontResourceExW(font_path, 0x10, 0))
    except Exception:
        return False


UI_FONT = "Inter" if _load_private_inter_font() else "Segoe UI"


def _make_master_brand_icon(root):
    image = tk.PhotoImage(data=APP_ICON_PNG)
    root.iconphoto(True, image)
    return image

def _add_master_wordmark(parent):
    frame=tk.Frame(parent,bg="#1e293b")
    frame.grid(row=0,column=2,sticky="e",padx=(8,16))
    for part,color in (("0sn","#F5F7FA"),("1","#00E5FF"),("s.in","#F5F7FA")):
        tk.Label(frame,text=part,bg="#1e293b",fg=color,font=(UI_FONT,13,"bold")).pack(side="left")
    return frame


from tkinter import ttk, messagebox, scrolledtext

# ── Optional: Scapy for ARP + ICMP (graceful fallback) ───────────────────────
try:
    from scapy.all import ARP, Ether, srp, sr1, IP, ICMP, UDP, Raw, conf
    conf.verb = 0          # Suppress scapy noise
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


# ══════════════════════════════════════════════════════════════════════════════
#  PORT DATABASE
# ══════════════════════════════════════════════════════════════════════════════

TCP_PORTS = {
    20:    ("FTP-Data",       "File Transfer – Data"),
    21:    ("FTP",            "File Transfer – Control"),
    22:    ("SSH",            "Secure Shell"),
    23:    ("Telnet",         "Telnet (cleartext – HIGH RISK)"),
    25:    ("SMTP",           "Mail Transfer"),
    53:    ("DNS",            "Domain Name System"),
    80:    ("HTTP",           "Web (cleartext)"),
    110:   ("POP3",           "Post Office Protocol v3"),
    111:   ("RPC",            "Remote Procedure Call"),
    135:   ("MS-RPC",         "Microsoft RPC Endpoint Mapper"),
    139:   ("NetBIOS-SSN",    "NetBIOS Session Service"),
    143:   ("IMAP",           "Internet Message Access Protocol"),
    389:   ("LDAP",           "Directory Access Protocol"),
    443:   ("HTTPS",          "Web (TLS/SSL)"),
    445:   ("SMB",            "Windows File Sharing (EternalBlue vector)"),
    465:   ("SMTPS",          "SMTP over TLS"),
    587:   ("SMTP-Submit",    "Mail Submission"),
    636:   ("LDAPS",          "LDAP over SSL"),
    993:   ("IMAPS",          "IMAP over SSL"),
    995:   ("POP3S",          "POP3 over SSL"),
    1080:  ("SOCKS",          "SOCKS Proxy"),
    1433:  ("MSSQL",          "Microsoft SQL Server"),
    1521:  ("Oracle",         "Oracle DB Listener"),
    1723:  ("PPTP",           "Point-to-Point Tunneling Protocol"),
    2049:  ("NFS",            "Network File System"),
    2375:  ("Docker",         "Docker API (UNENCRYPTED – critical)"),
    2376:  ("Docker-TLS",     "Docker API over TLS"),
    3000:  ("Dev-HTTP",       "Dev server / Grafana"),
    3306:  ("MySQL",          "MySQL / MariaDB"),
    3389:  ("RDP",            "Remote Desktop Protocol (brute-force target)"),
    5432:  ("PostgreSQL",     "PostgreSQL Database"),
    5900:  ("VNC",            "Virtual Network Computing"),
    6379:  ("Redis",          "Redis (no-auth default – critical)"),
    6443:  ("K8s-API",        "Kubernetes API Server"),
    8080:  ("HTTP-Alt",       "HTTP Alternate / Proxy"),
    8443:  ("HTTPS-Alt",      "HTTPS Alternate"),
    8888:  ("Jupyter",        "Jupyter Notebook (RCE risk)"),
    9200:  ("Elasticsearch",  "Elasticsearch REST (data exposure risk)"),
    27017: ("MongoDB",        "MongoDB (no-auth default – critical)"),
}

UDP_PORTS = {
    53:   ("DNS",         "Domain Name System", b"\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
    67:   ("DHCP-Server", "DHCP Server",        None),
    69:   ("TFTP",        "Trivial FTP (no auth)", b"\x00\x01" + b"test\x00" + b"octet\x00"),
    123:  ("NTP",         "Network Time Protocol",
           b"\x1b" + b"\x00" * 47),
    137:  ("NetBIOS-NS",  "NetBIOS Name Service",
           b"\xab\xcd\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
           b"\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00!\x00\x01"),
    161:  ("SNMP",        "Simple Network Management Protocol",
           b"\x30\x26\x02\x01\x00\x04\x06public\xa0\x19"
           b"\x02\x01\x01\x02\x01\x00\x02\x01\x00\x30\x0e"
           b"\x30\x0c\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00"),
    162:  ("SNMP-Trap",   "SNMP Trap", None),
    500:  ("IKE",         "IPsec VPN Key Exchange", None),
    514:  ("Syslog",      "System Log Service", b"<14>NetProbe test\n"),
    1194: ("OpenVPN",     "OpenVPN", None),
    5353: ("mDNS",        "Multicast DNS",
           b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
           b"\x05local\x00\x00\x01\x00\x01"),
}

HIGH_RISK_TCP = {23, 21, 69, 445, 135, 139, 1433, 3389, 5900, 6379, 27017, 2375, 8888, 9200}
HIGH_RISK_UDP = {69, 161, 162}

RISK_NOTES = {
    23:    "Telnet sends credentials in plaintext. Disable and replace with SSH.",
    21:    "FTP sends credentials in plaintext. Use SFTP or FTPS instead.",
    445:   "SMB is the primary vector for EternalBlue/WannaCry. Patch and firewall.",
    135:   "MS-RPC is a lateral-movement vector. Block at the perimeter.",
    139:   "NetBIOS exposes host information. Block at the network edge.",
    1433:  "SQL Server exposed externally requires strong auth and firewall rules.",
    3389:  "RDP is heavily brute-forced. Enable NLA, MFA, and VPN-only access.",
    5900:  "VNC often lacks strong authentication. Tunnel through SSH or VPN.",
    6379:  "Redis has no authentication by default. Never expose to untrusted nets.",
    27017: "MongoDB has no authentication by default. Bind to localhost and enable auth.",
    2375:  "Unencrypted Docker API allows full host compromise. Use TLS or remove.",
    8888:  "Jupyter Notebook allows arbitrary code execution. Restrict to localhost.",
    9200:  "Elasticsearch REST API can expose sensitive data. Firewall it immediately.",
    69:    "TFTP has no authentication. Disable unless strictly required.",
    161:   "SNMP v1/v2c uses community strings (often 'public'). Use SNMPv3.",
    162:   "SNMP Trap listener – validate it accepts only from authorised managers.",
}


# ══════════════════════════════════════════════════════════════════════════════
#  SCAN ENGINE
# ══════════════════════════════════════════════════════════════════════════════

def arp_scan(network: str, timeout: float = 2.0) -> list[dict]:
    """
    ARP scan — Layer-2 host discovery.
    Requires Scapy and root/Administrator privileges.
    Returns list of {ip, mac, vendor_hint} dicts.
    """
    if not SCAPY_AVAILABLE:
        return []
    try:
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
        answered, _ = srp(pkt, timeout=timeout, iface_hint=str(
            ipaddress.ip_network(network, strict=False).network_address), verbose=0)
        results = []
        for sent, rcvd in answered:
            mac = rcvd.hwsrc
            # Crude vendor hint from OUI prefix
            oui_map = {
                "00:50:56": "VMware", "08:00:27": "VirtualBox",
                "52:54:00": "QEMU/KVM", "00:1a:4b": "Cisco",
                "b8:27:eb": "Raspberry Pi", "dc:a6:32": "Raspberry Pi",
                "00:0c:29": "VMware", "00:25:00": "Apple",
            }
            prefix = ":".join(mac.split(":")[:3]).lower()
            vendor = next((v for k, v in oui_map.items() if prefix == k.lower()), "Unknown")
            results.append({"ip": rcvd.psrc, "mac": mac, "vendor": vendor})
        return results
    except Exception:
        return []


def icmp_ping(ip: str, timeout: float = 1.0) -> bool:
    """ICMP Echo Request via Scapy (requires root) or raw socket fallback."""
    if SCAPY_AVAILABLE:
        try:
            pkt = sr1(IP(dst=ip) / ICMP(), timeout=timeout, verbose=0)
            return pkt is not None
        except Exception:
            pass
    # TCP fallback (no privileges needed)
    for port in [80, 443, 22, 445]:
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def tcp_scan_port(ip: str, port: int, timeout: float) -> dict | None:
    """Connect scan a single TCP port. Returns result dict or None if closed."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            banner = None
            try:
                s.settimeout(timeout)
                if port in (80, 8080, 8888, 9090, 3000):
                    s.sendall(b"HEAD / HTTP/1.0\r\nHost: scanner\r\n\r\n")
                raw = s.recv(1024)
                line = raw.decode("utf-8", errors="replace").splitlines()
                banner = line[0].strip()[:100] if line else None
            except Exception:
                pass
            info = TCP_PORTS.get(port, ("unknown", ""))
            return {
                "port":        port,
                "proto":       "TCP",
                "state":       "open",
                "service":     info[0],
                "description": info[1],
                "banner":      banner,
                "risk":        port in HIGH_RISK_TCP,
            }
    except OSError:
        return None


def udp_scan_port(ip: str, port: int, timeout: float) -> dict | None:
    """
    UDP probe — sends a protocol-appropriate payload and listens for a response.
    ICMP port-unreachable => closed. Response => open. Timeout => open|filtered.
    """
    info = UDP_PORTS.get(port, ("unknown", "", None))
    payload = info[2] or b"\x00" * 4

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(payload, (ip, port))
        try:
            data, _ = s.recvfrom(512)
            state = "open"
        except socket.timeout:
            state = "open|filtered"
        except ConnectionResetError:
            # ICMP port-unreachable on Windows
            state = "closed"
        s.close()
    except Exception:
        return None

    if state == "closed":
        return None

    return {
        "port":        port,
        "proto":       "UDP",
        "state":       state,
        "service":     info[0],
        "description": info[1],
        "banner":      None,
        "risk":        port in HIGH_RISK_UDP,
    }


def scan_host_ports(ip: str, tcp_ports: list[int], udp_ports: list[int],
                    timeout: float, threads: int) -> list[dict]:
    """Scan all TCP and UDP ports on one host, return open/filtered results."""
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        tcp_futures = {ex.submit(tcp_scan_port, ip, p, timeout): p for p in tcp_ports}
        udp_futures = {ex.submit(udp_scan_port, ip, p, timeout): p for p in udp_ports}

        for f in concurrent.futures.as_completed({**tcp_futures, **udp_futures}):
            r = f.result()
            if r:
                results.append(r)

    results.sort(key=lambda x: (x["proto"], x["port"]))
    return results


def sweep_hosts(network: str, timeout: float, threads: int,
                log_fn, use_arp: bool) -> list[dict]:
    """
    Discover live hosts in a CIDR range.
    Returns list of {ip, mac, vendor, hostname} dicts.
    """
    if use_arp and SCAPY_AVAILABLE:
        log_fn(f"[*] ARP sweep on {network} …")
        arp_results = arp_scan(network, timeout)
        hosts = []
        for r in arp_results:
            try:
                hostname = socket.gethostbyaddr(r["ip"])[0]
            except Exception:
                hostname = "n/a"
            r["hostname"] = hostname
            hosts.append(r)
            log_fn(f"  [ARP] {r['ip']:<18} mac: {r['mac']}  vendor: {r['vendor']}  host: {hostname}")
        return hosts

    # ICMP / TCP fallback sweep
    try:
        net = ipaddress.ip_network(network, strict=False)
    except ValueError:
        log_fn(f"[!] Invalid CIDR: {network}")
        return []

    ip_list = list(net.hosts())
    log_fn(f"[*] ICMP/TCP sweep across {len(ip_list)} addresses …")
    live = []
    lock = threading.Lock()

    def probe(ip_obj):
        ip = str(ip_obj)
        if icmp_ping(ip, timeout):
            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except Exception:
                hostname = "n/a"
            entry = {"ip": ip, "mac": "n/a (ARP disabled)", "vendor": "n/a", "hostname": hostname}
            with lock:
                live.append(entry)
                log_fn(f"  [UP]  {ip:<18} host: {hostname}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        list(ex.map(probe, ip_list))

    return live


# ══════════════════════════════════════════════════════════════════════════════
#  REPORT BUILDER
# ══════════════════════════════════════════════════════════════════════════════

def build_html(scan_data: dict) -> str:
    target    = scan_data.get("target", "N/A")
    timestamp = scan_data.get("timestamp", "N/A")
    hosts     = scan_data.get("hosts", [])

    host_cards = ""
    for h in hosts:
        ip       = h["ip"]
        mac      = h.get("mac", "n/a")
        vendor   = h.get("vendor", "n/a")
        hostname = h.get("hostname", "n/a")
        ports    = h.get("ports", [])

        port_rows = ""
        for p in ports:
            risk_badge = "<span class='badge-risk'>⚠ HIGH RISK</span>" if p["risk"] else ""
            proto_badge = (f"<span class='badge-tcp'>TCP</span>"
                           if p["proto"] == "TCP" else "<span class='badge-udp'>UDP</span>")
            banner_html = f"<br><small style='color:#94a3b8'>↳ {p['banner']}</small>" if p.get("banner") else ""
            port_rows += f"""
              <tr>
                <td>{proto_badge} <strong>{p['port']}</strong></td>
                <td><span class='badge'>{'open' if p['state']=='open' else p['state']}</span></td>
                <td>{p['service']}{banner_html}</td>
                <td>{p['description']} {risk_badge}</td>
              </tr>"""

        if not port_rows:
            port_rows = "<tr><td colspan='4' style='color:#64748b'>No open ports detected.</td></tr>"

        risk_note_html = ""
        for p in ports:
            if p["risk"] and p["port"] in RISK_NOTES:
                risk_note_html += f"<li><strong>Port {p['port']} ({p['service']}):</strong> {RISK_NOTES[p['port']]}</li>"

        risk_block = (f"<div class='risk-box'><strong>⚠ Training Notes:</strong><ul>{risk_note_html}</ul></div>"
                      if risk_note_html else "")

        host_cards += f"""
        <div class='card'>
          <h3>🖥 {ip} <span style='font-size:0.8em;color:#94a3b8'>({hostname})</span></h3>
          <table style='width:100%;margin-bottom:8px;font-size:0.85em'>
            <tr><th>MAC</th><td>{mac}</td><th>Vendor Hint</th><td>{vendor}</td></tr>
          </table>
          <table>
            <tr><th>Proto / Port</th><th>State</th><th>Service</th><th>Description</th></tr>
            {port_rows}
          </table>
          {risk_block}
        </div>"""

    summary = scan_data.get("summary", {})

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>NETPROBE — {target}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; padding: 24px; }}
    .container {{ max-width: 1200px; margin: auto; }}
    h1 {{ color: #38bdf8; font-family: 'Courier New', monospace; font-size: 1.6em;
          border-bottom: 2px solid #1e293b; padding-bottom: 10px; margin-bottom: 6px; }}
    .meta {{ color: #94a3b8; font-size: 0.9em; margin-bottom: 20px; }}
    .stat-row {{ display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 24px; }}
    .stat {{ background: #1e293b; border-radius: 8px; padding: 14px 20px; flex: 1; min-width: 160px; }}
    .stat .val {{ font-size: 2em; font-weight: bold; color: #38bdf8; }}
    .stat .lbl {{ font-size: 0.8em; color: #64748b; text-transform: uppercase; }}
    .card {{ background: #1e293b; border-radius: 8px; padding: 20px;
              margin-bottom: 20px; border-left: 4px solid #38bdf8; }}
    h3 {{ color: #f1f5f9; margin-bottom: 12px; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #334155; font-size: 0.88em; }}
    th {{ color: #38bdf8; text-transform: uppercase; font-size: 0.78em; }}
    .badge {{ background: #10b981; color: #fff; padding: 2px 8px; border-radius: 4px; font-size: 0.78em; }}
    .badge-risk {{ background: #ef4444; color: #fff; padding: 2px 8px; border-radius: 4px; font-size: 0.78em; }}
    .badge-tcp {{ background: #3b82f6; color: #fff; padding: 1px 6px; border-radius: 4px; font-size: 0.75em; }}
    .badge-udp {{ background: #a855f7; color: #fff; padding: 1px 6px; border-radius: 4px; font-size: 0.75em; }}
    .risk-box {{ margin-top: 14px; background: #1a0f0f; border: 1px solid #7f1d1d;
                  border-radius: 6px; padding: 12px 16px; color: #fca5a5; font-size: 0.85em; }}
    .risk-box ul {{ padding-left: 18px; margin-top: 6px; }}
    .risk-box li {{ margin-bottom: 4px; }}
    footer {{ text-align: center; color: #334155; font-size: 0.8em; margin-top: 40px; }}
  </style>
</head>
<body>
<div class='container'>
  <h1>NETPROBE // NETWORK INTELLIGENCE REPORT</h1>
  <p class='meta'>Target: <strong>{target}</strong> &nbsp;|&nbsp; Scan executed: <strong>{timestamp}</strong></p>

  <div class='stat-row'>
    <div class='stat'><div class='val'>{summary.get('hosts_up', 0)}</div><div class='lbl'>Hosts Up</div></div>
    <div class='stat'><div class='val'>{summary.get('total_open', 0)}</div><div class='lbl'>Open Ports</div></div>
    <div class='stat'><div class='val'>{summary.get('udp_open', 0)}</div><div class='lbl'>UDP Open/Filtered</div></div>
    <div class='stat'><div class='val' style='color:#ef4444'>{summary.get('high_risk', 0)}</div><div class='lbl'>High-Risk Ports</div></div>
    <div class='stat'><div class='val'>{summary.get('scan_time', '–')}</div><div class='lbl'>Scan Duration</div></div>
  </div>

  {host_cards if host_cards else "<div class='card' style='color:#64748b'>No live hosts found.</div>"}

  <footer>Generated by NETPROBE by 0sn1s.in v2.0 &nbsp;|&nbsp;
  For authorised lab use only</footer>
</div>
</body>
</html>"""


def save_csv(scan_data: dict, path: str) -> None:
    rows = []
    for h in scan_data.get("hosts", []):
        for p in h.get("ports", []):
            rows.append({
                "ip": h["ip"], "mac": h.get("mac", ""), "hostname": h.get("hostname", ""),
                "proto": p["proto"], "port": p["port"], "state": p["state"],
                "service": p["service"], "description": p["description"],
                "banner": p.get("banner") or "", "high_risk": p["risk"],
            })
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "ip","mac","hostname","proto","port","state","service","description","banner","high_risk"])
        writer.writeheader()
        writer.writerows(rows)


def save_json(scan_data: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(scan_data, f, indent=2)


# ══════════════════════════════════════════════════════════════════════════════
#  GUI — Modified Aesthetic Configuration
# ══════════════════════════════════════════════════════════════════════════════

class NetProbeGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("NETPROBE by 0sn1s.in | v2.0 — Network & Port Intelligence Scanner")
        self.root.geometry("1050x760")
        self.root.configure(bg="#0f172a")
        self.app_icon = _make_master_brand_icon(self.root)
        self._build_brand_menu()
        self.current_font_size = 11
        self.scan_data: dict = {}

        self.style = ttk.Style()
        self.style.theme_use("clam")
        self.style.configure(".",             background="#0f172a", foreground="#e2e8f0")
        self.style.configure("TProgressbar", thickness=15, troughcolor="#1e293b", background="#38bdf8")
        self.style.configure("Header.TFrame", background="#1e293b")
        self.style.configure("Control.TFrame", background="#0f172a")
        self.style.configure("Footer.TFrame",  background="#1e293b")
        self.style.configure("TLabelframe",     background="#0f172a", foreground="#94a3b8",
                              bordercolor="#334155", relief="solid")
        self.style.configure("TLabelframe.Label", background="#0f172a", foreground="#38bdf8",
                              font=("Segoe UI", 9, "bold"))
        self.style.configure("TCheckbutton", background="#0f172a", foreground="#e2e8f0")
        self.style.map("TCheckbutton", background=[("active","#0f172a")])

        self._build_ui()
        self._apply_font_scale()

    def _build_brand_menu(self):
        menu_bar = tk.Menu(self.root)
        help_menu = tk.Menu(menu_bar, tearoff=0)
        help_menu.add_command(label="About NETPROBE", command=self.show_about)
        help_menu.add_command(label="Visit 0sn1s.in", command=lambda: webbrowser.open("https://0sn1s.in"))
        menu_bar.add_cascade(label="Help", menu=help_menu)
        self.root.config(menu=menu_bar)

    def show_about(self):
        messagebox.showinfo("About NETPROBE", "NETPROBE by 0sn1s.in\\nVersion 2.0 — Desktop Edition\\n\\nNetwork Discovery & Assessment Tool\\nWebsite: https://0sn1s.in\\n\\nUse only on systems and networks you are authorised to assess.")

    # ── UI construction ────────────────────────────────────────────────────

    def _build_ui(self):
        # ── Header ──────────────────────────────────────────────────────
        hdr = ttk.Frame(self.root, style="Header.TFrame", padding=10)
        hdr.pack(fill="x", side="top")
        tk.Label(hdr,image=self.app_icon,bg="#1e293b").grid(row=0,column=0,rowspan=2,padx=(2,12))

        self.title_lbl = tk.Label(hdr, text="NETPROBE // NETWORK & PORT INTELLIGENCE SCANNER",
                                   bg="#1e293b", fg="#38bdf8", font=("Courier", 16, "bold"))
        self.title_lbl.grid(row=0, column=1, sticky="w")
        self.brand_lbl = tk.Label(hdr, text="by 0sn1s.in  |  Network Discovery & Assessment",
                                  bg="#1e293b", fg="#94a3b8", font=("Segoe UI", 9, "italic"))
        self.brand_lbl.grid(row=1, column=1, sticky="w")

        _add_master_wordmark(hdr)
        zoom_frame = tk.Frame(hdr, bg="#1e293b")
        zoom_frame.grid(row=0, column=3, rowspan=2, sticky="e", padx=8)
        tk.Label(zoom_frame, text="FONT ZOOM:", bg="#1e293b", fg="#e2e8f0",
                  font=("Segoe UI", 8, "bold")).pack(side="left", padx=4)
        tk.Button(zoom_frame, text=" A- ", bg="#334155", fg="#e2e8f0",
                   font=("Segoe UI", 9, "bold"), bd=0, padx=5,
                   command=self._zoom_out).pack(side="left", padx=2)
        tk.Button(zoom_frame, text=" A+ ", bg="#38bdf8", fg="#0f172a",
                   font=("Segoe UI", 9, "bold"), bd=0, padx=5,
                   command=self._zoom_in).pack(side="left", padx=2)
        hdr.columnconfigure(1, weight=1)

        # ── Controls ────────────────────────────────────────────────────
        ctrl = ttk.Frame(self.root, style="Control.TFrame", padding=(15, 10))
        ctrl.pack(fill="x")

        # Row 0: Target
        ttk.Label(ctrl, text="Target (IP / CIDR):").grid(row=0, column=0, sticky="w", padx=5, pady=3)
        self.target_entry = tk.Entry(ctrl, bg="#ffffff", fg="#0f172a", insertbackground="#0f172a",
                                      bd=1, relief="solid", width=28)
        self.target_entry.insert(0, "192.168.1.0/24")
        self.target_entry.grid(row=0, column=1, sticky="w", padx=5, pady=3)

        # Combo-box dropdown for Port Presets
        ttk.Label(ctrl, text="TCP Ports Profile:").grid(row=0, column=2, sticky="w", padx=12, pady=3)
        self.tcp_entry = ttk.Combobox(ctrl, width=24, values=["common", "quick", "top100", "0-65535"])
        self.tcp_entry.set("common")
        self.tcp_entry.grid(row=0, column=3, sticky="w", padx=5, pady=3)

        # Row 1: Scan options
        ttk.Label(ctrl, text="Timeout (sec):").grid(row=1, column=0, sticky="w", padx=5, pady=3)
        self.timeout_entry = tk.Entry(ctrl, bg="#ffffff", fg="#0f172a", insertbackground="#0f172a",
                                       bd=1, relief="solid", width=8)
        self.timeout_entry.insert(0, "0.8")
        self.timeout_entry.grid(row=1, column=1, sticky="w", padx=5, pady=3)

        ttk.Label(ctrl, text="Threads:").grid(row=1, column=2, sticky="w", padx=12, pady=3)
        self.threads_entry = tk.Entry(ctrl, bg="#ffffff", fg="#0f172a", insertbackground="#0f172a",
                                       bd=1, relief="solid", width=8)
        self.threads_entry.insert(0, "150")
        self.threads_entry.grid(row=1, column=3, sticky="w", padx=5, pady=3)

        # Row 2: Scan mode checkboxes
        mode_frame = ttk.LabelFrame(ctrl, text="SCAN MODES", padding=(12, 6))
        mode_frame.grid(row=2, column=0, columnspan=4, sticky="w", padx=5, pady=6)

        self.var_arp  = tk.BooleanVar(value=True)
        self.var_icmp = tk.BooleanVar(value=True)
        self.var_tcp  = tk.BooleanVar(value=True)
        self.var_udp  = tk.BooleanVar(value=True)
        self.var_ban  = tk.BooleanVar(value=True)

        ttk.Checkbutton(mode_frame, text="ARP Sweep (LAN / root req.)",
                         variable=self.var_arp).pack(side="left", padx=10)
        ttk.Checkbutton(mode_frame, text="ICMP Ping Sweep",
                         variable=self.var_icmp).pack(side="left", padx=10)
        ttk.Checkbutton(mode_frame, text="TCP Port Scan",
                         variable=self.var_tcp).pack(side="left", padx=10)
        ttk.Checkbutton(mode_frame, text="UDP Port Scan",
                         variable=self.var_udp).pack(side="left", padx=10)
        ttk.Checkbutton(mode_frame, text="Banner Grab (TCP)",
                         variable=self.var_ban).pack(side="left", padx=10)

        # Launch button
        self.scan_btn = tk.Button(ctrl, text="▶  LAUNCH SCAN",
                                   bg="#38bdf8", fg="#0f172a", activebackground="#0ea5e9",
                                   font=("Segoe UI", 11, "bold"), bd=0, padx=16, pady=4,
                                   command=self._start_scan)
        self.scan_btn.grid(row=0, column=4, rowspan=2, padx=20, pady=3, sticky="ns")

        # Port hint label
        self.hint_lbl = tk.Label(ctrl,
            text="Presets: common | quick | top100 | 0-65535. Or type custom strings (e.g. 22,80,443 or 1-1024)",
            bg="#0f172a", fg="#64748b", font=("Segoe UI", 8))
        self.hint_lbl.grid(row=3, column=0, columnspan=5, sticky="w", padx=5)

        # ── Progress ────────────────────────────────────────────────────
        self.progress = ttk.Progressbar(self.root, orient="horizontal", mode="determinate")
        self.progress.pack(fill="x", padx=15, pady=4)

        # ── Terminal ────────────────────────────────────────────────────
        self.terminal = scrolledtext.ScrolledText(
            self.root, bg="#020617", fg="#10b981", insertbackground="white",
            font=("Courier", 11), bd=0, highlightthickness=1, highlightbackground="#334155")
        self.terminal.pack(fill="both", expand=True, padx=15, pady=6)

        # colour tags
        self.terminal.tag_config("head",  foreground="#38bdf8")
        self.terminal.tag_config("ok",    foreground="#10b981")
        self.terminal.tag_config("warn",  foreground="#f59e0b")
        self.terminal.tag_config("risk",  foreground="#ef4444")
        self.terminal.tag_config("dim",   foreground="#475569")
        self.terminal.tag_config("udp",   foreground="#a855f7")

        self._log("NETPROBE v2.0 initialised. Configure target and scan modes, then click LAUNCH SCAN.\n", "head")
        if not SCAPY_AVAILABLE:
            self._log("[!] Scapy not installed — ARP scan and ICMP ping disabled. "
                      "Install with: pip install scapy\n", "warn")

        # ── Footer ──────────────────────────────────────────────────────
        self.footer = ttk.Frame(self.root, style="Footer.TFrame", padding=8)
        self.footer.pack(fill="x", side="bottom")
        self.footer.pack_forget()

        tk.Button(self.footer, text="Open HTML Report", bg="#1e293b", fg="#38bdf8",
                   activebackground="#334155", bd=1, relief="solid",
                   command=self._open_html).pack(side="left", padx=10)
        tk.Button(self.footer, text="Open CSV", bg="#1e293b", fg="#38bdf8",
                   activebackground="#334155", bd=1, relief="solid",
                   command=self._open_csv).pack(side="left", padx=10)
        tk.Button(self.footer, text="Open JSON", bg="#1e293b", fg="#38bdf8",
                   activebackground="#334155", bd=1, relief="solid",
                   command=self._open_json).pack(side="left", padx=10)
        tk.Button(self.footer, text="Clear Terminal", bg="#334155", fg="#94a3b8",
                   activebackground="#475569", bd=1, relief="solid",
                   command=self._clear).pack(side="right", padx=10)

    # ── Font zoom ──────────────────────────────────────────────────────

    def _apply_font_scale(self):
        sz = self.current_font_size
        self.style.configure("TLabel", font=("Segoe UI", sz))
        self.title_lbl.configure(font=("Courier",  int(sz * 1.45), "bold"))
        self.terminal.configure( font=("Courier",  sz))
        self.scan_btn.configure( font=("Segoe UI", sz, "bold"))
        self.hint_lbl.configure( font=("Segoe UI", max(7, sz - 2)))

    def _zoom_in(self):
        if self.current_font_size < 28:
            self.current_font_size += 2
            self._apply_font_scale()

    def _zoom_out(self):
        if self.current_font_size > 8:
            self.current_font_size -= 2
            self._apply_font_scale()

    # ── Logging ────────────────────────────────────────────────────────

    def _log(self, text: str, tag: str = "ok"):
        self.terminal.insert(tk.END, text + "\n", tag)
        self.terminal.see(tk.END)
        self.root.update_idletasks()

    def _clear(self):
        self.terminal.delete("1.0", tk.END)

    def _set_progress(self, val: float):
        self.progress["value"] = val
        self.root.update_idletasks()

    # ── Port parsing ───────────────────────────────────────────────────

    @staticmethod
    def _parse_ports(spec: str) -> list[int]:
        PRESETS = {
            "quick":  [21,22,23,25,53,80,110,135,139,143,443,445,3389,8080],
            "common": sorted(TCP_PORTS.keys()),
            "top100": [
                7,9,13,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,
                135,139,143,144,179,199,389,427,443,444,445,465,513,514,515,
                543,544,548,554,587,631,646,873,990,993,995,1025,1026,1027,
                1028,1029,1110,1433,1720,1723,1755,1900,2000,2001,2049,2121,
                2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,
                5190,5357,5432,5631,5666,5800,5900,6000,6001,6646,7070,8000,
                8008,8009,8080,8081,8443,8888,9100,9999,10000,32768,49152,
                49153,49154,49155,49156,49157,
            ],
        }
        spec = spec.strip()
        if spec in PRESETS:
            return sorted(set(PRESETS[spec]))
        ports = set()
        for tok in spec.split(","):
            tok = tok.strip()
            if not tok:
                continue
            if "-" in tok:
                a, b = tok.split("-", 1)
                ports.update(range(int(a), int(b) + 1))
            else:
                ports.add(int(tok))
        return sorted(ports)

    # ── Scan flow ──────────────────────────────────────────────────────

    def _start_scan(self):
        target  = self.target_entry.get().strip()
        if not target:
            messagebox.showerror("Input error", "Please specify a target IP or CIDR range.")
            return

        try:
            tcp_ports = self._parse_ports(self.tcp_entry.get().strip() or "common")
        except Exception as e:
            messagebox.showerror("Port error", f"Invalid port specification: {e}")
            return

        try:
            timeout = float(self.timeout_entry.get().strip() or "0.8")
            threads = int(self.threads_entry.get().strip()  or "150")
        except ValueError:
            messagebox.showerror("Input error", "Timeout and threads must be numbers.")
            return

        modes = {
            "arp":  self.var_arp.get(),
            "icmp": self.var_icmp.get(),
            "tcp":  self.var_tcp.get(),
            "udp":  self.var_udp.get(),
            "ban":  self.var_ban.get(),
        }

        self.scan_btn.config(state="disabled")
        self.footer.pack_forget()
        self.terminal.delete("1.0", tk.END)
        self.progress["value"] = 0

        threading.Thread(
            target=self._run_engine,
            args=(target, tcp_ports, timeout, threads, modes),
            daemon=True
        ).start()

    def _run_engine(self, target: str, tcp_ports: list[int],
                    timeout: float, threads: int, modes: dict):
        udp_ports = sorted(UDP_PORTS.keys())
        t_start   = time.time()
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Sanitised output file base name
        safe = re.sub(r"[^\w.\-]", "_", target)
        self.html_path = f"netprobe_{safe}.html"
        self.csv_path  = f"netprobe_{safe}.csv"
        self.json_path = f"netprobe_{safe}.json"

        self._log(f"═══ NETPROBE SCAN STARTED  {timestamp} ═══\n", "head")
        self._log(f"  Target   : {target}", "dim")
        self._log(f"  TCP ports: {len(tcp_ports)}  |  UDP ports: {len(udp_ports)}", "dim")
        self._log(f"  Timeout  : {timeout}s  |  Threads: {threads}", "dim")
        self._log(f"  Modes    : ARP={'on' if modes['arp'] else 'off'}  "
                  f"ICMP={'on' if modes['icmp'] else 'off'}  "
                  f"TCP={'on' if modes['tcp'] else 'off'}  "
                  f"UDP={'on' if modes['udp'] else 'off'}\n", "dim")

        # ── Step 1: Host Discovery ────────────────────────────────────
        self._log("[1/3] HOST DISCOVERY", "head")
        self._set_progress(5)

        # Determine if target is a single IP or a network
        is_range = "/" in target or target.count(".") < 3
        try:
            ipaddress.ip_address(target)
            is_range = False
        except ValueError:
            is_range = True

        discovered: list[dict] = []

        if is_range:
            use_arp = modes["arp"] and SCAPY_AVAILABLE
            discovered = sweep_hosts(target, timeout, threads, self._log, use_arp)
            if not discovered and modes["icmp"]:
                # already attempted TCP fallback inside sweep_hosts
                pass
        else:
            # Single IP — treat as live
            try:
                hostname = socket.gethostbyaddr(target)[0]
            except Exception:
                hostname = "n/a"
            discovered = [{"ip": target, "mac": "n/a", "vendor": "n/a", "hostname": hostname}]
            self._log(f"  [SINGLE] {target}  hostname: {hostname}", "ok")

        self._log(f"\n  ↳ {len(discovered)} host(s) identified.", "ok")
        self._set_progress(25)

        if not discovered:
            self._log("\n[!] No live hosts found. Verify target and network access.", "warn")
            self.scan_btn.config(state="normal")
            return

        # ── Step 2: Port Scanning ─────────────────────────────────────
        self._log("\n[2/3] PORT SCANNING", "head")
        host_results = []
        total_hosts  = len(discovered)

        for idx, host in enumerate(discovered, 1):
            ip = host["ip"]
            self._log(f"\n  ► Scanning {ip} [{idx}/{total_hosts}] …", "head")

            scan_tcp = tcp_ports if modes["tcp"]  else []
            scan_udp = udp_ports if modes["udp"]  else []
            if not modes["ban"]:
                pass

            open_ports = scan_host_ports(ip, scan_tcp, scan_udp, timeout, threads)

            for p in open_ports:
                if p["proto"] == "TCP":
                    tag = "risk" if p["risk"] else "ok"
                    banner_str = f"  banner: {p['banner']}" if p.get("banner") else ""
                    self._log(f"    [TCP] {p['port']:<6} {p['service']:<18} {p['state']}{banner_str}", tag)
                else:
                    tag = "risk" if p["risk"] else "udp"
                    self._log(f"    [UDP] {p['port']:<6} {p['service']:<18} {p['state']}", tag)

            if not open_ports:
                self._log("    No open ports found.", "dim")

            host["ports"] = open_ports
            host_results.append(host)

            pct = 25 + int((idx / total_hosts) * 65)
            self._set_progress(pct)

        # ── Step 3: Build reports ─────────────────────────────────────
        self._log("\n[3/3] COMPILING REPORTS", "head")
        self._set_progress(92)

        total_open  = sum(len(h["ports"]) for h in host_results)
        udp_open    = sum(1 for h in host_results for p in h["ports"] if p["proto"]=="UDP")
        high_risk   = sum(1 for h in host_results for p in h["ports"] if p["risk"])
        elapsed     = f"{time.time() - t_start:.1f}s"

        self.scan_data = {
            "target":    target,
            "timestamp": timestamp,
            "hosts":     host_results,
            "summary": {
                "hosts_up":  len(host_results),
                "total_open": total_open,
                "udp_open":  udp_open,
                "high_risk": high_risk,
                "scan_time": elapsed,
            }
        }

        html = build_html(self.scan_data)
        with open(self.html_path, "w", encoding="utf-8") as f:
            f.write(html)

        save_csv(self.scan_data, self.csv_path)
        save_json(self.scan_data, self.json_path)

        self._set_progress(100)

        # ── Summary ────────────────────────────────────────────────────
        self._log("\n" + "═"*60, "head")
        self._log("  SCAN COMPLETE — SUMMARY", "head")
        self._log("═"*60, "head")
        self._log(f"  Hosts up        : {len(host_results)}", "ok")
        self._log(f"  Open ports total: {total_open}", "ok")
        self._log(f"  UDP open/filter : {udp_open}", "udp")
        risk_tag = "risk" if high_risk else "ok"
        self._log(f"  High-risk ports : {high_risk}", risk_tag)
        self._log(f"  Scan duration   : {elapsed}", "dim")
        self._log(f"\n  Reports saved:", "dim")
        self._log(f"    HTML → {self.html_path}", "dim")
        self._log(f"    CSV  → {self.csv_path}", "dim")
        self._log(f"    JSON → {self.json_path}", "dim")
        self._log("")

        self.scan_btn.config(state="normal")
        self.footer.pack(fill="x", side="bottom")

    # ── Output openers ─────────────────────────────────────────────────

    def _open_html(self):
        if os.path.exists(self.html_path):
            webbrowser.open(f"file://{os.path.abspath(self.html_path)}")

    def _open_csv(self):
        path = getattr(self, "csv_path", None)
        if path and os.path.exists(path):
            if os.name == "nt":
                os.startfile(path)
            else:
                os.system(f"xdg-open '{path}'")

    def _open_json(self):
        path = getattr(self, "json_path", None)
        if path and os.path.exists(path):
            if os.name == "nt":
                os.startfile(path)
            else:
                os.system(f"xdg-open '{path}'")


# ══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    root = tk.Tk()
    app  = NetProbeGUI(root)
    root.mainloop()