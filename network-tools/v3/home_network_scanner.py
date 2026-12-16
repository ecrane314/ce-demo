#!/usr/bin/env python3
"""
Home Network Inventory & Vulnerability Visualizer (v3)
======================================================
Discovers and catalogs devices on a local home network (IPv4 RFC 1918 private
subnets and optional local IPv6 neighbors/prefixes), inspects local 802.1Q VLAN
configuration & segmentation, and outputs data for a standalone HTML/CSS/JS
dashboard (separated from this Python script).

Capabilities & Enrichment:
  1. Nmap IPv4   : TCP service/version detection (-sV, top 1000 ports or top 100 with
                   --fast), CVE/vulnerability scripts (vulners/vuln), expired TLS cert
                   checks (ssl-cert), http-title, and upnp-info
  2. IPv6 Audit  : Optional local IPv6 neighbor discovery (NDP cache + Nmap multicast),
                   Nmap -6 service/vuln scanning, MAC correlation with IPv4 hosts,
                   Global Unicast Address (GUA) exposure checks, and IPv4/IPv6 firewall
                   asymmetry detection (`--scan-ipv6`, `--ipv6-target`)
  3. VLAN Config : Optional local 802.1Q VLAN interface detection (`--detect-vlans`),
                   multi-VLAN subnet scanning & tagging (`--vlans`), and flat-network /
                   cross-VLAN segmentation hygiene checks (`--expected-vlans`)
  4. arp-scan    : Optional Layer-2 ARP discovery to catch quiet/firewalled IoT devices
                   & MAC vendors (`--with-arp`)
  5. Nuclei      : Optional non-destructive web/IoT misconfiguration, panel, exposure &
                   CVE checks on discovered HTTP(S) ports (`--with-nuclei`)
  6. NVD API     : Optional passive CVE/CVSS lookup from Nmap CPE strings (up to 12
                   unique CPEs, `--nvd-lookup`)
  7. Baseline    : Built-in home-network hygiene checks across 22 risky ports (Telnet,
                   FTP, SMB, RDP, VNC, UPnP, MQTT, exposed databases/Docker/Redis, etc.)

Scope & Safety Guardrails:
  - Auto-detects the active local IPv4 subnet (using true interface netmask) and default
    gateway when `--target` is omitted.
  - Strictly enforces IPv4 RFC 1918 targets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
    and rejects IPv4 subnets broader than /16.
  - IPv6 scanning only targets discovered local neighbors or explicit IPv6 prefixes
    narrower than or equal to /120 to prevent impossible /64 scans.
  - TCP-only port scanning: does not scan UDP services or perform authenticated router
    configuration audits.

Outputs (separated from Python):
  - `dashboard.html`, `dashboard.css`, `dashboard.js` : Standalone interactive dashboard
  - `report_data.js`         : Generated JS data bundle loaded by `dashboard.html` (works
                               directly via `file://` with no local web server required)
  - `network_inventory.json` : Structured JSON inventory report (can also be loaded via
                               the dashboard's "Load JSON" button)

Prerequisites (macOS / Linux):
  - Required for live scans : nmap          (e.g., `brew install nmap`)
  - Optional additive tools : arp-scan      (e.g., `brew install arp-scan`)
                              nuclei        (e.g., `brew install nuclei`)
  - Python 3.9+ (uses only the Python standard library — no pip installs required)

Privilege Separation Note:
  Run this script as a standard non-admin user. When `--with-arp` or `--os-detect` is
  requested, only the underlying `arp-scan` / `nmap` subprocesses are invoked via `sudo`,
  avoiding running Python, NVD HTTP lookups, or browser rendering as root.

Key Options:
  --target CIDR          Private IPv4 RFC 1918 subnet to scan (auto-detected if omitted)
  --fast                 Scan top 100 TCP ports instead of top 1000
  --scan-ipv6            Discover and scan local IPv6 neighbors for open services & issues
  --ipv6-target TARGET   Explicit IPv6 host or small prefix (<= /120) to include in scan
  --detect-vlans         Inspect local OS 802.1Q VLAN interfaces and segmentation posture
  --vlans SPEC           Comma-separated VLAN specs: ID:CIDR[:Name] (e.g. 10:192.168.10.0/24:Main,20:192.168.20.0/24:IoT)
  --expected-vlans IDS   Comma-separated expected VLAN IDs to validate presence (e.g. 10,20)
  --with-arp             Enable Layer-2 ARP discovery via `sudo arp-scan`
  --interface IFACE      Network interface for `arp-scan` / IPv6 link-local scope (e.g. en0)
  --os-detect            Enable Nmap OS fingerprinting (`-O`) via `sudo nmap`
  --with-nuclei          Run non-destructive Nuclei templates against HTTP(S) endpoints
  --nvd-lookup           Query NIST NVD 2.0 API for CVEs matching detected service CPEs
  --nmap-timeout SEC     Max seconds per Nmap invocation (default: 900)
  --output-dir DIR       Directory for dashboard & report files (default: v3 script folder)
  --json-out PATH        Optional custom path for the JSON inventory report
  --open                 Open `dashboard.html` in your default browser after generation
  --demo                 Generate sample data (with IPv4, IPv6, and VLAN examples) without scanning

Usage examples:
  python3 home_network_scanner.py --demo --open
  python3 home_network_scanner.py --target 192.168.1.0/24 --fast --detect-vlans --scan-ipv6
  python3 home_network_scanner.py --detect-vlans --vlans 10:192.168.10.0/24:Main,20:192.168.20.0/24:IoT --scan-ipv6 --with-arp --open
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Data Models & Constants
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "CLEAN": -1}

RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

IPV6_LOCAL_NETWORKS = (
    ipaddress.IPv6Network("fe80::/10"),  # Link-local
    ipaddress.IPv6Network("fc00::/7"),   # Unique Local Address (ULA)
)

# Built-in home-network hygiene rules for commonly risky open ports/services
RISKY_PORTS: Dict[int, Tuple[str, str, str]] = {
    21: (
        "HIGH",
        "Unencrypted FTP Service Exposed",
        "Disable FTP or switch to SFTP/SSH; FTP transmits credentials in cleartext.",
    ),
    23: (
        "CRITICAL",
        "Telnet Service Exposed",
        "Disable Telnet immediately and use SSH instead; Telnet sends all traffic unencrypted.",
    ),
    69: (
        "MEDIUM",
        "TFTP Service Exposed",
        "Disable TFTP unless explicitly needed; it provides no authentication.",
    ),
    80: (
        "LOW",
        "Unencrypted HTTP Interface",
        "Ensure admin logins use HTTPS and disable remote WAN access.",
    ),
    135: (
        "MEDIUM",
        "Windows RPC Endpoint Mapper Exposed",
        "Restrict Windows RPC to trusted devices via host firewall.",
    ),
    139: (
        "MEDIUM",
        "NetBIOS Session Service Exposed",
        "Disable legacy NetBIOS over TCP/IP if not required for older devices.",
    ),
    445: (
        "HIGH",
        "SMB File Sharing Exposed",
        "Ensure SMBv1 is disabled, require strong credentials, and patch OS/NAS firmware.",
    ),
    512: (
        "CRITICAL",
        "Legacy rexec Service Exposed",
        "Disable legacy Berkeley r-services immediately.",
    ),
    513: (
        "CRITICAL",
        "Legacy rlogin Service Exposed",
        "Disable legacy Berkeley r-services immediately.",
    ),
    514: (
        "HIGH",
        "Legacy rsh / Unencrypted Syslog Exposed",
        "Verify whether rsh is running (disable immediately) or restrict syslog.",
    ),
    1433: (
        "HIGH",
        "Microsoft SQL Server Exposed on LAN",
        "Bind database to localhost or restrict access with firewall rules.",
    ),
    1883: (
        "MEDIUM",
        "Unencrypted MQTT Broker Exposed",
        "Enable MQTT authentication and TLS (port 8883) for smart-home telemetry.",
    ),
    1900: (
        "MEDIUM",
        "UPnP / SSDP Service Exposed",
        "Disable UPnP on your router if not needed to prevent automatic port-forwarding abuse.",
    ),
    2375: (
        "CRITICAL",
        "Unauthenticated Docker Daemon API Exposed",
        "Bind Docker to a Unix socket or enable mutual TLS (port 2376) immediately.",
    ),
    3306: (
        "HIGH",
        "MySQL/MariaDB Exposed on LAN",
        "Bind database to 127.0.0.1 unless remote LAN access is strictly required.",
    ),
    3389: (
        "HIGH",
        "Remote Desktop (RDP) Exposed",
        "Enable Network Level Authentication (NLA), strong passwords, or place behind a VPN.",
    ),
    5432: (
        "MEDIUM",
        "PostgreSQL Exposed on LAN",
        "Restrict pg_hba.conf and bind to localhost if remote access is unnecessary.",
    ),
    5900: (
        "HIGH",
        "VNC Remote Desktop Exposed",
        "Tunnel VNC over SSH/VPN and require strong authentication.",
    ),
    6379: (
        "CRITICAL",
        "Redis Exposed on LAN",
        "Bind Redis to 127.0.0.1 and configure requirepass/ACL authentication.",
    ),
    7547: (
        "HIGH",
        "TR-069 (CWMP) ISP Management Port Exposed",
        "Check router firmware updates; TR-069 has a history of remote vulnerabilities.",
    ),
    8080: (
        "LOW",
        "Alternate HTTP / Admin Web Interface",
        "Verify default credentials have been changed and firmware is up to date.",
    ),
    27017: (
        "HIGH",
        "MongoDB Exposed on LAN",
        "Enable authentication and bind MongoDB to localhost.",
    ),
}

# Sensitive ports that should not be exposed on global IPv6 addresses or across untrusted VLANs
SENSITIVE_LATERAL_PORTS: Set[int] = {
    21, 22, 23, 80, 135, 139, 445, 512, 513, 514, 1433, 1883,
    1900, 2375, 3306, 3389, 5432, 5900, 6379, 7547, 8080, 27017,
}


@dataclasses.dataclass
class Finding:
    source: str          # "nmap-vulners", "nmap-vuln", "nmap-nse", "hygiene", "nvd-api", "nuclei", "ipv6-hygiene", "vlan-audit"
    severity: str        # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    description: str
    remediation: str
    port: Optional[int] = None
    cve_id: Optional[str] = None
    cvss: Optional[float] = None
    ip_version: str = "ipv4"  # "ipv4", "ipv6", or "network"


@dataclasses.dataclass
class ServiceInfo:
    port: int
    protocol: str
    state: str
    name: str
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    cpes: List[str] = dataclasses.field(default_factory=list)
    ip_version: str = "ipv4"  # "ipv4" or "ipv6"


@dataclasses.dataclass
class VlanInterfaceInfo:
    vlan_id: int
    interface: str
    parent_interface: str = ""
    subnet: str = ""
    name: str = ""
    source: str = "os-detected"  # "os-detected" or "user-configured"


@dataclasses.dataclass
class HostRecord:
    ip: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    os_guess: str = ""
    device_type: str = "unknown"  # router, computer, iot, nas, phone, unknown
    is_gateway: bool = False
    ipv6_addresses: List[str] = dataclasses.field(default_factory=list)
    vlan_id: Optional[int] = None
    vlan_name: str = ""
    services: List[ServiceInfo] = dataclasses.field(default_factory=list)
    findings: List[Finding] = dataclasses.field(default_factory=list)

    @property
    def max_severity(self) -> str:
        if not self.findings:
            return "CLEAN"
        return max(self.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 0)).severity

    @property
    def risk_score(self) -> int:
        weights = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 3, "INFO": 0}
        return min(100, sum(weights.get(f.severity, 0) for f in self.findings))


# ---------------------------------------------------------------------------
# Network Helpers, VLAN Detection & Validation
# ---------------------------------------------------------------------------

def _detect_interface_cidr(local_ip: str, default_iface: Optional[str] = None) -> Optional[str]:
    """Resolve the actual IPv4 CIDR (including true netmask) bound to `local_ip`."""
    try:
        if sys.platform == "darwin":
            cmd = ["ifconfig", default_iface] if default_iface else ["ifconfig"]
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
            pattern = re.compile(
                rf"inet\s+{re.escape(local_ip)}\s+netmask\s+(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)"
            )
            m = pattern.search(out)
            if m:
                raw_mask = m.group(1)
                if raw_mask.startswith("0x"):
                    mask_str = str(ipaddress.IPv4Address(int(raw_mask, 16)))
                else:
                    mask_str = raw_mask
                return str(ipaddress.IPv4Network(f"{local_ip}/{mask_str}", strict=False))
        else:
            out = subprocess.check_output(
                ["ip", "-o", "-f", "inet", "addr", "show"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            pattern = re.compile(rf"inet\s+({re.escape(local_ip)}/\d+)\s")
            m = pattern.search(out)
            if m:
                return str(ipaddress.IPv4Network(m.group(1), strict=False))
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return None


def detect_local_subnet_and_gateway() -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Best-effort detection of the active local IPv4 subnet, default gateway, and interface."""
    local_ip = None
    gateway = None
    default_iface = None

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            local_ip = s.getsockname()[0]
    except OSError:
        pass

    try:
        if sys.platform == "darwin":
            out = subprocess.check_output(["route", "-n", "get", "default"], text=True, stderr=subprocess.DEVNULL)
            m_gw = re.search(r"gateway:\s+(\d+\.\d+\.\d+\.\d+)", out)
            if m_gw:
                gateway = m_gw.group(1)
            m_if = re.search(r"interface:\s+(\S+)", out)
            if m_if:
                default_iface = m_if.group(1)
        else:
            out = subprocess.check_output(["ip", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL)
            m_gw = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
            if m_gw:
                gateway = m_gw.group(1)
            m_if = re.search(r"dev\s+(\S+)", out)
            if m_if:
                default_iface = m_if.group(1)
    except (OSError, subprocess.SubprocessError):
        pass

    subnet = None
    if local_ip:
        subnet = _detect_interface_cidr(local_ip, default_iface)
        if not subnet:
            try:
                subnet = str(ipaddress.IPv4Network(f"{local_ip}/24", strict=False))
            except ValueError:
                pass
    return subnet, gateway, default_iface


def validate_private_target(target: str) -> ipaddress.IPv4Network:
    """Ensure target is an IPv4 RFC 1918 private address or subnet (<= /16)."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR or IP target '{target}': {exc}") from exc

    if not isinstance(net, ipaddress.IPv4Network):
        raise ValueError(
            f"Target '{target}' is not an IPv4 address or subnet. "
            "Use `--ipv6-target` for IPv6 addresses."
        )

    if not any(net.subnet_of(rfc_net) for rfc_net in RFC1918_NETWORKS):
        raise ValueError(
            f"Target '{target}' is not inside an RFC 1918 private range "
            "(10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16). "
            "This tool is intended strictly for your own local/home network."
        )

    if net.prefixlen < 16:
        raise ValueError(
            f"Target '{target}' (/{net.prefixlen}) is broader than /16 ({net.num_addresses} hosts). "
            "Specify a narrower subnet (e.g., /24) to avoid excessive scan times."
        )

    return net


def validate_ipv6_target(target: str) -> ipaddress.IPv6Network:
    """Validate an explicit IPv6 host or small prefix (<= /120) for safe scanning."""
    cleaned = target.split("%", 1)[0].strip()
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv6 target '{target}': {exc}") from exc

    if not isinstance(net, ipaddress.IPv6Network):
        raise ValueError(f"Target '{target}' is not an IPv6 address or prefix.")

    if net.prefixlen < 120:
        raise ValueError(
            f"IPv6 target '{target}' (/{net.prefixlen}) is too broad to scan safely. "
            "Use a /120–/128 target or rely on `--scan-ipv6` neighbor discovery."
        )

    return net


def parse_vlan_specs(spec_str: str) -> List[VlanInterfaceInfo]:
    """
    Parse `--vlans` argument: comma-separated `ID:CIDR[:Name]` entries.
    Example: `10:192.168.10.0/24:Main,20:192.168.20.0/24:IoT`
    """
    vlans: List[VlanInterfaceInfo] = []
    if not spec_str:
        return vlans

    for raw_item in spec_str.split(","):
        item = raw_item.strip()
        if not item:
            continue
        parts = item.split(":", 2)
        if len(parts) < 2:
            raise ValueError(
                f"Invalid --vlans entry '{item}'. Expected format: ID:CIDR or ID:CIDR:Name "
                "(e.g., 20:192.168.20.0/24:IoT)."
            )
        try:
            vid = int(parts[0].strip())
        except ValueError as exc:
            raise ValueError(f"Invalid VLAN ID '{parts[0]}' in --vlans.") from exc
        if not (1 <= vid <= 4094):
            raise ValueError(f"VLAN ID {vid} out of valid 802.1Q range (1–4094).")

        net = validate_private_target(parts[1].strip())
        name = parts[2].strip() if len(parts) == 3 and parts[2].strip() else f"VLAN {vid}"
        vlans.append(
            VlanInterfaceInfo(
                vlan_id=vid,
                interface=f"vlan{vid}",
                subnet=str(net),
                name=name,
                source="user-configured",
            )
        )
    return vlans


def detect_local_vlan_interfaces() -> List[VlanInterfaceInfo]:
    """Inspect local macOS / Linux network interfaces for 802.1Q VLAN configurations."""
    detected: List[VlanInterfaceInfo] = []
    seen: Set[Tuple[int, str]] = set()

    try:
        if sys.platform == "darwin":
            out = subprocess.check_output(["ifconfig"], text=True, stderr=subprocess.DEVNULL)
            current_iface = ""
            iface_blocks: Dict[str, List[str]] = {}
            for line in out.splitlines():
                m_hdr = re.match(r"^([a-zA-Z0-9._-]+):\s+flags=", line)
                if m_hdr:
                    current_iface = m_hdr.group(1)
                    iface_blocks[current_iface] = [line]
                elif current_iface:
                    iface_blocks[current_iface].append(line)

            for iface, lines in iface_blocks.items():
                block = "\n".join(lines)
                m_vlan = re.search(r"vlan:\s*(\d+)\s+parent interface:\s*(\S+)", block)
                if not m_vlan:
                    continue
                vid = int(m_vlan.group(1))
                parent = m_vlan.group(2)
                subnet = ""
                m_inet = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)", block)
                if m_inet:
                    ip_str, raw_mask = m_inet.group(1), m_inet.group(2)
                    mask_str = str(ipaddress.IPv4Address(int(raw_mask, 16))) if raw_mask.startswith("0x") else raw_mask
                    try:
                        subnet = str(ipaddress.IPv4Network(f"{ip_str}/{mask_str}", strict=False))
                    except ValueError:
                        pass
                key = (vid, iface)
                if key not in seen:
                    seen.add(key)
                    detected.append(
                        VlanInterfaceInfo(
                            vlan_id=vid,
                            interface=iface,
                            parent_interface=parent,
                            subnet=subnet,
                            name=f"VLAN {vid} ({iface})",
                            source="os-detected",
                        )
                    )
        else:
            # Linux: `ip -d -o link show type vlan`
            out = subprocess.check_output(
                ["ip", "-d", "-o", "link", "show", "type", "vlan"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            addr_out = subprocess.check_output(
                ["ip", "-o", "-f", "inet", "addr", "show"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            iface_subnets: Dict[str, str] = {}
            for aline in addr_out.splitlines():
                m_a = re.search(r"^\d+:\s+([^\s@]+)(?:@\S+)?\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", aline)
                if m_a:
                    try:
                        iface_subnets[m_a.group(1)] = str(ipaddress.IPv4Network(m_a.group(2), strict=False))
                    except ValueError:
                        pass

            for line in out.splitlines():
                m_iface = re.search(r"^\d+:\s+([^\s@:]+)(?:@([^\s:]+))?:", line)
                m_id = re.search(r"vlan\s+protocol\s+\S+\s+id\s+(\d+)", line)
                if m_iface and m_id:
                    iface = m_iface.group(1)
                    parent = m_iface.group(2) or ""
                    vid = int(m_id.group(1))
                    key = (vid, iface)
                    if key not in seen:
                        seen.add(key)
                        detected.append(
                            VlanInterfaceInfo(
                                vlan_id=vid,
                                interface=iface,
                                parent_interface=parent,
                                subnet=iface_subnets.get(iface, ""),
                                name=f"VLAN {vid} ({iface})",
                                source="os-detected",
                            )
                        )
    except (OSError, subprocess.SubprocessError):
        pass

    return detected


def classify_device(host: HostRecord) -> str:
    """Infer a friendly device category from gateway status, vendor, OS, and ports."""
    if host.is_gateway:
        return "router"
    blob = f"{host.hostname} {host.vendor} {host.os_guess}".lower()
    ports = {s.port for s in host.services}

    if any(k in blob for k in ("synology", "qnap", "truenas", "freenas", "nas", "western digital")):
        return "nas"
    if any(k in blob for k in ("netgear", "asus", "ubiquiti", "unifi", "tp-link", "eero", "linksys", "mikrotik", "router", "gateway")):
        return "router"
    if any(k in blob for k in ("iphone", "ipad", "android", "pixel", "samsung", "oneplus")):
        return "phone"
    if any(k in blob for k in ("espressif", "tuya", "philips", "hue", "sonos", "roku", "ring", "nest", "wyze", "camera", "hikvision", "dahua", "shelly", "printer", "epson", "hp inc", "brother")):
        return "iot"
    if any(k in blob for k in ("apple", "macbook", "windows", "ubuntu", "debian", "linux", "dell", "lenovo", "intel")):
        return "computer"
    if 1883 in ports or 554 in ports or 7547 in ports:
        return "iot"
    if 445 in ports and (5000 in ports or 5001 in ports):
        return "nas"
    return "unknown"


# ---------------------------------------------------------------------------
# IPv6 Neighbor Discovery
# ---------------------------------------------------------------------------

def discover_ipv6_neighbors(interface: Optional[str] = None) -> Dict[str, Tuple[str, str]]:
    """
    Read the local OS IPv6 Neighbor Discovery (NDP) table.
    Returns mapping: { ipv6_addr_with_optional_scope: (mac, scope_type) }.
    `scope_type` is one of: "link-local", "ula", "global".
    """
    neighbors: Dict[str, Tuple[str, str]] = {}

    try:
        if sys.platform == "darwin":
            out = subprocess.check_output(["ndp", "-an"], text=True, stderr=subprocess.DEVNULL)
            for line in out.splitlines():
                parts = line.split()
                if len(parts) < 3 or parts[0].startswith("Neighbor"):
                    continue
                raw_addr, raw_mac = parts[0], parts[1]
                if raw_mac in ("(incomplete)", "Linklayer"):
                    continue
                mac = _normalize_mac(raw_mac)
                base_addr = raw_addr.split("%", 1)[0]
                if interface and "%" in raw_addr and raw_addr.split("%", 1)[1] != interface:
                    continue
                scope = _classify_ipv6_scope(base_addr)
                if scope:
                    neighbors[raw_addr] = (mac, scope)
        else:
            cmd = ["ip", "-6", "neigh", "show"]
            if interface:
                cmd.extend(["dev", interface])
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
            for line in out.splitlines():
                if "FAILED" in line or "INCOMPLETE" in line:
                    continue
                m = re.match(r"^([0-9a-fA-F:]+)\s+dev\s+(\S+)(?:\s+lladdr\s+([0-9a-fA-F:]+))?", line)
                if not m:
                    continue
                base_addr, dev, raw_mac = m.group(1), m.group(2), m.group(3) or ""
                scope = _classify_ipv6_scope(base_addr)
                if not scope:
                    continue
                scoped_addr = f"{base_addr}%{dev}" if scope == "link-local" else base_addr
                neighbors[scoped_addr] = (_normalize_mac(raw_mac), scope)
    except (OSError, subprocess.SubprocessError):
        pass

    return neighbors


def _normalize_mac(raw_mac: str) -> str:
    """Normalize macOS short-hex MACs (e.g. `a:b:c:d:e:f`) to `AA:BB:CC:DD:EE:FF`."""
    if not raw_mac or ":" not in raw_mac:
        return ""
    octets = raw_mac.split(":")
    if len(octets) != 6:
        return ""
    try:
        return ":".join(f"{int(o, 16):02X}" for o in octets)
    except ValueError:
        return ""


def _classify_ipv6_scope(addr_str: str) -> Optional[str]:
    """Return 'link-local', 'ula', or 'global' for unicast IPv6 addresses, else None."""
    try:
        ip_obj = ipaddress.IPv6Address(addr_str.split("%", 1)[0])
    except ValueError:
        return None
    if ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_unspecified:
        return None
    if ip_obj.is_link_local:
        return "link-local"
    if ip_obj in ipaddress.IPv6Network("fc00::/7"):
        return "ula"
    if ip_obj.is_global:
        return "global"
    return None


# ---------------------------------------------------------------------------
# Scanner Integrations (Privilege-Separated)
# ---------------------------------------------------------------------------

def _build_privileged_cmd(base_cmd: List[str], use_sudo: bool) -> List[str]:
    """Prefix only the specific scanner binary with `sudo` when running as non-root."""
    if os.geteuid() == 0 or not use_sudo:
        return base_cmd
    if not shutil.which("sudo"):
        return base_cmd
    return ["sudo", *base_cmd]


def run_arp_scan(interface: Optional[str] = None, use_sudo: bool = True) -> Dict[str, Tuple[str, str]]:
    """
    Additive Layer-2 discovery using `arp-scan`.
    Elevates only `arp-scan` via `sudo` so the Python process remains unprivileged.
    Returns mapping: { ip: (mac, vendor) }.
    """
    arp_bin = shutil.which("arp-scan")
    if not arp_bin:
        print("[!] arp-scan not found in PATH; skipping Layer-2 ARP discovery.")
        return {}

    if interface and not re.fullmatch(r"[a-zA-Z0-9._-]+", interface):
        raise ValueError(f"Invalid network interface name: {interface!r}")

    base_cmd = [arp_bin, "--localnet", "--retry=2"]
    if interface:
        base_cmd.extend(["--interface", interface])

    cmd = _build_privileged_cmd(base_cmd, use_sudo=use_sudo)
    print(f"[*] Running additive Layer-2 discovery: {' '.join(cmd)}")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[!] arp-scan failed: {exc}")
        return {}

    if proc.returncode != 0:
        err = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "unknown error"
        print(f"[!] arp-scan exited with code {proc.returncode}: {err}")
        return {}

    results: Dict[str, Tuple[str, str]] = {}
    line_re = re.compile(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\s+(.*)$")
    for line in proc.stdout.splitlines():
        m = line_re.match(line.strip())
        if m:
            ip, mac, vendor = m.group(1), m.group(2).upper(), m.group(3).strip()
            results[ip] = (mac, vendor)

    print(f"[+] arp-scan discovered {len(results)} Layer-2 hosts.")
    return results


def check_nmap_script_available(nmap_bin: str, script_name: str) -> bool:
    """Check if a specific Nmap NSE script (e.g., vulners) is installed."""
    try:
        proc = subprocess.run(
            [nmap_bin, "--script-help", script_name],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return proc.returncode == 0 and script_name in proc.stdout
    except (OSError, subprocess.SubprocessError):
        return False


def run_nmap_scan(
    target_net: ipaddress.IPv4Network,
    fast: bool = False,
    enable_os: bool = False,
    extra_ips: Optional[List[str]] = None,
    timeout_sec: int = 900,
) -> str:
    """Run Nmap IPv4 scan with service/version detection and safe vulnerability scripts."""
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        raise RuntimeError(
            "nmap is not installed or not in PATH.\n"
            "Install it first (e.g., `brew install nmap` on macOS or `sudo apt install nmap` on Linux),\n"
            "or run with `--demo` to preview the interactive dashboard."
        )

    has_vulners = check_nmap_script_available(nmap_bin, "vulners")
    nse_scripts = ["vulners" if has_vulners else "vuln", "ssl-cert", "http-title", "upnp-info"]

    base_cmd = [nmap_bin, "-sV", "--version-intensity", "5", "-T4", "-oX", "-"]
    base_cmd.extend(["--top-ports", "100" if fast else "1000"])
    if enable_os:
        base_cmd.append("-O")
    base_cmd.extend(["--script", ",".join(nse_scripts), str(target_net)])

    if extra_ips:
        for raw_ip in sorted(set(extra_ips)):
            try:
                ip_obj = ipaddress.IPv4Address(raw_ip)
            except ValueError:
                continue
            if ip_obj in target_net:
                continue
            if any(ip_obj in rfc_net for rfc_net in RFC1918_NETWORKS):
                base_cmd.append(str(ip_obj))

    cmd = _build_privileged_cmd(base_cmd, use_sudo=enable_os)
    print(f"[*] Running Nmap IPv4 scan: {' '.join(cmd)}")
    print("    (This may take 1-5 minutes depending on device count and port range...)")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Nmap timed out after {timeout_sec}s. Try `--fast` or scan a smaller subnet."
        ) from exc

    if proc.returncode != 0:
        raise RuntimeError(f"Nmap failed (code {proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout


def run_nmap_ipv6_scan(
    ipv6_targets: List[str],
    fast: bool = False,
    timeout_sec: int = 600,
) -> str:
    """Run Nmap `-6` service/version & safe vulnerability scan against local IPv6 hosts."""
    nmap_bin = shutil.which("nmap")
    if not nmap_bin or not ipv6_targets:
        return ""

    has_vulners = check_nmap_script_available(nmap_bin, "vulners")
    nse_scripts = ["vulners" if has_vulners else "vuln", "ssl-cert", "http-title"]

    cmd = [
        nmap_bin,
        "-6",
        "-sV",
        "--version-intensity", "5",
        "-T4",
        "--top-ports", "100" if fast else "200",
        "--script", ",".join(nse_scripts),
        "-oX", "-",
        *ipv6_targets,
    ]
    print(f"[*] Running Nmap IPv6 scan against {len(ipv6_targets)} local IPv6 target(s)...")
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[!] Nmap IPv6 scan skipped/timed out: {exc}")
        return ""

    if proc.returncode != 0:
        err = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "unknown error"
        print(f"[!] Nmap IPv6 scan exited with code {proc.returncode}: {err}")
        return ""
    return proc.stdout


def parse_cvss_to_severity(cvss: Optional[float]) -> str:
    if cvss is None:
        return "INFO"
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    return "LOW"


def parse_nmap_xml(
    xml_data: str,
    gateway_ip: Optional[str] = None,
    ip_version: str = "ipv4",
    vlan_id: Optional[int] = None,
    vlan_name: str = "",
) -> List[HostRecord]:
    """Parse Nmap XML output (IPv4 or IPv6) into HostRecord objects."""
    if not xml_data.strip():
        return []
    try:
        root = ET.fromstring(xml_data)
    except ET.ParseError as exc:
        raise RuntimeError(f"Failed to parse Nmap XML output: {exc}") from exc

    hosts: List[HostRecord] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        if status_el is not None and status_el.get("state") != "up":
            continue

        ip = ""
        ipv6_list: List[str] = []
        mac = ""
        vendor = ""
        for addr_el in host_el.findall("address"):
            atype = addr_el.get("addrtype")
            raw_addr = addr_el.get("addr", "")
            if atype == "ipv4":
                try:
                    ipaddress.IPv4Address(raw_addr)
                    ip = raw_addr
                except ValueError:
                    pass
            elif atype == "ipv6":
                try:
                    ipaddress.IPv6Address(raw_addr.split("%", 1)[0])
                    ipv6_list.append(raw_addr)
                except ValueError:
                    pass
            elif atype == "mac":
                mac = raw_addr.upper()
                vendor = addr_el.get("vendor", "")

        primary_ip = ip or (ipv6_list[0] if ipv6_list else "")
        if not primary_ip:
            continue

        hostname = ""
        hn_el = host_el.find("hostnames/hostname")
        if hn_el is not None:
            hostname = hn_el.get("name", "")

        os_guess = ""
        osmatch = host_el.find("os/osmatch")
        if osmatch is not None:
            os_guess = osmatch.get("name", "")

        record = HostRecord(
            ip=primary_ip,
            hostname=hostname,
            mac=mac,
            vendor=vendor,
            os_guess=os_guess,
            is_gateway=(primary_ip == gateway_ip),
            ipv6_addresses=ipv6_list,
            vlan_id=vlan_id,
            vlan_name=vlan_name,
        )

        for port_el in host_el.findall("ports/port"):
            state_el = port_el.find("state")
            state = state_el.get("state", "") if state_el is not None else ""
            if state != "open":
                continue

            port_num = int(port_el.get("portid", "0"))
            proto = port_el.get("protocol", "tcp")
            svc_el = port_el.find("service")

            svc = ServiceInfo(
                port=port_num,
                protocol=proto,
                state=state,
                name=svc_el.get("name", "unknown") if svc_el is not None else "unknown",
                product=svc_el.get("product", "") if svc_el is not None else "",
                version=svc_el.get("version", "") if svc_el is not None else "",
                extrainfo=svc_el.get("extrainfo", "") if svc_el is not None else "",
                cpes=[c.text for c in (svc_el.findall("cpe") if svc_el is not None else []) if c.text],
                ip_version=ip_version,
            )
            record.services.append(svc)

            for script_el in port_el.findall("script"):
                sid = script_el.get("id", "")
                output = script_el.get("output", "")
                _extract_nse_findings(record, sid, output, port_num, ip_version=ip_version)

        for script_el in host_el.findall("hostscript/script"):
            sid = script_el.get("id", "")
            output = script_el.get("output", "")
            _extract_nse_findings(record, sid, output, None, ip_version=ip_version)

        hosts.append(record)

    return hosts


def _extract_nse_findings(
    host: HostRecord,
    script_id: str,
    output: str,
    port: Optional[int],
    ip_version: str = "ipv4",
) -> None:
    """Convert Nmap NSE vulnerability/cert script output into structured Finding objects."""
    if not output:
        return

    # 1. `vulners` NSE output format (tab- or space-separated): CVE-YYYY-NNNN  <cvss>  https://...
    if script_id == "vulners":
        seen_cves: Set[str] = set()
        for line in output.splitlines():
            m = re.search(r"\b(CVE-\d{4}-\d{4,7})\b\s+(\d+(?:\.\d+)?)\b", line)
            if not m:
                continue
            cve_id, score_str = m.group(1), m.group(2)
            if cve_id in seen_cves:
                continue
            try:
                cvss = float(score_str)
            except ValueError:
                continue
            if not (0.0 <= cvss <= 10.0) or cvss < 4.0:
                continue
            seen_cves.add(cve_id)
            host.findings.append(
                Finding(
                    source="nmap-vulners",
                    severity=parse_cvss_to_severity(cvss),
                    title=f"{cve_id} (CVSS {cvss:.1f})",
                    description=f"Service on port {port} ({ip_version.upper()}) matched known vulnerability {cve_id} via Nmap vulners.",
                    remediation="Update the affected firmware or software package to a patched release.",
                    port=port,
                    cve_id=cve_id,
                    cvss=cvss,
                    ip_version=ip_version,
                )
            )
        return

    # 2. `ssl-cert` expiration check
    if script_id == "ssl-cert":
        m = re.search(r"Not valid after:\s+(\d{4}-\d{2}-\d{2})", output)
        if m:
            try:
                expiry = dt.date.fromisoformat(m.group(1))
                if expiry < dt.date.today():
                    host.findings.append(
                        Finding(
                            source="nmap-nse",
                            severity="MEDIUM",
                            title="Expired TLS/SSL Certificate",
                            description=f"Certificate on port {port} ({ip_version.upper()}) expired on {expiry.isoformat()}.",
                            remediation="Renew or regenerate the TLS certificate on this device.",
                            port=port,
                            ip_version=ip_version,
                        )
                    )
            except ValueError:
                pass
        return

    # 3. General `vuln` category scripts (look for VULNERABLE state)
    if "VULNERABLE" in output.upper() and "NOT VULNERABLE" not in output.upper():
        cve_match = re.search(r"\b(CVE-\d{4}-\d{4,7})\b", output)
        cve_id = cve_match.group(1) if cve_match else None
        summary_lines = [ln.strip() for ln in output.splitlines() if ln.strip()][:4]
        host.findings.append(
            Finding(
                source="nmap-vuln",
                severity="HIGH",
                title=f"NSE {script_id}" + (f" ({cve_id})" if cve_id else ""),
                description=" ".join(summary_lines)[:320],
                remediation="Apply vendor firmware/OS updates or disable the vulnerable service.",
                port=port,
                cve_id=cve_id,
                ip_version=ip_version,
            )
        )


def merge_ipv6_into_hosts(
    hosts: List[HostRecord],
    ipv6_hosts: List[HostRecord],
    ndp_map: Dict[str, Tuple[str, str]],
) -> None:
    """
    Correlate discovered IPv6 addresses & services onto existing IPv4 hosts by MAC address,
    or append IPv6-only hosts when no matching IPv4 host exists.
    """
    mac_to_host: Dict[str, HostRecord] = {h.mac: h for h in hosts if h.mac}
    ip_to_host: Dict[str, HostRecord] = {h.ip: h for h in hosts}

    # First, attach NDP-discovered IPv6 addresses to matching MACs
    for addr, (mac, _scope) in ndp_map.items():
        if mac and mac in mac_to_host:
            target = mac_to_host[mac]
            if addr not in target.ipv6_addresses:
                target.ipv6_addresses.append(addr)

    # Next, merge Nmap -6 scanned hosts (services + findings)
    for v6_host in ipv6_hosts:
        matched: Optional[HostRecord] = None
        if v6_host.mac and v6_host.mac in mac_to_host:
            matched = mac_to_host[v6_host.mac]
        else:
            # Try NDP MAC lookup for this IPv6 address
            for addr in v6_host.ipv6_addresses or [v6_host.ip]:
                ndp_entry = ndp_map.get(addr)
                if ndp_entry and ndp_entry[0] in mac_to_host:
                    matched = mac_to_host[ndp_entry[0]]
                    break

        if matched:
            for addr in v6_host.ipv6_addresses or [v6_host.ip]:
                if addr not in matched.ipv6_addresses:
                    matched.ipv6_addresses.append(addr)
            if not matched.hostname and v6_host.hostname:
                matched.hostname = v6_host.hostname
            matched.services.extend(v6_host.services)
            matched.findings.extend(v6_host.findings)
        elif v6_host.ip not in ip_to_host:
            hosts.append(v6_host)
            ip_to_host[v6_host.ip] = v6_host
            if v6_host.mac:
                mac_to_host[v6_host.mac] = v6_host


# ---------------------------------------------------------------------------
# Hygiene, IPv6 & VLAN Segmentation Audits
# ---------------------------------------------------------------------------

def apply_hygiene_checks(hosts: List[HostRecord]) -> None:
    """Evaluate open IPv4 and IPv6 ports against home-network security hygiene rules."""
    for host in hosts:
        seen_port_proto: Set[Tuple[int, str]] = set()
        for svc in host.services:
            if svc.port in RISKY_PORTS:
                key = (svc.port, svc.ip_version)
                if key in seen_port_proto:
                    continue
                seen_port_proto.add(key)
                sev, title, remediation = RISKY_PORTS[svc.port]
                svc_label = f"{svc.product} {svc.version}".strip() or svc.name
                proto_tag = f" ({svc.ip_version.upper()})" if svc.ip_version == "ipv6" else ""
                host.findings.append(
                    Finding(
                        source="hygiene",
                        severity=sev,
                        title=f"{title}{proto_tag}",
                        description=f"Port {svc.port}/{svc.protocol} ({svc_label}) is open on {svc.ip_version.upper()}.",
                        remediation=remediation,
                        port=svc.port,
                        ip_version=svc.ip_version,
                    )
                )


def apply_ipv6_hygiene_checks(hosts: List[HostRecord]) -> None:
    """Check for IPv6-specific issues: Global Unicast exposure (no NAT) and IPv4/IPv6 firewall asymmetry."""
    for host in hosts:
        if not host.ipv6_addresses:
            continue

        global_v6 = [a for a in host.ipv6_addresses if _classify_ipv6_scope(a) == "global"]
        v4_ports = {s.port for s in host.services if s.ip_version == "ipv4"}
        v6_ports = {s.port for s in host.services if s.ip_version == "ipv6"}

        # 1. Global Unicast Address (GUA) with open sensitive ports
        if global_v6 and v6_ports:
            risky_v6 = sorted(v6_ports & SENSITIVE_LATERAL_PORTS)
            if risky_v6:
                ports_str = ", ".join(str(p) for p in risky_v6[:6])
                host.findings.append(
                    Finding(
                        source="ipv6-hygiene",
                        severity="HIGH",
                        title="Sensitive Services Listening on Global IPv6 Address",
                        description=(
                            f"Host has Global Unicast IPv6 ({global_v6[0]}) with open TCP port(s) {ports_str}. "
                            "Unlike IPv4, IPv6 does not use NAT—relying solely on your router's IPv6 firewall."
                        ),
                        remediation=(
                            "Verify your router's inbound IPv6 stateful firewall drops unsolicited WAN traffic, "
                            "and bind LAN-only services to ULA/link-local addresses or firewall them on the host."
                        ),
                        port=risky_v6[0],
                        ip_version="ipv6",
                    )
                )

        # 2. IPv4 / IPv6 firewall asymmetry (port open on IPv6 but filtered/closed on IPv4)
        if v4_ports and v6_ports:
            v6_only_ports = sorted(v6_ports - v4_ports)
            if v6_only_ports:
                ports_str = ", ".join(str(p) for p in v6_only_ports[:6])
                host.findings.append(
                    Finding(
                        source="ipv6-hygiene",
                        severity="MEDIUM",
                        title="IPv4/IPv6 Firewall Asymmetry Detected",
                        description=(
                            f"TCP port(s) {ports_str} responded as open over IPv6 but were not open over IPv4. "
                            "Host firewall rules may only be filtering IPv4 traffic."
                        ),
                        remediation="Mirror your host firewall (ip6tables/nftables/pf/Windows Firewall) rules across both IPv4 and IPv6.",
                        port=v6_only_ports[0],
                        ip_version="ipv6",
                    )
                )


def apply_vlan_segmentation_checks(
    hosts: List[HostRecord],
    vlan_infos: List[VlanInterfaceInfo],
    expected_vlan_ids: Optional[List[int]] = None,
    primary_vlan_id: Optional[int] = None,
) -> List[Dict[str, str]]:
    """
    Analyze VLAN configuration & network segmentation posture.
    Adds host-level findings when warranted and returns network-level segmentation notes.
    """
    notes: List[Dict[str, str]] = []
    present_vlan_ids = {v.vlan_id for v in vlan_infos}
    iot_hosts = [h for h in hosts if h.device_type == "iot"]
    trusted_hosts = [h for h in hosts if h.device_type in ("computer", "nas", "phone")]

    # 1. Check expected VLAN IDs if provided
    if expected_vlan_ids:
        missing = [vid for vid in expected_vlan_ids if vid not in present_vlan_ids]
        if missing:
            notes.append({
                "severity": "MEDIUM",
                "title": "Expected VLAN(s) Not Detected",
                "detail": f"Expected VLAN ID(s) {', '.join(str(v) for v in missing)} were not found in OS interfaces or --vlans config.",
                "remediation": "Verify 802.1Q trunking/tagging on your switch/router or pass `--vlans ID:CIDR:Name` to include them in scans.",
            })

    # 2. Flat network check: IoT devices sharing the same subnet/VLAN as computers/NAS
    if iot_hosts and trusted_hosts:
        iot_vlans = {h.vlan_id for h in iot_hosts}
        trusted_vlans = {h.vlan_id for h in trusted_hosts}
        shared_vlans = iot_vlans & trusted_vlans
        if shared_vlans:
            vlan_label = (
                "untagged flat LAN (no VLANs detected)"
                if shared_vlans == {None}
                else f"shared VLAN(s) {', '.join(str(v) for v in shared_vlans if v is not None)}"
            )
            notes.append({
                "severity": "MEDIUM",
                "title": "IoT Devices Share Network Segment with Personal Devices",
                "detail": (
                    f"{len(iot_hosts)} IoT device(s) and {len(trusted_hosts)} personal/NAS device(s) "
                    f"coexist on the same {vlan_label}."
                ),
                "remediation": (
                    "Create a dedicated IoT/Guest VLAN (e.g., VLAN 20) on your router/AP and block "
                    "new connections from IoT devices to your main LAN."
                ),
            })

    # 3. Cross-VLAN reachability check when multiple VLANs were scanned
    if len(present_vlan_ids) > 1:
        for host in hosts:
            if host.vlan_id is not None and primary_vlan_id is not None and host.vlan_id != primary_vlan_id:
                open_sensitive = sorted({s.port for s in host.services} & SENSITIVE_LATERAL_PORTS)
                if open_sensitive and host.device_type == "iot":
                    host.findings.append(
                        Finding(
                            source="vlan-audit",
                            severity="MEDIUM",
                            title=f"Cross-VLAN Reachability to IoT Device (VLAN {host.vlan_id})",
                            description=(
                                f"Scanner reached sensitive port(s) {', '.join(str(p) for p in open_sensitive[:5])} "
                                f"on VLAN {host.vlan_id} ({host.vlan_name}). Confirm inter-VLAN firewall policy is intentional."
                            ),
                            remediation="Ensure inter-VLAN firewall rules only allow established/related return traffic from IoT to trusted VLANs.",
                            port=open_sensitive[0],
                            ip_version="network",
                        )
                    )

    if not notes:
        if vlan_infos:
            notes.append({
                "severity": "CLEAN",
                "title": f"{len(vlan_infos)} VLAN(s) Configured & Segmented",
                "detail": "VLAN configuration detected with no flat-network IoT overlap flagged.",
                "remediation": "Periodically review inter-VLAN firewall rules and guest/IoT isolation policies.",
            })
        else:
            notes.append({
                "severity": "INFO",
                "title": "No 802.1Q VLAN Interfaces Detected Locally",
                "detail": (
                    "This host does not expose local 802.1Q tagged interfaces (typical for untagged access ports or Wi-Fi). "
                    "Pass `--vlans ID:CIDR:Name` to audit additional router-managed VLAN subnets."
                ),
                "remediation": "If your router supports VLANs, consider separating IoT/smart-home devices from laptops and NAS.",
            })

    return notes


# ---------------------------------------------------------------------------
# Passive NVD Enrichment & Nuclei Web Checks
# ---------------------------------------------------------------------------

def enrich_with_nvd_api(hosts: List[HostRecord], max_cpes: int = 12) -> None:
    """Passive enrichment: query NIST NVD 2.0 API for CPEs discovered by Nmap `-sV`."""
    seen_cpes: Dict[str, List[Tuple[str, Optional[float], str]]] = {}
    queried = 0

    for host in hosts:
        existing_cves = {f.cve_id for f in host.findings if f.cve_id}
        for svc in host.services:
            for cpe in svc.cpes:
                cpe23 = _nmap_cpe_to_23(cpe)
                if not cpe23:
                    continue

                if cpe23 not in seen_cpes:
                    if queried >= max_cpes:
                        continue
                    queried += 1
                    seen_cpes[cpe23] = _query_nvd_cpe(cpe23)
                    time.sleep(1.5)

                for cve_id, cvss, desc in seen_cpes[cpe23]:
                    if cve_id in existing_cves:
                        continue
                    existing_cves.add(cve_id)
                    score_label = f" (CVSS {cvss:.1f})" if cvss is not None else ""
                    host.findings.append(
                        Finding(
                            source="nvd-api",
                            severity=parse_cvss_to_severity(cvss),
                            title=f"{cve_id}{score_label}",
                            description=desc[:260],
                            remediation="Update the service or device firmware to a version that patches this CVE.",
                            port=svc.port,
                            cve_id=cve_id,
                            cvss=cvss,
                            ip_version=svc.ip_version,
                        )
                    )


def _escape_cpe23_component(val: str) -> str:
    """Escape unquoted punctuation in a CPE 2.2 component for CPE 2.3 formatted strings."""
    if not val or val in ("*", "-"):
        return "*"
    decoded = urllib.parse.unquote(val)
    return re.sub(r"([^a-zA-Z0-9._-])", r"\\\1", decoded)


def _nmap_cpe_to_23(cpe: str) -> Optional[str]:
    """Convert Nmap CPE 2.2 (cpe:/a:vendor:product:ver[:upd[:ed[:lang]]]) to CPE 2.3."""
    if cpe.startswith("cpe:2.3:"):
        return cpe
    if not cpe.startswith("cpe:/"):
        return None
    parts = cpe[5:].split(":")
    if len(parts) < 4 or not parts[3] or parts[3] in ("*", "-"):
        return None

    part = parts[0] if parts[0] in ("a", "h", "o") else "a"
    padded = (parts[1:7] + ["*"] * 6)[:6]
    escaped = [_escape_cpe23_component(p) for p in padded]
    return f"cpe:2.3:{part}:{':'.join(escaped)}:*:*:*:*"


def _query_nvd_cpe(cpe23: str) -> List[Tuple[str, Optional[float], str]]:
    """Query NVD 2.0 API for up to 5 recent/notable CVEs matching a CPE 2.3 string."""
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(
        {"cpeName": cpe23, "resultsPerPage": 5}
    )
    req = urllib.request.Request(url, headers={"User-Agent": "HomeNetInventoryVisualizer/3.0"})
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"[!] NVD lookup skipped for {cpe23}: {exc}")
        return []

    matches: List[Tuple[str, Optional[float], str]] = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        descs = cve.get("descriptions", [])
        desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
        metrics = cve.get("metrics", {})
        cvss: Optional[float] = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                raw_score = metrics[key][0].get("cvssData", {}).get("baseScore")
                if raw_score is not None:
                    cvss = float(raw_score)
                    break
        if cve_id and (cvss is None or cvss >= 4.0):
            matches.append((cve_id, cvss, desc))
    return matches


def _extract_host_port_from_url(raw_url: str) -> Tuple[Optional[str], Optional[int]]:
    """Parse an exact hostname/IP and port from a Nuclei matched URL or host:port string."""
    candidate = raw_url.strip()
    if not candidate:
        return None, None
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    parsed = urllib.parse.urlsplit(candidate)
    host = parsed.hostname
    port = parsed.port
    if port is None and parsed.scheme in ("http", "https"):
        port = 443 if parsed.scheme == "https" else 80
    return host, port


def run_nuclei_scan(hosts: List[HostRecord]) -> None:
    """Additive web/IoT check using `nuclei` on discovered HTTP/HTTPS ports."""
    nuclei_bin = shutil.which("nuclei")
    if not nuclei_bin:
        print("[!] nuclei not found in PATH; skipping web/IoT template checks.")
        return

    targets: List[Tuple[str, HostRecord, int]] = []
    for host in hosts:
        # Format IPv6 literals with brackets for URLs
        host_literal = f"[{host.ip.split('%', 1)[0]}]" if ":" in host.ip else host.ip
        for svc in host.services:
            if svc.name in ("http", "https", "http-proxy", "ssl/http") or svc.port in (80, 443, 8080, 8443, 5000, 5001):
                scheme = "https" if ("https" in svc.name or "ssl" in svc.name or svc.port in (443, 8443, 5001)) else "http"
                targets.append((f"{scheme}://{host_literal}:{svc.port}", host, svc.port))

    if not targets:
        print("[*] No HTTP/HTTPS services found for Nuclei checks.")
        return

    ip_port_map: Dict[Tuple[str, int], HostRecord] = {(h.ip.split("%", 1)[0], p): h for _, h, p in targets}
    ip_map: Dict[str, HostRecord] = {h.ip.split("%", 1)[0]: h for _, h, _ in targets}

    print(f"[*] Running additive Nuclei checks against {len(targets)} web endpoints...")
    cmd = [
        nuclei_bin,
        "-jsonl",
        "-silent",
        "-severity", "medium,high,critical",
        "-tags", "cve,misconfig,exposure,panel",
        "-exclude-tags", "dos,fuzz,intrusive,bruteforce",
    ]
    try:
        proc = subprocess.run(
            cmd,
            input="\n".join(u for u, _, _ in targets) + "\n",
            capture_output=True,
            text=True,
            timeout=180,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[!] Nuclei scan skipped: {exc}")
        return

    added = 0
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        matched_at = item.get("matched-at", "") or item.get("host", "")
        matched_ip, matched_port = _extract_host_port_from_url(matched_at)
        if not matched_ip:
            continue

        host = ip_port_map.get((matched_ip, matched_port)) if matched_port is not None else None
        if host is None:
            host = ip_map.get(matched_ip)
        if host is None:
            continue

        info = item.get("info", {})
        sev = info.get("severity", "medium").upper()
        if sev not in SEVERITY_ORDER:
            sev = "MEDIUM"
        name = info.get("name", item.get("template-id", "Nuclei Finding"))
        desc = info.get("description", f"Detected at {matched_at}")
        remediation = info.get("remediation", "Review the exposed web interface and update firmware or harden configuration.")

        host.findings.append(
            Finding(
                source="nuclei",
                severity=sev,
                title=name,
                description=desc[:280],
                remediation=remediation[:240],
                port=matched_port,
                ip_version="ipv6" if ":" in matched_ip else "ipv4",
            )
        )
        added += 1

    print(f"[+] Nuclei added {added} web/IoT findings.")


# ---------------------------------------------------------------------------
# Demo Dataset (with IPv4, IPv6, and VLAN examples)
# ---------------------------------------------------------------------------

def build_demo_dataset() -> Tuple[str, List[HostRecord], List[VlanInterfaceInfo], List[Dict[str, str]]]:
    """Create a realistic sample home network dataset showcasing IPv4, IPv6, and VLAN auditing."""
    subnet = "192.168.10.0/24"
    vlans = [
        VlanInterfaceInfo(10, "vlan10", "en0", "192.168.10.0/24", "Main LAN", "os-detected"),
        VlanInterfaceInfo(20, "vlan20", "en0", "192.168.20.0/24", "IoT VLAN", "user-configured"),
    ]
    hosts = [
        HostRecord(
            ip="192.168.10.1",
            hostname="router.home.local",
            mac="A4:2B:8C:11:22:33",
            vendor="ASUStek Computer",
            os_guess="Linux 5.4 (Router Firmware)",
            device_type="router",
            is_gateway=True,
            ipv6_addresses=["fe80::a62b:8cff:fe11:2233", "2001:db8:home::1"],
            vlan_id=10,
            vlan_name="Main LAN",
            services=[
                ServiceInfo(53, "tcp", "open", "domain", "dnsmasq", "2.85"),
                ServiceInfo(80, "tcp", "open", "http", "ASUSWRT Admin"),
                ServiceInfo(443, "tcp", "open", "https", "ASUSWRT Admin"),
                ServiceInfo(1900, "tcp", "open", "upnp", "MiniUPnPd", "2.1"),
            ],
            findings=[
                Finding("hygiene", "MEDIUM", "UPnP / SSDP Service Exposed",
                        "Port 1900/tcp (MiniUPnPd 2.1) is open on IPv4.",
                        "Disable UPnP on your router if not needed to prevent automatic port-forwarding abuse.", port=1900),
                Finding("hygiene", "LOW", "Unencrypted HTTP Interface",
                        "Port 80/tcp (ASUSWRT Admin) is open on IPv4.",
                        "Enforce HTTPS-only admin access in router settings.", port=80),
            ],
        ),
        HostRecord(
            ip="192.168.10.12",
            hostname="synology-nas.local",
            mac="00:11:32:44:55:66",
            vendor="Synology Incorporated",
            os_guess="Synology DSM 7.2",
            device_type="nas",
            ipv6_addresses=["fe80::211:32ff:fe44:5566", "2001:db8:home::12"],
            vlan_id=10,
            vlan_name="Main LAN",
            services=[
                ServiceInfo(22, "tcp", "open", "ssh", "OpenSSH", "8.2p1"),
                ServiceInfo(445, "tcp", "open", "microsoft-ds", "Samba", "4.15.9"),
                ServiceInfo(5001, "tcp", "open", "https", "Synology DSM"),
                ServiceInfo(445, "tcp", "open", "microsoft-ds", "Samba", "4.15.9", ip_version="ipv6"),
            ],
            findings=[
                Finding("ipv6-hygiene", "HIGH", "Sensitive Services Listening on Global IPv6 Address",
                        "Host has Global Unicast IPv6 (2001:db8:home::12) with open TCP port(s) 445. Unlike IPv4, IPv6 does not use NAT.",
                        "Verify your router's inbound IPv6 stateful firewall drops unsolicited WAN traffic and restrict Samba to LAN interfaces.",
                        port=445, ip_version="ipv6"),
                Finding("hygiene", "HIGH", "SMB File Sharing Exposed",
                        "Port 445/tcp (Samba 4.15.9) is open on IPv4.",
                        "Disable SMBv1, require strong accounts, and keep DSM updated.", port=445),
                Finding("nmap-nse", "MEDIUM", "Expired TLS/SSL Certificate",
                        "Certificate on port 5001 expired 2026-08-14.",
                        "Renew the Let's Encrypt or self-signed certificate in DSM Control Panel.", port=5001),
            ],
        ),
        HostRecord(
            ip="192.168.20.24",
            hostname="garage-cam-01",
            mac="C0:56:E3:99:88:77",
            vendor="Hangzhou Hikvision Digital",
            os_guess="Embedded Linux",
            device_type="iot",
            ipv6_addresses=["fe80::c256:e3ff:fe99:8877"],
            vlan_id=20,
            vlan_name="IoT VLAN",
            services=[
                ServiceInfo(23, "tcp", "open", "telnet", "BusyBox telnetd"),
                ServiceInfo(80, "tcp", "open", "http", "IP Camera Web UI"),
                ServiceInfo(554, "tcp", "open", "rtsp", "Hikvision RTSP"),
            ],
            findings=[
                Finding("hygiene", "CRITICAL", "Telnet Service Exposed",
                        "Port 23/tcp (BusyBox telnetd) is open on IPv4.",
                        "Disable Telnet immediately, update camera firmware, and restrict IoT VLAN firewall rules.", port=23),
                Finding("nmap-vulners", "CRITICAL", "CVE-2021-36260 (CVSS 9.8)",
                        "Command injection vulnerability in legacy IP camera web server.",
                        "Upgrade camera firmware immediately or replace unsupported hardware.", port=80, cve_id="CVE-2021-36260", cvss=9.8),
                Finding("vlan-audit", "MEDIUM", "Cross-VLAN Reachability to IoT Device (VLAN 20)",
                        "Scanner reached sensitive port(s) 23, 80 on VLAN 20 (IoT VLAN). Confirm inter-VLAN firewall policy is intentional.",
                        "Ensure inter-VLAN firewall rules only allow established/related return traffic from IoT to trusted VLANs.",
                        port=23, ip_version="network"),
            ],
        ),
        HostRecord(
            ip="192.168.10.35",
            hostname="macbook-pro.local",
            mac="F0:18:98:AA:BB:CC",
            vendor="Apple, Inc.",
            os_guess="macOS 15",
            device_type="computer",
            ipv6_addresses=["fe80::f218:98ff:feaa:bbcc", "fd00:home::35"],
            vlan_id=10,
            vlan_name="Main LAN",
            services=[],
            findings=[],
        ),
        HostRecord(
            ip="192.168.10.48",
            hostname="media-server.local",
            mac="DC:A6:32:12:34:56",
            vendor="Raspberry Pi Trading",
            os_guess="Debian Linux 12",
            device_type="computer",
            ipv6_addresses=["fe80::dea6:32ff:fe12:3456", "2001:db8:home::48"],
            vlan_id=10,
            vlan_name="Main LAN",
            services=[
                ServiceInfo(22, "tcp", "open", "ssh", "OpenSSH", "9.2p1"),
                ServiceInfo(1883, "tcp", "open", "mqtt", "Mosquitto", "2.0.11"),
                ServiceInfo(8080, "tcp", "open", "http", "Home Assistant / Dashboard"),
                ServiceInfo(8080, "tcp", "open", "http", "Home Assistant / Dashboard", ip_version="ipv6"),
                ServiceInfo(9090, "tcp", "open", "http", "Prometheus Metrics", ip_version="ipv6"),
            ],
            findings=[
                Finding("ipv6-hygiene", "MEDIUM", "IPv4/IPv6 Firewall Asymmetry Detected",
                        "TCP port(s) 9090 responded as open over IPv6 but were not open over IPv4.",
                        "Mirror your host firewall (nftables/ufw) rules across both IPv4 and IPv6.",
                        port=9090, ip_version="ipv6"),
                Finding("hygiene", "MEDIUM", "Unencrypted MQTT Broker Exposed",
                        "Port 1883/tcp (Mosquitto 2.0.11) is open on IPv4.",
                        "Require username/password authentication and enable TLS on port 8883.", port=1883),
                Finding("hygiene", "LOW", "Alternate HTTP / Admin Web Interface",
                        "Port 8080/tcp is open on IPv4.",
                        "Confirm authentication is enabled and software is up to date.", port=8080),
            ],
        ),
        HostRecord(
            ip="192.168.20.60",
            hostname="livingroom-tv.local",
            mac="3C:A0:67:77:66:55",
            vendor="LG Electronics",
            os_guess="webOS",
            device_type="iot",
            ipv6_addresses=["fe80::3ea0:67ff:fe77:6655"],
            vlan_id=20,
            vlan_name="IoT VLAN",
            services=[ServiceInfo(3000, "tcp", "open", "http", "webOS Connect")],
            findings=[],
        ),
    ]
    segmentation_notes = [
        {
            "severity": "CLEAN",
            "title": "2 VLAN(s) Configured & Segmented",
            "detail": "Main LAN (VLAN 10) and IoT VLAN (VLAN 20) separate personal devices from smart-home hardware.",
            "remediation": "Verify firewall rules block IoT VLAN from initiating connections into VLAN 10.",
        }
    ]
    return subnet, hosts, vlans, segmentation_notes


# ---------------------------------------------------------------------------
# Report Export (Separated from Dashboard Assets)
# ---------------------------------------------------------------------------

def _safe_severity(sev: str) -> str:
    upper = str(sev or "").upper()
    return upper if upper in SEVERITY_ORDER else "INFO"


def build_report_payload(
    subnet: str,
    hosts: List[HostRecord],
    scan_meta: Dict[str, Any],
    vlans: List[VlanInterfaceInfo],
    segmentation_notes: List[Dict[str, str]],
) -> Dict[str, Any]:
    """Assemble the canonical JSON report payload consumed by the standalone dashboard."""
    sorted_hosts = sorted(
        hosts,
        key=lambda h: (SEVERITY_ORDER.get(h.max_severity, -1), h.risk_score, h.ip),
        reverse=True,
    )

    return {
        "schema_version": "3.0",
        "subnet": subnet,
        "generated_at": scan_meta.get("generated_at", dt.datetime.now().isoformat(timespec="seconds")),
        "tools_used": scan_meta.get("tools_used", ["nmap"]),
        "demo": scan_meta.get("demo", False),
        "ipv6_enabled": scan_meta.get("ipv6_enabled", False),
        "vlan_config": {
            "enabled": scan_meta.get("vlan_enabled", False),
            "vlans": [dataclasses.asdict(v) for v in vlans],
            "segmentation_notes": segmentation_notes,
        },
        "hosts": [
            {
                "ip": h.ip,
                "hostname": h.hostname or h.ip,
                "mac": h.mac,
                "vendor": h.vendor or "Unknown Vendor",
                "os_guess": h.os_guess or "Unknown OS",
                "device_type": h.device_type,
                "is_gateway": h.is_gateway,
                "ipv6_addresses": h.ipv6_addresses,
                "vlan_id": h.vlan_id,
                "vlan_name": h.vlan_name,
                "max_severity": _safe_severity(h.max_severity),
                "risk_score": h.risk_score,
                "services": [dataclasses.asdict(s) for s in h.services],
                "findings": [
                    {
                        **dataclasses.asdict(f),
                        "severity": _safe_severity(f.severity),
                    }
                    for f in sorted(h.findings, key=lambda x: SEVERITY_ORDER.get(x.severity, 0), reverse=True)
                ],
            }
            for h in sorted_hosts
        ],
    }


def write_dashboard_outputs(
    payload: Dict[str, Any],
    output_dir: Path,
    json_out: Optional[Path] = None,
) -> Tuple[Path, Path, Path]:
    """
    Write `network_inventory.json` and `report_data.js` into `output_dir`, copying the
    separated `dashboard.html`, `dashboard.css`, and `dashboard.js` assets if `output_dir`
    differs from the script directory.
    """
    script_dir = Path(__file__).resolve().parent
    output_dir = output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    asset_names = ("dashboard.html", "dashboard.css", "dashboard.js")
    if output_dir != script_dir:
        for name in asset_names:
            src = script_dir / name
            if src.exists():
                shutil.copy2(src, output_dir / name)

    json_path = json_out.resolve() if json_out else (output_dir / "network_inventory.json")
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_text = json.dumps(payload, indent=2)
    json_path.write_text(json_text, encoding="utf-8")

    # Write `report_data.js` so `dashboard.html` works directly over `file://` without CORS issues
    data_js_path = output_dir / "report_data.js"
    safe_json = json.dumps(payload).replace("</", "<\\/").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    data_js_path.write_text(
        f"// Auto-generated by home_network_scanner.py (v3)\nwindow.NETWORK_REPORT = {safe_json};\n",
        encoding="utf-8",
    )

    dashboard_path = output_dir / "dashboard.html"
    return dashboard_path, data_js_path, json_path


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan your home network (IPv4 + optional IPv6 & VLAN auditing) and populate the standalone dashboard."
    )
    parser.add_argument(
        "--target",
        help="Private IPv4 RFC 1918 CIDR subnet to scan (e.g., 192.168.1.0/24). Auto-detected if omitted.",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Scan only the top 100 TCP ports per host (faster, less thorough).",
    )
    parser.add_argument(
        "--scan-ipv6",
        action="store_true",
        help="Discover local IPv6 neighbors (NDP) and scan them with Nmap `-6` for services & IPv6 issues.",
    )
    parser.add_argument(
        "--ipv6-target",
        help="Explicit IPv6 host or small prefix (<= /120) to scan in addition to NDP neighbors.",
    )
    parser.add_argument(
        "--detect-vlans",
        action="store_true",
        help="Inspect local OS 802.1Q VLAN interfaces and evaluate network segmentation posture.",
    )
    parser.add_argument(
        "--vlans",
        help="Comma-separated VLAN specs to scan/tag: ID:CIDR[:Name] (e.g., 10:192.168.10.0/24:Main,20:192.168.20.0/24:IoT).",
    )
    parser.add_argument(
        "--expected-vlans",
        help="Comma-separated VLAN IDs expected to be present (e.g., 10,20).",
    )
    parser.add_argument(
        "--with-arp",
        action="store_true",
        help="Use arp-scan for additive Layer-2 host/MAC discovery (invokes `sudo arp-scan`).",
    )
    parser.add_argument(
        "--interface",
        help="Network interface for arp-scan and IPv6 link-local neighbor discovery (e.g., en0, eth0).",
    )
    parser.add_argument(
        "--with-nuclei",
        action="store_true",
        help="Run safe Nuclei CVE/misconfig templates against discovered HTTP/HTTPS endpoints.",
    )
    parser.add_argument(
        "--nvd-lookup",
        action="store_true",
        help="Query NIST NVD 2.0 API for CPEs detected by Nmap -sV (passive enrichment).",
    )
    parser.add_argument(
        "--os-detect",
        action="store_true",
        help="Enable Nmap OS fingerprinting (-O; invokes `sudo nmap`).",
    )
    parser.add_argument(
        "--nmap-timeout",
        type=int,
        default=900,
        help="Maximum seconds allowed per Nmap execution (default: 900).",
    )
    parser.add_argument(
        "--output-dir",
        default=str(Path(__file__).resolve().parent),
        help="Directory to write `report_data.js`, `network_inventory.json`, and dashboard assets.",
    )
    parser.add_argument(
        "--json-out",
        help="Optional custom output path for the JSON inventory file.",
    )
    parser.add_argument(
        "--open",
        dest="open_browser",
        action="store_true",
        help="Automatically open `dashboard.html` in your default browser.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Generate sample IPv4/IPv6/VLAN report data without running a live scan.",
    )
    args = parser.parse_args()

    if os.geteuid() == 0 and not args.demo:
        print(
            "[!] Warning: Running the entire Python script as root is unnecessary and discouraged.\n"
            "    Run as your standard user instead; `--with-arp` and `--os-detect` will elevate only those commands."
        )

    tools_used: List[str] = []
    vlans: List[VlanInterfaceInfo] = []
    segmentation_notes: List[Dict[str, str]] = []
    ipv6_enabled = bool(args.scan_ipv6 or args.ipv6_target)
    vlan_enabled = bool(args.detect_vlans or args.vlans or args.expected_vlans)

    if args.demo:
        subnet, hosts, vlans, segmentation_notes = build_demo_dataset()
        tools_used = ["demo-data", "nmap (IPv4+IPv6 simulated)", "vlan-audit", "hygiene-baseline"]
        ipv6_enabled = True
        vlan_enabled = True
        print(f"[*] Generating v3 demo dataset for {subnet} ({len(hosts)} simulated devices, {len(vlans)} VLANs)...")
    else:
        detected_subnet, gateway_ip, default_iface = detect_local_subnet_and_gateway()
        subnet = args.target or detected_subnet
        if not subnet:
            print("[!] Could not auto-detect your local subnet. Please pass --target (e.g., --target 192.168.1.0/24).")
            return 1

        try:
            target_net = validate_private_target(subnet)
            subnet = str(target_net)
        except ValueError as exc:
            print(f"[!] {exc}")
            return 1

        # Parse expected VLANs & explicit VLAN specs
        expected_vlan_ids: Optional[List[int]] = None
        if args.expected_vlans:
            try:
                expected_vlan_ids = [int(x.strip()) for x in args.expected_vlans.split(",") if x.strip()]
            except ValueError:
                print("[!] Invalid --expected-vlans list; expected comma-separated integers (e.g., 10,20).")
                return 1

        if vlan_enabled:
            vlans.extend(detect_local_vlan_interfaces())
            try:
                configured_vlans = parse_vlan_specs(args.vlans or "")
            except ValueError as exc:
                print(f"[!] {exc}")
                return 1
            existing_vids = {v.vlan_id for v in vlans}
            for cv in configured_vlans:
                if cv.vlan_id not in existing_vids:
                    vlans.append(cv)
                    existing_vids.add(cv.vlan_id)
            tools_used.append("vlan-audit")

        # Determine if primary target_net matches a known VLAN
        primary_vlan_id: Optional[int] = None
        primary_vlan_name = ""
        for v in vlans:
            if v.subnet == subnet:
                primary_vlan_id = v.vlan_id
                primary_vlan_name = v.name
                break

        # Optional Layer-2 ARP discovery
        arp_map: Dict[str, Tuple[str, str]] = {}
        if args.with_arp:
            try:
                arp_map = run_arp_scan(args.interface or default_iface, use_sudo=True)
            except ValueError as exc:
                print(f"[!] {exc}")
                return 1
            if arp_map:
                tools_used.append("arp-scan")

        # Primary IPv4 Nmap scan
        try:
            xml_data = run_nmap_scan(
                target_net=target_net,
                fast=args.fast,
                enable_os=args.os_detect,
                extra_ips=list(arp_map.keys()) if arp_map else None,
                timeout_sec=args.nmap_timeout,
            )
        except RuntimeError as exc:
            print(f"[!] {exc}")
            return 1

        tools_used.append("nmap-ipv4")
        hosts = parse_nmap_xml(
            xml_data,
            gateway_ip=gateway_ip,
            ip_version="ipv4",
            vlan_id=primary_vlan_id,
            vlan_name=primary_vlan_name,
        )

        # Scan additional VLAN subnets if configured or OS-detected
        known_ips = {h.ip for h in hosts}
        for v in vlans:
            if not v.subnet or v.subnet == subnet:
                continue
            try:
                v_net = validate_private_target(v.subnet)
                print(f"[*] Scanning VLAN {v.vlan_id} ({v.name}): {v_net}")
                v_xml = run_nmap_scan(
                    target_net=v_net,
                    fast=args.fast,
                    enable_os=args.os_detect,
                    timeout_sec=args.nmap_timeout,
                )
                v_hosts = parse_nmap_xml(
                    v_xml,
                    gateway_ip=gateway_ip,
                    ip_version="ipv4",
                    vlan_id=v.vlan_id,
                    vlan_name=v.name,
                )
                for vh in v_hosts:
                    if vh.ip not in known_ips:
                        hosts.append(vh)
                        known_ips.add(vh.ip)
            except (ValueError, RuntimeError) as exc:
                print(f"[!] Skipping VLAN {v.vlan_id} ({v.subnet}): {exc}")

        # Merge MAC/vendor info from arp-scan and add quiet L2-only hosts inside RFC 1918
        for h in hosts:
            if h.ip in arp_map:
                mac, vendor = arp_map[h.ip]
                h.mac = h.mac or mac
                h.vendor = h.vendor or vendor
        for ip, (mac, vendor) in arp_map.items():
            if ip not in known_ips:
                try:
                    ip_obj = ipaddress.IPv4Address(ip)
                except ValueError:
                    continue
                if any(ip_obj in rfc_net for rfc_net in RFC1918_NETWORKS):
                    hosts.append(
                        HostRecord(
                            ip=ip,
                            mac=mac,
                            vendor=vendor,
                            is_gateway=(ip == gateway_ip),
                            vlan_id=primary_vlan_id,
                            vlan_name=primary_vlan_name,
                        )
                    )
                    known_ips.add(ip)

        # Optional IPv6 discovery & scanning
        if ipv6_enabled:
            ndp_map = discover_ipv6_neighbors(args.interface or default_iface)
            v6_targets: List[str] = list(ndp_map.keys())
            if args.ipv6_target:
                try:
                    v6_net = validate_ipv6_target(args.ipv6_target)
                    v6_targets.append(str(v6_net))
                except ValueError as exc:
                    print(f"[!] {exc}")
                    return 1

            print(f"[+] IPv6 neighbor discovery found {len(ndp_map)} local IPv6 address(es).")
            if v6_targets:
                v6_xml = run_nmap_ipv6_scan(
                    ipv6_targets=sorted(set(v6_targets)),
                    fast=args.fast,
                    timeout_sec=min(args.nmap_timeout, 600),
                )
                v6_hosts = parse_nmap_xml(v6_xml, ip_version="ipv6") if v6_xml else []
                merge_ipv6_into_hosts(hosts, v6_hosts, ndp_map)
                tools_used.append("nmap-ipv6")

        # Classify devices & run defensive hygiene / IPv6 / VLAN checks
        for h in hosts:
            h.device_type = classify_device(h)
        apply_hygiene_checks(hosts)
        tools_used.append("hygiene-baseline")

        if ipv6_enabled:
            apply_ipv6_hygiene_checks(hosts)
            tools_used.append("ipv6-hygiene")

        if vlan_enabled:
            segmentation_notes = apply_vlan_segmentation_checks(
                hosts=hosts,
                vlan_infos=vlans,
                expected_vlan_ids=expected_vlan_ids,
                primary_vlan_id=primary_vlan_id,
            )

        if args.nvd_lookup:
            print("[*] Enriching discovered CPEs via NIST NVD 2.0 API...")
            enrich_with_nvd_api(hosts)
            tools_used.append("nvd-api")

        if args.with_nuclei:
            run_nuclei_scan(hosts)
            if shutil.which("nuclei"):
                tools_used.append("nuclei")

    payload = build_report_payload(
        subnet=subnet,
        hosts=hosts,
        scan_meta={
            "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
            "tools_used": tools_used,
            "demo": args.demo,
            "ipv6_enabled": ipv6_enabled,
            "vlan_enabled": vlan_enabled,
        },
        vlans=vlans,
        segmentation_notes=segmentation_notes,
    )

    dashboard_path, data_js_path, json_path = write_dashboard_outputs(
        payload=payload,
        output_dir=Path(args.output_dir),
        json_out=Path(args.json_out) if args.json_out else None,
    )

    crit_high = sum(
        1 for h in hosts for f in h.findings if f.severity in ("CRITICAL", "HIGH")
    )
    print("\n[+] Scan complete!")
    print(f"    Devices cataloged  : {len(hosts)}")
    print(f"    IPv6-capable hosts : {sum(1 for h in hosts if h.ipv6_addresses)}")
    print(f"    VLANs tracked      : {len(vlans)}")
    print(f"    Critical/High items: {crit_high}")
    print(f"    Dashboard (HTML)   : {dashboard_path}")
    print(f"    Dashboard data JS  : {data_js_path}")
    print(f"    JSON inventory     : {json_path}")

    if args.open_browser:
        if os.geteuid() == 0:
            print("[!] Skipping --open because script is running as root; open dashboard.html as your standard user.")
        else:
            webbrowser.open(dashboard_path.as_uri())

    return 0


if __name__ == "__main__":
    sys.exit(main())
