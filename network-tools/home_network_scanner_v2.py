#!/usr/bin/env python3
"""
Home Network Inventory & Vulnerability Visualizer (v2)
======================================================
Discovers and catalogs devices on a local home network (IPv4 RFC 1918 private
subnets) using Nmap TCP scanning (top 1000 ports by default, or top 100 with
`--fast`), with optional additive enrichment from:
  1. arp-scan   : Layer-2 ARP discovery to catch quiet/firewalled IoT devices & MAC vendors
  2. Nmap NSE   : Service/version detection (-sV) + CVE/vulnerability scripts (vulners/vuln),
                  expired TLS certificate checks (ssl-cert), http-title, and upnp-info
  3. Nuclei     : Safe web/IoT misconfiguration, panel, exposure & CVE checks on HTTP(S) ports
  4. NVD API    : Optional passive CVE/CVSS lookup from Nmap CPE strings (up to 12 unique CPEs)
  5. Baseline   : Built-in home-network hygiene checks across 22 risky ports (Telnet, FTP,
                  SMB, RDP, VNC, UPnP, MQTT, exposed databases/Docker/Redis, etc.)

Scope & Safety Guardrails:
  - Auto-detects the active local IPv4 subnet (using true interface netmask) and default
    gateway when `--target` is omitted.
  - Strictly enforces IPv4 RFC 1918 targets (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
    and rejects subnets broader than /16 to prevent accidental or runaway scans.
  - TCP-only and IPv4-only: does not scan UDP services, IPv6 hosts, or perform
    credentialed/router-config audits.

Outputs:
  - Interactive, self-contained HTML network topology map, device inspector & prioritized
    remediation dashboard (default: `network_security_map.html`, configurable via `--output`;
    use `--open` to launch in your default browser)
  - Structured JSON inventory report (default: `network_inventory.json`, via `--json-out`)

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
  --target CIDR        Private IPv4 RFC 1918 subnet to scan (auto-detected if omitted)
  --fast               Scan top 100 TCP ports instead of top 1000
  --with-arp           Enable Layer-2 ARP discovery via `sudo arp-scan`
  --interface IFACE    Network interface for `arp-scan` (e.g., en0, eth0)
  --os-detect          Enable Nmap OS fingerprinting (`-O`) via `sudo nmap`
  --with-nuclei        Run non-destructive Nuclei templates against discovered HTTP(S) ports
  --nvd-lookup         Query NIST NVD 2.0 API for CVEs matching detected service CPEs
  --nmap-timeout SEC   Max seconds for Nmap execution (default: 900)
  --output PATH        Output HTML dashboard path (default: network_security_map.html)
  --json-out PATH      Output JSON inventory path (default: network_inventory.json)
  --open               Open the generated HTML dashboard in your default browser
  --demo               Generate sample reports without running a live network scan

Usage examples:
  python3 home_network_scanner_v2.py --demo --open
  python3 home_network_scanner_v2.py --target 192.168.1.0/24 --fast
  python3 home_network_scanner_v2.py --target 192.168.1.0/24 --with-arp --os-detect --with-nuclei --nvd-lookup --open
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import html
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
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Data Models & Constants
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "CLEAN": -1}

RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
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


@dataclasses.dataclass
class Finding:
    source: str          # "nmap-nse", "hygiene", "nvd-api", "nuclei"
    severity: str        # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    description: str
    remediation: str
    port: Optional[int] = None
    cve_id: Optional[str] = None
    cvss: Optional[float] = None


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


@dataclasses.dataclass
class HostRecord:
    ip: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    os_guess: str = ""
    device_type: str = "unknown"  # router, computer, iot, nas, phone, unknown
    is_gateway: bool = False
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
# Network Helpers & Validation
# ---------------------------------------------------------------------------

def _detect_interface_cidr(local_ip: str, default_iface: Optional[str] = None) -> Optional[str]:
    """Resolve the actual IPv4 CIDR (including true netmask) bound to `local_ip`."""
    try:
        if sys.platform == "darwin":
            ifaces = [default_iface] if default_iface else []
            if not ifaces:
                out = subprocess.check_output(["ifconfig"], text=True, stderr=subprocess.DEVNULL)
            else:
                out = subprocess.check_output(["ifconfig", default_iface], text=True, stderr=subprocess.DEVNULL)
            # Match `inet <ip> netmask 0xffffff00 ...`
            pattern = re.compile(
                rf"inet\s+{re.escape(local_ip)}\s+netmask\s+(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)"
            )
            m = pattern.search(out)
            if m:
                raw_mask = m.group(1)
                if raw_mask.startswith("0x"):
                    mask_int = int(raw_mask, 16)
                    mask_str = str(ipaddress.IPv4Address(mask_int))
                else:
                    mask_str = raw_mask
                net = ipaddress.IPv4Network(f"{local_ip}/{mask_str}", strict=False)
                return str(net)
        else:
            out = subprocess.check_output(
                ["ip", "-o", "-f", "inet", "addr", "show"],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            pattern = re.compile(rf"inet\s+({re.escape(local_ip)}/\d+)")
            m = pattern.search(out)
            if m:
                net = ipaddress.IPv4Network(m.group(1), strict=False)
                return str(net)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return None


def detect_local_subnet_and_gateway() -> Tuple[Optional[str], Optional[str]]:
    """Best-effort detection of the active local IPv4 subnet (with true netmask) and default gateway."""
    local_ip = None
    gateway = None
    default_iface = None

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            local_ip = s.getsockname()[0]
    except OSError:
        pass

    # Detect default gateway & interface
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
                net = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
                subnet = str(net)
            except ValueError:
                pass
    return subnet, gateway


def validate_private_target(target: str) -> ipaddress.IPv4Network:
    """Ensure target is an IPv4 RFC 1918 private address or subnet."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR or IP target '{target}': {exc}") from exc

    if not isinstance(net, ipaddress.IPv4Network):
        raise ValueError(
            f"Target '{target}' is not an IPv4 address or subnet. "
            "Only IPv4 RFC 1918 private networks are supported."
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
    """Run Nmap with service/version detection and safe vulnerability scripts, returning XML."""
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        raise RuntimeError(
            "nmap is not installed or not in PATH.\n"
            "Install it first (e.g., `brew install nmap` on macOS or `sudo apt install nmap` on Linux),\n"
            "or run with `--demo` to preview the interactive visualization."
        )

    has_vulners = check_nmap_script_available(nmap_bin, "vulners")
    nse_scripts = ["vulners" if has_vulners else "vuln", "ssl-cert", "http-title", "upnp-info"]

    base_cmd = [nmap_bin, "-sV", "--version-intensity", "5", "-T4", "-oX", "-"]
    if fast:
        base_cmd.extend(["--top-ports", "100"])
    else:
        base_cmd.extend(["--top-ports", "1000"])

    if enable_os:
        base_cmd.append("-O")

    base_cmd.extend(["--script", ",".join(nse_scripts)])
    base_cmd.append(str(target_net))

    # Only append extra IPs from arp-scan that are valid RFC 1918 IPv4 addresses not already in target_net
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

    # Only elevate nmap itself if OS detection (-O) was explicitly requested
    cmd = _build_privileged_cmd(base_cmd, use_sudo=enable_os)

    print(f"[*] Running Nmap scan: {' '.join(cmd)}")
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


def parse_nmap_xml(xml_data: str, gateway_ip: Optional[str] = None) -> List[HostRecord]:
    """Parse Nmap XML output into HostRecord objects with services and NSE findings."""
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
        mac = ""
        vendor = ""
        for addr_el in host_el.findall("address"):
            atype = addr_el.get("addrtype")
            if atype == "ipv4":
                candidate_ip = addr_el.get("addr", "")
                try:
                    ipaddress.IPv4Address(candidate_ip)
                    ip = candidate_ip
                except ValueError:
                    ip = ""
            elif atype == "mac":
                mac = addr_el.get("addr", "").upper()
                vendor = addr_el.get("vendor", "")

        if not ip:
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
            ip=ip,
            hostname=hostname,
            mac=mac,
            vendor=vendor,
            os_guess=os_guess,
            is_gateway=(ip == gateway_ip),
        )

        # Parse ports & port-level scripts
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
            )
            record.services.append(svc)

            # Parse NSE script outputs on this port
            for script_el in port_el.findall("script"):
                sid = script_el.get("id", "")
                output = script_el.get("output", "")
                _extract_nse_findings(record, sid, output, port_num)

        # Parse host-level scripts
        for script_el in host_el.findall("hostscript/script"):
            sid = script_el.get("id", "")
            output = script_el.get("output", "")
            _extract_nse_findings(record, sid, output, None)

        hosts.append(record)

    return hosts


def _extract_nse_findings(host: HostRecord, script_id: str, output: str, port: Optional[int]) -> None:
    """Convert Nmap NSE vulnerability/cert script output into structured Finding objects."""
    if not output:
        return

    # 1. `vulners` NSE output format: CVE-YYYY-NNNN  <cvss>  https://...
    if script_id == "vulners":
        seen_cves = set()
        for line in output.splitlines():
            m = re.search(r"(CVE-\d{4}-\d{4,7})\s+(\d+(?:\.\d+)?)", line)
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
                    description=f"Service on port {port} matched known vulnerability {cve_id} via Nmap vulners.",
                    remediation="Update the affected firmware or software package to a patched release.",
                    port=port,
                    cve_id=cve_id,
                    cvss=cvss,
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
                            description=f"Certificate on port {port} expired on {expiry.isoformat()}.",
                            remediation="Renew or regenerate the TLS certificate on this device.",
                            port=port,
                        )
                    )
            except ValueError:
                pass
        return

    # 3. General `vuln` category scripts (look for VULNERABLE state)
    if "VULNERABLE" in output.upper() and "NOT VULNERABLE" not in output.upper():
        cve_match = re.search(r"(CVE-\d{4}-\d{4,7})", output)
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
            )
        )


def apply_hygiene_checks(hosts: List[HostRecord]) -> None:
    """Evaluate open ports against home-network security hygiene rules."""
    for host in hosts:
        for svc in host.services:
            if svc.port in RISKY_PORTS:
                sev, title, remediation = RISKY_PORTS[svc.port]
                svc_label = f"{svc.product} {svc.version}".strip() or svc.name
                host.findings.append(
                    Finding(
                        source="hygiene",
                        severity=sev,
                        title=title,
                        description=f"Port {svc.port}/{svc.protocol} ({svc_label}) is open on the LAN.",
                        remediation=remediation,
                        port=svc.port,
                    )
                )


def enrich_with_nvd_api(hosts: List[HostRecord], max_cpes: int = 12) -> None:
    """
    Passive enrichment: query NIST NVD 2.0 API for CPEs discovered by Nmap `-sV`.
    Rate-limited politely to respect public NVD limits without an API key.
    """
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
                    time.sleep(1.5)  # Polite pacing for public NVD endpoint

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
                        )
                    )


def _escape_cpe23_component(val: str) -> str:
    """Escape unquoted punctuation in a CPE 2.2 component for CPE 2.3 formatted strings."""
    if not val or val in ("*", "-"):
        return "*"
    # Unescape any existing CPE 2.2 percent-encoding first, then escape CPE 2.3 specials
    decoded = urllib.parse.unquote(val)
    return re.sub(r"([^a-zA-Z0-9._-])", r"\", decoded)


def _nmap_cpe_to_23(cpe: str) -> Optional[str]:
    """Convert Nmap CPE 2.2 (cpe:/a:vendor:product:ver[:upd[:ed[:lang]]]) to CPE 2.3."""
    if cpe.startswith("cpe:2.3:"):
        return cpe
    if not cpe.startswith("cpe:/"):
        return None
    parts = cpe[5:].split(":")
    if len(parts) < 4 or not parts[3] or parts[3] in ("*", "-"):
        return None  # Skip versionless CPEs to avoid noisy false positives

    part = parts[0] if parts[0] in ("a", "h", "o") else "a"
    padded = (parts[1:7] + ["*"] * 6)[:6]  # vendor, product, version, update, edition, language
    escaped = [_escape_cpe23_component(p) for p in padded]
    return f"cpe:2.3:{part}:{':'.join(escaped)}:*:*:*:*"


def _query_nvd_cpe(cpe23: str) -> List[Tuple[str, Optional[float], str]]:
    """Query NVD 2.0 API for up to 5 recent/notable CVEs matching a CPE 2.3 string."""
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(
        {"cpeName": cpe23, "resultsPerPage": 5}
    )
    req = urllib.request.Request(url, headers={"User-Agent": "HomeNetInventoryVisualizer/1.1"})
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
    """
    Additive web/IoT check using `nuclei` on discovered HTTP/HTTPS ports.
    Restricts to safe, non-destructive misconfiguration, exposure, and CVE templates.
    """
    nuclei_bin = shutil.which("nuclei")
    if not nuclei_bin:
        print("[!] nuclei not found in PATH; skipping web/IoT template checks.")
        return

    targets: List[Tuple[str, HostRecord, int]] = []
    for host in hosts:
        for svc in host.services:
            if svc.name in ("http", "https", "http-proxy", "ssl/http") or svc.port in (80, 443, 8080, 8443, 5000, 5001):
                scheme = "https" if ("https" in svc.name or "ssl" in svc.name or svc.port in (443, 8443, 5001)) else "http"
                targets.append((f"{scheme}://{host.ip}:{svc.port}", host, svc.port))

    if not targets:
        print("[*] No HTTP/HTTPS services found for Nuclei checks.")
        return

    # Exact lookup tables keyed by (ip, port) and ip
    ip_port_map: Dict[Tuple[str, int], HostRecord] = {(h.ip, p): h for _, h, p in targets}
    ip_map: Dict[str, HostRecord] = {h.ip: h for _, h, _ in targets}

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
            )
        )
        added += 1

    print(f"[+] Nuclei added {added} web/IoT findings.")


# ---------------------------------------------------------------------------
# Demo Dataset (for instant preview without running a live scan)
# ---------------------------------------------------------------------------

def build_demo_hosts() -> Tuple[str, List[HostRecord]]:
    """Create a realistic sample home network dataset to preview the visualization."""
    subnet = "192.168.1.0/24"
    hosts = [
        HostRecord(
            ip="192.168.1.1",
            hostname="router.home.local",
            mac="A4:2B:8C:11:22:33",
            vendor="ASUStek Computer",
            os_guess="Linux 4.19 (Router Firmware)",
            device_type="router",
            is_gateway=True,
            services=[
                ServiceInfo(53, "tcp", "open", "domain", "dnsmasq", "2.85"),
                ServiceInfo(80, "tcp", "open", "http", "ASUSWRT Admin"),
                ServiceInfo(443, "tcp", "open", "https", "ASUSWRT Admin"),
                ServiceInfo(1900, "tcp", "open", "upnp", "MiniUPnPd", "2.1"),
            ],
            findings=[
                Finding("hygiene", "MEDIUM", "UPnP / SSDP Service Exposed",
                        "Port 1900/tcp (MiniUPnPd 2.1) is open on the LAN.",
                        "Disable UPnP on your router if not needed to prevent automatic port-forwarding abuse.", port=1900),
                Finding("hygiene", "LOW", "Unencrypted HTTP Interface",
                        "Port 80/tcp (ASUSWRT Admin) is open on the LAN.",
                        "Enforce HTTPS-only admin access in router settings.", port=80),
            ],
        ),
        HostRecord(
            ip="192.168.1.12",
            hostname="synology-nas.local",
            mac="00:11:32:44:55:66",
            vendor="Synology Incorporated",
            os_guess="Synology DSM 7.1",
            device_type="nas",
            services=[
                ServiceInfo(22, "tcp", "open", "ssh", "OpenSSH", "8.2p1"),
                ServiceInfo(445, "tcp", "open", "microsoft-ds", "Samba", "4.15.9"),
                ServiceInfo(5001, "tcp", "open", "https", "Synology DSM"),
            ],
            findings=[
                Finding("hygiene", "HIGH", "SMB File Sharing Exposed",
                        "Port 445/tcp (Samba 4.15.9) is open on the LAN.",
                        "Disable SMBv1, require strong accounts, and keep DSM updated.", port=445),
                Finding("nmap-nse", "MEDIUM", "Expired TLS/SSL Certificate",
                        "Certificate on port 5001 expired 2026-08-14.",
                        "Renew the Let's Encrypt or self-signed certificate in DSM Control Panel.", port=5001),
            ],
        ),
        HostRecord(
            ip="192.168.1.24",
            hostname="garage-cam-01",
            mac="C0:56:E3:99:88:77",
            vendor="Hangzhou Hikvision Digital",
            os_guess="Embedded Linux",
            device_type="iot",
            services=[
                ServiceInfo(23, "tcp", "open", "telnet", "BusyBox telnetd"),
                ServiceInfo(80, "tcp", "open", "http", "IP Camera Web UI"),
                ServiceInfo(554, "tcp", "open", "rtsp", "Hikvision RTSP"),
            ],
            findings=[
                Finding("hygiene", "CRITICAL", "Telnet Service Exposed",
                        "Port 23/tcp (BusyBox telnetd) is open on the LAN.",
                        "Disable Telnet immediately, update camera firmware, and isolate IoT devices on a guest/IoT VLAN.", port=23),
                Finding("nmap-vulners", "CRITICAL", "CVE-2021-36260 (CVSS 9.8)",
                        "Command injection vulnerability in legacy IP camera web server.",
                        "Upgrade camera firmware immediately or replace unsupported hardware.", port=80, cve_id="CVE-2021-36260", cvss=9.8),
            ],
        ),
        HostRecord(
            ip="192.168.1.35",
            hostname="macbook-pro.local",
            mac="F0:18:98:AA:BB:CC",
            vendor="Apple, Inc.",
            os_guess="macOS 15",
            device_type="computer",
            services=[],
            findings=[],
        ),
        HostRecord(
            ip="192.168.1.48",
            hostname="media-server.local",
            mac="DC:A6:32:12:34:56",
            vendor="Raspberry Pi Trading",
            os_guess="Debian Linux 12",
            device_type="computer",
            services=[
                ServiceInfo(22, "tcp", "open", "ssh", "OpenSSH", "9.2p1"),
                ServiceInfo(1883, "tcp", "open", "mqtt", "Mosquitto", "2.0.11"),
                ServiceInfo(8080, "tcp", "open", "http", "Home Assistant / Dashboard"),
            ],
            findings=[
                Finding("hygiene", "MEDIUM", "Unencrypted MQTT Broker Exposed",
                        "Port 1883/tcp (Mosquitto 2.0.11) is open on the LAN.",
                        "Require username/password authentication and enable TLS on port 8883.", port=1883),
                Finding("hygiene", "LOW", "Alternate HTTP / Admin Web Interface",
                        "Port 8080/tcp is open on the LAN.",
                        "Confirm authentication is enabled and software is up to date.", port=8080),
            ],
        ),
        HostRecord(
            ip="192.168.1.60",
            hostname="livingroom-tv.local",
            mac="3C:A0:67:77:66:55",
            vendor="LG Electronics",
            os_guess="webOS",
            device_type="iot",
            services=[ServiceInfo(3000, "tcp", "open", "http", "webOS Connect")],
            findings=[],
        ),
    ]
    return subnet, hosts


# ---------------------------------------------------------------------------
# HTML Interactive Visualization Generator
# ---------------------------------------------------------------------------

def _safe_severity(sev: str) -> str:
    upper = str(sev or "").upper()
    return upper if upper in SEVERITY_ORDER else "INFO"


def generate_html_report(
    subnet: str,
    hosts: List[HostRecord],
    output_path: Path,
    scan_meta: Dict[str, Any],
) -> None:
    """Generate a self-contained interactive HTML network topology & remediation dashboard."""
    sorted_hosts = sorted(
        hosts,
        key=lambda h: (SEVERITY_ORDER.get(h.max_severity, -1), h.risk_score, h.ip),
        reverse=True,
    )

    payload = {
        "subnet": subnet,
        "generated_at": scan_meta.get("generated_at", dt.datetime.now().isoformat(timespec="seconds")),
        "tools_used": scan_meta.get("tools_used", ["nmap"]),
        "demo": scan_meta.get("demo", False),
        "hosts": [
            {
                "ip": h.ip,
                "hostname": h.hostname or h.ip,
                "mac": h.mac,
                "vendor": h.vendor or "Unknown Vendor",
                "os_guess": h.os_guess or "Unknown OS",
                "device_type": h.device_type,
                "is_gateway": h.is_gateway,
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

    # Escape </ and <!-- and --> so embedded JSON cannot prematurely close <script>
    data_json = (
        json.dumps(payload)
        .replace("</", "<\/")
        .replace("<!--", "<\!--")
        .replace("-->", "--\>")
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;" />
<title>Home Network Security Map — {html.escape(subnet)}</title>
<style>
  :root {{
    --bg: #0b1020;
    --panel: #131a2e;
    --panel-2: #1a233d;
    --border: #263252;
    --text: #e6ecff;
    --muted: #8fa0c9;
    --critical: #ff4757;
    --high: #ff7f50;
    --medium: #feca57;
    --low: #54a0ff;
    --clean: #2ed573;
    --accent: #7c8cff;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.45;
  }}
  header {{
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 16px 24px;
    background: var(--panel);
    border-bottom: 1px solid var(--border);
  }}
  header h1 {{
    margin: 0;
    font-size: 1.25rem;
    font-weight: 700;
    letter-spacing: -0.01em;
  }}
  .meta {{
    font-size: 0.85rem;
    color: var(--muted);
  }}
  .demo-pill {{
    background: rgba(124, 140, 255, 0.18);
    color: var(--accent);
    border: 1px solid rgba(124, 140, 255, 0.45);
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 600;
  }}
  .summary-bar {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px;
    padding: 16px 24px 0;
  }}
  .stat-card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 16px;
  }}
  .stat-card .label {{ font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }}
  .stat-card .value {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
  .main-grid {{
    display: grid;
    grid-template-columns: 1.4fr 1fr;
    gap: 16px;
    padding: 16px 24px;
  }}
  @media (max-width: 1024px) {{
    .main-grid {{ grid-template-columns: 1fr; }}
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }}
  .card-header {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
    background: var(--panel-2);
    gap: 8px;
    flex-wrap: wrap;
  }}
  .card-header h2 {{
    margin: 0;
    font-size: 0.98rem;
    font-weight: 600;
  }}
  .legend {{
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    font-size: 0.78rem;
    color: var(--muted);
  }}
  .legend span {{
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }}
  .dot {{
    width: 10px;
    height: 10px;
    border-radius: 50%;
    display: inline-block;
  }}
  #topology-wrap {{
    position: relative;
    width: 100%;
    height: 520px;
    background: radial-gradient(circle at center, #141d38 0%, #0b1020 75%);
  }}
  svg#topology {{
    width: 100%;
    height: 100%;
    display: block;
    user-select: none;
  }}
  .node-group {{ cursor: pointer; transition: opacity 0.15s; }}
  .node-group:hover circle.node-core {{ filter: brightness(1.18); }}
  .inspector {{
    padding: 16px;
    overflow-y: auto;
    max-height: 520px;
  }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-size: 0.72rem;
    font-weight: 700;
    letter-spacing: 0.03em;
    color: #0b1020;
  }}
  .sev-CRITICAL {{ background: var(--critical); color: #fff; }}
  .sev-HIGH {{ background: var(--high); color: #0b1020; }}
  .sev-MEDIUM {{ background: var(--medium); color: #0b1020; }}
  .sev-LOW {{ background: var(--low); color: #0b1020; }}
  .sev-CLEAN {{ background: var(--clean); color: #0b1020; }}
  .sev-INFO {{ background: var(--muted); color: #0b1020; }}
  .kv-grid {{
    display: grid;
    grid-template-columns: 110px 1fr;
    gap: 6px 10px;
    font-size: 0.86rem;
    margin: 12px 0;
    padding: 10px 12px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
  }}
  .kv-grid .k {{ color: var(--muted); }}
  .finding-item {{
    border: 1px solid var(--border);
    border-left: 4px solid var(--accent);
    border-radius: 8px;
    padding: 10px 12px;
    margin-bottom: 10px;
    background: rgba(11, 16, 32, 0.65);
  }}
  .finding-item.b-CRITICAL {{ border-left-color: var(--critical); }}
  .finding-item.b-HIGH {{ border-left-color: var(--high); }}
  .finding-item.b-MEDIUM {{ border-left-color: var(--medium); }}
  .finding-item.b-LOW {{ border-left-color: var(--low); }}
  .finding-title {{
    display: flex;
    align-items: center;
    gap: 8px;
    font-weight: 600;
    font-size: 0.9rem;
    flex-wrap: wrap;
  }}
  .finding-desc {{ font-size: 0.83rem; color: var(--muted); margin: 6px 0; }}
  .finding-fix {{ font-size: 0.82rem; color: #b8f2d0; }}
  .port-pill {{
    display: inline-block;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.78rem;
    background: var(--panel-2);
    border: 1px solid var(--border);
    padding: 3px 8px;
    border-radius: 6px;
    margin: 3px 4px 3px 0;
  }}
  .table-section {{
    padding: 0 24px 28px;
  }}
  .controls {{
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    align-items: center;
  }}
  .controls input, .controls select {{
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 0.84rem;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 0.86rem;
  }}
  th, td {{
    padding: 10px 14px;
    text-align: left;
    border-bottom: 1px solid var(--border);
  }}
  th {{ color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }}
  tbody tr {{ cursor: pointer; }}
  tbody tr:hover {{ background: rgba(124, 140, 255, 0.08); }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>Home Network Inventory &amp; Vulnerability Map</h1>
    <div class="meta" id="header-meta"></div>
  </div>
  <div id="demo-badge-slot"></div>
</header>

<section class="summary-bar" id="summary-bar"></section>

<section class="main-grid">
  <div class="card">
    <div class="card-header">
      <h2>Network Topology (Click any device to inspect)</h2>
      <div class="legend">
        <span><i class="dot" style="background:var(--critical)"></i>Critical</span>
        <span><i class="dot" style="background:var(--high)"></i>High</span>
        <span><i class="dot" style="background:var(--medium)"></i>Medium</span>
        <span><i class="dot" style="background:var(--low)"></i>Low</span>
        <span><i class="dot" style="background:var(--clean)"></i>Clean</span>
      </div>
    </div>
    <div id="topology-wrap">
      <svg id="topology" viewBox="0 0 820 520"></svg>
    </div>
  </div>

  <div class="card">
    <div class="card-header">
      <h2 id="inspector-title">Device Inspector</h2>
      <span id="inspector-badge"></span>
    </div>
    <div class="inspector" id="inspector-body"></div>
  </div>
</section>

<section class="table-section">
  <div class="card">
    <div class="card-header">
      <h2>Prioritized Action Items &amp; Device Inventory</h2>
      <div class="controls">
        <input type="text" id="search-input" placeholder="Filter IP, host, vendor, CVE..." />
        <select id="sev-filter">
          <option value="ALL">All Severities</option>
          <option value="ISSUES">Only Devices with Issues</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
          <option value="CLEAN">Clean</option>
        </select>
      </div>
    </div>
    <div style="overflow-x:auto;">
      <table>
        <thead>
          <tr>
            <th>Severity</th>
            <th>IP Address</th>
            <th>Hostname / Type</th>
            <th>Vendor</th>
            <th>Open Ports</th>
            <th>Issues</th>
            <th>Top Action Needed</th>
          </tr>
        </thead>
        <tbody id="inventory-tbody"></tbody>
      </table>
    </div>
  </div>
</section>

<script>
const REPORT = {data_json};

const SEV_COLOR = {{
  CRITICAL: "#ff4757",
  HIGH: "#ff7f50",
  MEDIUM: "#feca57",
  LOW: "#54a0ff",
  CLEAN: "#2ed573",
  INFO: "#8fa0c9"
}};

const DEVICE_ICON = {{
  router: "GW",
  nas: "NAS",
  iot: "IoT",
  computer: "PC",
  phone: "MOB",
  unknown: "DEV"
}};

let selectedIp = REPORT.hosts.length ? REPORT.hosts[0].ip : null;

function esc(s) {{
  return String(s ?? "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[c]));
}}

function safeSev(s) {{
  const key = String(s || "INFO").toUpperCase();
  return Object.prototype.hasOwnProperty.call(SEV_COLOR, key) ? key : "INFO";
}}

function sevColor(s) {{
  return SEV_COLOR[safeSev(s)] || SEV_COLOR.INFO;
}}

function renderHeader() {{
  document.getElementById("header-meta").textContent =
    `Subnet: ${{REPORT.subnet}}  •  Scanned: ${{REPORT.generated_at}}  •  Sources: ${{REPORT.tools_used.join(", ")}}`;
  if (REPORT.demo) {{
    document.getElementById("demo-badge-slot").innerHTML =
      `<span class="demo-pill">DEMO DATA — Run without --demo to scan your LAN</span>`;
  }}
}}

function renderSummary() {{
  const hosts = REPORT.hosts;
  const totalFindings = hosts.reduce((a, h) => a + h.findings.length, 0);
  const critHigh = hosts.reduce((a, h) => a + h.findings.filter(f => f.severity === "CRITICAL" || f.severity === "HIGH").length, 0);
  const needsAttn = hosts.filter(h => h.max_severity === "CRITICAL" || h.max_severity === "HIGH").length;
  const cleanCount = hosts.filter(h => h.findings.length === 0).length;

  const cards = [
    ["Devices Found", hosts.length, "var(--text)"],
    ["Need Urgent Action", needsAttn, needsAttn ? "var(--critical)" : "var(--clean)"],
    ["Critical / High Issues", critHigh, critHigh ? "var(--high)" : "var(--clean)"],
    ["Total Findings", totalFindings, "var(--medium)"],
    ["Clean Devices", cleanCount, "var(--clean)"]
  ];

  document.getElementById("summary-bar").innerHTML = cards.map(([label, val, color]) => `
    <div class="stat-card">
      <div class="label">${{esc(label)}}</div>
      <div class="value" style="color:${{color}}">${{esc(val)}}</div>
    </div>
  `).join("");
}}

function renderTopology() {{
  const svg = document.getElementById("topology");
  const W = 820, H = 520;
  const cx = W / 2, cy = H / 2;

  const hosts = REPORT.hosts;
  if (!hosts.length) {{
    svg.innerHTML = `<text x="${{cx}}" y="${{cy}}" fill="#8fa0c9" text-anchor="middle">No active hosts discovered.</text>`;
    return;
  }}

  let centerHost = hosts.find(h => h.is_gateway) || null;
  const ringHosts = hosts.filter(h => h !== centerHost);

  const positions = new Map();
  if (centerHost) {{
    positions.set(centerHost.ip, {{ x: cx, y: cy }});
  }}

  const count = ringHosts.length;
  const rx = count > 10 ? 310 : 265;
  const ry = count > 10 ? 195 : 175;
  ringHosts.forEach((h, i) => {{
    const angle = (2 * Math.PI * i) / Math.max(1, count) - Math.PI / 2;
    positions.set(h.ip, {{
      x: cx + rx * Math.cos(angle),
      y: cy + ry * Math.sin(angle)
    }});
  }});

  let htmlParts = [];

  htmlParts.push(`<ellipse cx="${{cx}}" cy="${{cy}}" rx="${{rx}}" ry="${{ry}}" fill="none" stroke="#1e2a4a" stroke-dasharray="4 6" />`);

  ringHosts.forEach(h => {{
    const p = positions.get(h.ip);
    const sev = safeSev(h.max_severity);
    const col = sevColor(sev);
    const strokeW = (sev === "CRITICAL" || sev === "HIGH") ? 2.2 : 1.3;
    const opacity = (h.ip === selectedIp) ? 0.95 : 0.45;
    htmlParts.push(`<line x1="${{cx}}" y1="${{cy}}" x2="${{p.x}}" y2="${{p.y}}" stroke="${{col}}" stroke-width="${{strokeW}}" stroke-opacity="${{opacity}}" />`);
  }});

  if (!centerHost) {{
    htmlParts.push(`
      <g>
        <circle cx="${{cx}}" cy="${{cy}}" r="26" fill="#1a233d" stroke="#7c8cff" stroke-width="2" />
        <text x="${{cx}}" y="${{cy + 4}}" fill="#e6ecff" font-size="11" font-weight="700" text-anchor="middle">LAN</text>
      </g>
    `);
  }}

  hosts.forEach(h => {{
    const p = positions.get(h.ip);
    const sev = safeSev(h.max_severity);
    const col = sevColor(sev);
    const isSel = h.ip === selectedIp;
    const radius = h.is_gateway ? 28 : 23;
    const icon = DEVICE_ICON[h.device_type] || "DEV";
    const shortName = String(h.hostname || h.ip).replace(/\.local$/, "").slice(0, 18);

    htmlParts.push(`
      <g class="node-group" data-ip="${{esc(h.ip)}}">
        ${{isSel ? `<circle cx="${{p.x}}" cy="${{p.y}}" r="${{radius + 9}}" fill="none" stroke="#ffffff" stroke-width="2" stroke-dasharray="4 3" opacity="0.85" />` : ""}}
        ${{(sev === "CRITICAL" || sev === "HIGH") ? `<circle cx="${{p.x}}" cy="${{p.y}}" r="${{radius + 5}}" fill="none" stroke="${{col}}" stroke-width="2" opacity="0.5" />` : ""}}
        <circle class="node-core" cx="${{p.x}}" cy="${{p.y}}" r="${{radius}}" fill="#131a2e" stroke="${{col}}" stroke-width="3.5" />
        <text x="${{p.x}}" y="${{p.y + 4}}" fill="#e6ecff" font-size="11" font-weight="700" text-anchor="middle">${{esc(icon)}}</text>
        ${{h.findings.length ? `
          <circle cx="${{p.x + radius - 2}}" cy="${{p.y - radius + 2}}" r="10" fill="${{col}}" />
          <text x="${{p.x + radius - 2}}" y="${{p.y - radius + 5.5}}" fill="${{sev === "CRITICAL" ? "#fff" : "#0b1020"}}" font-size="10" font-weight="800" text-anchor="middle">${{h.findings.length}}</text>
        ` : ""}}
        <text x="${{p.x}}" y="${{p.y + radius + 15}}" fill="#e6ecff" font-size="11.5" font-weight="600" text-anchor="middle">${{esc(shortName)}}</text>
        <text x="${{p.x}}" y="${{p.y + radius + 28}}" fill="#8fa0c9" font-size="10" text-anchor="middle">${{esc(h.ip)}}</text>
      </g>
    `);
  }});

  svg.innerHTML = htmlParts.join("");
  svg.querySelectorAll(".node-group").forEach(el => {{
    el.addEventListener("click", () => {{
      selectedIp = el.getAttribute("data-ip");
      renderTopology();
      renderInspector();
    }});
  }});
}}

function renderInspector() {{
  const host = REPORT.hosts.find(h => h.ip === selectedIp);
  const titleEl = document.getElementById("inspector-title");
  const badgeEl = document.getElementById("inspector-badge");
  const bodyEl = document.getElementById("inspector-body");

  if (!host) {{
    titleEl.textContent = "Device Inspector";
    badgeEl.innerHTML = "";
    bodyEl.innerHTML = `<p style="color:var(--muted)">Select a device on the map or table to view ports, vulnerabilities, and remediation steps.</p>`;
    return;
  }}

  const hostSev = safeSev(host.max_severity);
  titleEl.textContent = `${{host.hostname}} (${{host.ip}})`;
  badgeEl.innerHTML = `<span class="badge sev-${{hostSev}}">${{esc(hostSev)}} • Risk ${{Number(host.risk_score) || 0}}/100</span>`;

  const portsHtml = host.services.length
    ? host.services.map(s => `<span class="port-pill">${{Number(s.port)}}/${{esc(s.protocol)}} ${{esc(s.name)}}${{s.product ? " (" + esc(s.product + " " + s.version).trim() + ")" : ""}}</span>`).join("")
    : `<span style="color:var(--muted);font-size:0.85rem;">No open TCP ports detected in scanned range.</span>`;

  const findingsHtml = host.findings.length
    ? host.findings.map(f => {{
        const fSev = safeSev(f.severity);
        return `
        <div class="finding-item b-${{fSev}}">
          <div class="finding-title">
            <span class="badge sev-${{fSev}}">${{esc(fSev)}}</span>
            <span>${{esc(f.title)}}</span>
            <span style="color:var(--muted);font-size:0.75rem;margin-left:auto;">${{esc(f.source)}}${{f.port ? " • port " + Number(f.port) : ""}}</span>
          </div>
          <div class="finding-desc">${{esc(f.description)}}</div>
          <div class="finding-fix"><strong>Recommended fix:</strong> ${{esc(f.remediation)}}</div>
        </div>
      `;
      }}).join("")
    : `<div class="finding-item" style="border-left-color:var(--clean);">
         <div class="finding-title"><span class="badge sev-CLEAN">CLEAN</span> No vulnerabilities or risky ports flagged</div>
         <div class="finding-desc">Continue keeping firmware and OS updates enabled.</div>
       </div>`;

  bodyEl.innerHTML = `
    <div class="kv-grid">
      <div class="k">IP Address</div><div class="mono">${{esc(host.ip)}}</div>
      <div class="k">MAC Address</div><div class="mono">${{esc(host.mac || "N/A")}}</div>
      <div class="k">Vendor</div><div>${{esc(host.vendor)}}</div>
      <div class="k">OS / Firmware</div><div>${{esc(host.os_guess)}}</div>
      <div class="k">Device Type</div><div style="text-transform:uppercase;font-size:0.8rem;">${{esc(host.device_type)}}${{host.is_gateway ? " (Default Gateway)" : ""}}</div>
    </div>
    <h3 style="font-size:0.85rem;color:var(--muted);margin:12px 0 6px;text-transform:uppercase;">Open Services (${{host.services.length}})</h3>
    <div style="margin-bottom:14px;">${{portsHtml}}</div>
    <h3 style="font-size:0.85rem;color:var(--muted);margin:12px 0 8px;text-transform:uppercase;">Issues to Address (${{host.findings.length}})</h3>
    ${{findingsHtml}}
  `;
}}

function renderTable() {{
  const query = document.getElementById("search-input").value.trim().toLowerCase();
  const sev = document.getElementById("sev-filter").value;

  const filtered = REPORT.hosts.filter(h => {{
    const hostSev = safeSev(h.max_severity);
    if (sev === "ISSUES" && h.findings.length === 0) return false;
    if (sev !== "ALL" && sev !== "ISSUES" && hostSev !== sev) return false;
    if (!query) return true;
    const hay = [
      h.ip, h.hostname, h.vendor, h.mac, h.device_type,
      ...h.findings.map(f => `${{f.title}} ${{f.cve_id || ""}} ${{f.description}}`)
    ].join(" ").toLowerCase();
    return hay.includes(query);
  }});

  const tbody = document.getElementById("inventory-tbody");
  tbody.innerHTML = filtered.map(h => {{
    const hostSev = safeSev(h.max_severity);
    const topAction = h.findings.length ? `${{h.findings[0].title}} — ${{h.findings[0].remediation}}` : "No immediate action needed";
    return `
      <tr data-ip="${{esc(h.ip)}}">
        <td><span class="badge sev-${{hostSev}}">${{esc(hostSev)}}</span></td>
        <td class="mono">${{esc(h.ip)}}</td>
        <td><strong>${{esc(h.hostname)}}</strong> <span style="color:var(--muted);font-size:0.78rem;">(${{esc(h.device_type)}})</span></td>
        <td>${{esc(h.vendor)}}</td>
        <td class="mono">${{h.services.map(s => Number(s.port)).join(", ") || "—"}}</td>
        <td>${{h.findings.length}}</td>
        <td style="max-width:340px;">${{esc(topAction)}}</td>
      </tr>
    `;
  }}).join("") || `<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:20px;">No matching devices.</td></tr>`;

  tbody.querySelectorAll("tr[data-ip]").forEach(row => {{
    row.addEventListener("click", () => {{
      selectedIp = row.getAttribute("data-ip");
      renderTopology();
      renderInspector();
      window.scrollTo({{ top: 0, behavior: "smooth" }});
    }});
  }});
}}

document.getElementById("search-input").addEventListener("input", renderTable);
document.getElementById("sev-filter").addEventListener("change", renderTable);

renderHeader();
renderSummary();
renderTopology();
renderInspector();
renderTable();
</script>
</body>
</html>
"""
    output_path.write_text(html_doc, encoding="utf-8")


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Scan your home network with Nmap (+ optional arp-scan, Nuclei, NVD API) and visualize vulnerabilities."
    )
    parser.add_argument(
        "--target",
        help="Private IPv4 RFC 1918 CIDR subnet to scan (e.g., 192.168.1.0/24). Auto-detected if omitted.",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Scan only the top 100 ports per host (faster, less thorough).",
    )
    parser.add_argument(
        "--with-arp",
        action="store_true",
        help="Use arp-scan for additive Layer-2 host/MAC discovery (invokes `sudo arp-scan`).",
    )
    parser.add_argument(
        "--interface",
        help="Network interface for arp-scan (e.g., en0, eth0).",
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
        help="Maximum seconds allowed for Nmap execution (default: 900).",
    )
    parser.add_argument(
        "--output",
        default="network_security_map.html",
        help="Output HTML visualization file path (default: network_security_map.html).",
    )
    parser.add_argument(
        "--json-out",
        default="network_inventory.json",
        help="Output JSON inventory file path (default: network_inventory.json).",
    )
    parser.add_argument(
        "--open",
        dest="open_browser",
        action="store_true",
        help="Automatically open the generated HTML visualization in your default browser.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Generate the visualization using sample home-network data (no live scan).",
    )
    args = parser.parse_args()

    if os.geteuid() == 0 and not args.demo:
        print(
            "[!] Warning: Running the entire Python script as root is unnecessary and discouraged.\n"
            "    Run as your standard user instead; `--with-arp` and `--os-detect` will elevate only those commands."
        )

    tools_used: List[str] = []
    if args.demo:
        subnet, hosts = build_demo_hosts()
        tools_used = ["demo-data", "nmap (simulated)", "hygiene-baseline"]
        print(f"[*] Generating demo visualization for {subnet} ({len(hosts)} simulated devices)...")
    else:
        detected_subnet, gateway_ip = detect_local_subnet_and_gateway()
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

        arp_map: Dict[str, Tuple[str, str]] = {}
        if args.with_arp:
            try:
                arp_map = run_arp_scan(args.interface, use_sudo=True)
            except ValueError as exc:
                print(f"[!] {exc}")
                return 1
            if arp_map:
                tools_used.append("arp-scan")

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

        tools_used.append("nmap")
        hosts = parse_nmap_xml(xml_data, gateway_ip=gateway_ip)

        # Merge MAC/vendor info from arp-scan and add any quiet L2-only hosts inside RFC 1918
        known_ips = {h.ip for h in hosts}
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
                    hosts.append(HostRecord(ip=ip, mac=mac, vendor=vendor, is_gateway=(ip == gateway_ip)))

        # Classify devices & run defensive hygiene checks
        for h in hosts:
            h.device_type = classify_device(h)
        apply_hygiene_checks(hosts)
        tools_used.append("hygiene-baseline")

        if args.nvd_lookup:
            print("[*] Enriching discovered CPEs via NIST NVD 2.0 API...")
            enrich_with_nvd_api(hosts)
            tools_used.append("nvd-api")

        if args.with_nuclei:
            run_nuclei_scan(hosts)
            if shutil.which("nuclei"):
                tools_used.append("nuclei")

    # Write JSON inventory
    json_path = Path(args.json_out).resolve()
    json_payload = {
        "subnet": subnet,
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "tools_used": tools_used,
        "hosts": [dataclasses.asdict(h) for h in hosts],
    }
    json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")

    # Write interactive HTML visualization
    html_path = Path(args.output).resolve()
    generate_html_report(
        subnet=subnet,
        hosts=hosts,
        output_path=html_path,
        scan_meta={
            "generated_at": json_payload["generated_at"],
            "tools_used": tools_used,
            "demo": args.demo,
        },
    )

    crit_high = sum(1 for h in hosts if h.max_severity in ("CRITICAL", "HIGH"))
    print(f"\n[+] Scan complete: {len(hosts)} devices inventoried ({crit_high} need urgent attention).")
    print(f"    HTML visualization : {html_path}")
    print(f"    JSON inventory     : {json_path}")

    if args.open_browser:
        if os.geteuid() == 0:
            print("[!] Skipping --open because script is running as root; open the HTML file as your standard user.")
        else:
            webbrowser.open(html_path.as_uri())

    return 0


if __name__ == "__main__":
    sys.exit(main())
