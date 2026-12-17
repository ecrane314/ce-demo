#!/usr/bin/env python3
"""
Home Network Inventory & Vulnerability Visualizer (v3)
======================================================
Local-first home-network inventory & vulnerability auditor. Discovers and
catalogs devices across IPv4 (RFC 1918 private subnets, max /22) and local
IPv6 neighbors, optionally audits 802.1Q VLAN configuration & segmentation, and
exports data for a standalone HTML/CSS/JS dashboard (separated from this script).

Offline by Default (Zero WAN Calls Unless `--online` Is Passed):
  - Uses Nmap's local built-in `vuln` NSE category (never calls `vulners.com`).
  - Locally extracts `upnp-info` and `http-title` banners (model/firmware clues).
  - Nuclei runs strictly offline with `-ni` (no Interactsh/OAST) and `-duc`
    (no update checks), rate-limited per device.
  - No external HTTP requests are made unless you explicitly pass `--online`.

Default ("Bare") Run — No Flags Required:
  Running `python3 home_network_scanner.py` with no flags automatically:
  1. Auto-detects your active local IPv4 subnet (true netmask across 10.x,
     172.16-31.x, or 192.168.x; narrows to /24 if auto-detected mask > /22)
  2. Runs unprivileged Nmap IPv4 scan (-sV, top 1000 TCP ports, local `vuln`,
     `ssl-cert`, `http-title`, `upnp-info`) with live 15s progress updates
  3. Reads the local OS ARP cache (no sudo) to populate MAC addresses
  4. Discovers local IPv6 neighbors (NDP) and runs unprivileged Nmap `-6`,
     correlating IPv6 addresses onto IPv4 hosts by MAC
  5. Runs built-in hygiene checks (22 risky ports) + IPv6 checks (Global Unicast
     exposure without NAT & IPv4/IPv6 firewall asymmetry)
  6. Writes `network_inventory.json` and `report_data.js` and prints the link to
     `dashboard.html`

Optional Modes:
  - `--vlan [SPEC]` : Inspects local OS 802.1Q VLAN interfaces and segmentation
                      posture; optionally pass `ID:CIDR[:Name]` pairs to scan
                      additional router-managed VLANs
  - `--deep`        : Privilege-separated deep enrichment (still LAN-only):
                      1) `sudo -v` upfront interactive auth
                      2) `sudo arp-scan` (Layer-2 MAC/vendor discovery)
                      3) Unprivileged Nmap `-sV --script vuln` (never as root)
                      4) Minimal `sudo nmap -O` on live IPs only (zero NSE scripts)
                      5) Per-host rate-limited offline `nuclei` (if installed)
  - `--online`      : Opt-in external vulnerability & lifecycle lookups (sends
                      ONLY generic product/version CPEs — never IPs, MACs, or
                      hostnames):
                      1) NIST NVD 2.0 API (CVEs for exact detected CPE versions)
                      2) CISA KEV catalog (cached in `~/.cache/homenet_scanner/`
                         for 7 days; flags actively exploited CVEs as CRITICAL)
                      3) endoflife.date API (flags EOL / outdated OS & services)

Outputs (written to `--output-dir`, default: `network-tools/v3/`):
  - `network_inventory.json` : Full structured JSON scan report (gitignored)
  - `report_data.js`         : Auto-generated JS wrapper loaded by `dashboard.html`
                               so it works over `file://` with no web server (gitignored)
  - `dashboard.html` (+ `dashboard.css`, `dashboard.js`) : Interactive UI

Prerequisites (macOS / Linux):
  - Required for live scans : nmap          (e.g., `brew install nmap`)
  - Optional (`--deep`)     : arp-scan      (e.g., `brew install arp-scan`)
                              nuclei        (e.g., `brew install nuclei`
                                             then run `nuclei -ut` once to cache
                                             templates locally for offline use)
  - Python 3.9+ (uses only the Python standard library — zero pip installs)

Options:
  --target CIDR      Override auto-detected private IPv4 subnet (max /22)
  --fast             Faster scan (top 100 TCP ports instead of top 1000)
  --no-ipv6          Skip IPv6 neighbor discovery and scanning (IPv4 only)
  --vlan [SPEC]      Audit VLAN config & segmentation. Bare `--vlan` inspects OS
                     802.1Q interfaces; pass `ID:CIDR[:Name],...` to also scan
                     router-managed VLANs (e.g. `10:192.168.10.0/24:Main,20:172.16.20.0/24:IoT`)
  --deep             Full privilege-separated enrichment (`sudo arp-scan`,
                     minimal `sudo nmap -O`, offline rate-limited `nuclei`)
  --online           Opt-in WAN lookups: NIST NVD 2.0, CISA KEV (cached locally),
                     and endoflife.date (generic product/version strings only)
  --open             Automatically open `dashboard.html` in your default browser
  --output-dir DIR   Custom directory for output files (default: v3 folder)
  --demo             Generate sample IPv4/IPv6/VLAN data without scanning

Usage examples:
  python3 home_network_scanner.py
  python3 home_network_scanner.py --fast --online --open
  python3 home_network_scanner.py --vlan --deep --online --open
  python3 home_network_scanner.py --demo --open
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
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# User-Tunable Configuration
# ---------------------------------------------------------------------------

# Maximum allowed IPv4 subnet size (/22 = 1,024 addresses) across RFC 1918 ranges
MAX_IPV4_PREFIX_LEN = 22

# Nuclei per-device rate limit (requests/second). Start conservative at 10;
# ramp up (e.g. 25 or 50) once confirmed your local gear handles it cleanly.
NUCLEI_RATE_LIMIT_PER_HOST = 10
NUCLEI_CONCURRENCY = 5
NUCLEI_HOST_TIMEOUT_SEC = 120

# Live progress & timeout settings
NMAP_STATS_INTERVAL = "15s"
NMAP_IPV4_TIMEOUT_SEC = 900
NMAP_IPV6_TIMEOUT_SEC = 600
NMAP_OS_DETECT_TIMEOUT_SEC = 180
ARP_SCAN_TIMEOUT_SEC = 60

# Opt-in `--online` enrichment settings (unused unless `--online` is passed)
NVD_MAX_CPES = 12
NVD_RATE_LIMIT_DELAY_SEC = 1.5
KEV_CACHE_PATH = Path.home() / ".cache" / "homenet_scanner" / "cisa_kev.json"
KEV_CACHE_MAX_AGE_DAYS = 7
ONLINE_HTTP_TIMEOUT_SEC = 12


# ---------------------------------------------------------------------------
# Data Models & Constants
# ---------------------------------------------------------------------------

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0, "CLEAN": -1}

RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

IFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$")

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
    source: str          # "nmap-vuln", "nmap-nse", "hygiene", "nuclei", "ipv6-hygiene", "vlan-audit", "nvd-api", "endoflife"
    severity: str        # CRITICAL, HIGH, MEDIUM, LOW, INFO
    title: str
    description: str
    remediation: str
    port: Optional[int] = None
    cve_id: Optional[str] = None
    cvss: Optional[float] = None
    ip_version: str = "ipv4"  # "ipv4", "ipv6", or "network"
    is_kev: bool = False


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
    firmware_info: List[str] = dataclasses.field(default_factory=list)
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
# Subprocess Streaming & Privilege Helpers
# ---------------------------------------------------------------------------

def _resolve_sudo_bin() -> Optional[str]:
    """Prefer /usr/bin/sudo to avoid PATH-hijacked sudo wrappers."""
    if os.path.isfile("/usr/bin/sudo") and os.access("/usr/bin/sudo", os.X_OK):
        return "/usr/bin/sudo"
    return shutil.which("sudo")


def _validate_privileged_bin(bin_path: str) -> str:
    """
    Validate a resolved binary before passing it to `sudo`.
    Keeps Homebrew/Conda/Nix/venv PATH resolution working, while rejecting
    relative paths and world-writable binaries or parent directories.
    """
    p = Path(bin_path)
    if not p.is_absolute():
        raise RuntimeError(f"Refusing to elevate relative binary path: {bin_path}")
    resolved = p.resolve()
    try:
        file_mode = resolved.stat().st_mode
        dir_mode = resolved.parent.stat().st_mode
    except OSError as exc:
        raise RuntimeError(f"Cannot inspect binary '{resolved}' before sudo: {exc}") from exc

    if file_mode & stat.S_IWOTH:
        raise RuntimeError(f"Refusing to elevate world-writable binary: {resolved}")
    if dir_mode & stat.S_IWOTH:
        raise RuntimeError(f"Refusing to elevate binary in world-writable directory: {resolved.parent}")

    return str(resolved)


def _preauth_sudo() -> bool:
    """Interactively validate sudo credentials once upfront so prompts never hang."""
    if os.geteuid() == 0:
        return True
    sudo_bin = _resolve_sudo_bin()
    if not sudo_bin:
        print("[!] `sudo` not found; privileged steps (--deep arp-scan / OS detect) will run unprivileged or skip.")
        return False
    print(f"[*] Authenticating `sudo` upfront via {sudo_bin} (only used for arp-scan and minimal nmap -O)...")
    try:
        proc = subprocess.run([sudo_bin, "-v"])
        return proc.returncode == 0
    except OSError as exc:
        print(f"[!] `sudo -v` failed: {exc}")
        return False


def _build_privileged_cmd(base_cmd: List[str], use_sudo: bool) -> List[str]:
    """Prefix a validated scanner binary with `/usr/bin/sudo` when running as non-root."""
    if os.geteuid() == 0 or not use_sudo:
        return base_cmd
    sudo_bin = _resolve_sudo_bin()
    if not sudo_bin:
        return base_cmd
    safe_bin = _validate_privileged_bin(base_cmd[0])
    print(f"    [sudo] Elevating {safe_bin} via {sudo_bin}")
    return [sudo_bin, safe_bin, *base_cmd[1:]]


def _run_with_heartbeat(
    cmd: List[str],
    label: str,
    timeout_sec: int,
    interval_sec: int = 10,
) -> subprocess.CompletedProcess[str]:
    """
    Run a command capturing stdout/stderr while printing periodic elapsed-time
    heartbeats so the user knows the step is still active and not hung.
    """
    start = time.monotonic()
    stop_event = threading.Event()

    def _heartbeat() -> None:
        while not stop_event.wait(interval_sec):
            elapsed = int(time.monotonic() - start)
            print(f"    [{label}] still running... ({elapsed}s elapsed)", flush=True)

    t = threading.Thread(target=_heartbeat, daemon=True)
    t.start()
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_sec)
    finally:
        stop_event.set()
        t.join(timeout=1.0)


def _run_streaming_nmap(
    cmd: List[str],
    label: str,
    timeout_sec: int,
) -> Tuple[int, str]:
    """
    Run an unprivileged Nmap command with `-oX <tempfile>` and `--stats-every`,
    streaming live progress lines to the terminal while enforcing timeout and
    clean Ctrl+C termination.
    """
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    output_tail: List[str] = []
    start = time.monotonic()
    last_line_time = start
    stop_event = threading.Event()

    def _watchdog() -> None:
        while not stop_event.wait(5):
            now = time.monotonic()
            if now - start > timeout_sec:
                print(f"    [{label}] reached {timeout_sec}s timeout; terminating...", flush=True)
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                return
            if now - last_line_time >= 20:
                print(f"    [{label}] scanning... ({int(now - start)}s elapsed)", flush=True)

    watcher = threading.Thread(target=_watchdog, daemon=True)
    watcher.start()
    try:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.rstrip()
            if not line:
                continue
            last_line_time = time.monotonic()
            output_tail.append(line)
            if len(output_tail) > 25:
                output_tail.pop(0)
            # Surface Nmap's live stats, host discoveries, and warnings cleanly
            if any(
                tok in line
                for tok in (
                    "Stats:",
                    "Timing:",
                    "About ",
                    "Completed ",
                    "Initiating ",
                    "Nmap scan report for",
                    "WARNING:",
                    "QUITTING!",
                )
            ):
                print(f"    [{label}] {line}", flush=True)
        returncode = proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
        raise
    finally:
        stop_event.set()
        watcher.join(timeout=1.0)

    if time.monotonic() - start > timeout_sec and returncode != 0:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout_sec)

    return returncode, "\n".join(output_tail)


# ---------------------------------------------------------------------------
# Network Helpers, VLAN Detection & Validation
# ---------------------------------------------------------------------------

def _detect_interface_cidr(local_ip: str, default_iface: Optional[str] = None) -> Optional[str]:
    """Resolve the actual IPv4 CIDR (including true netmask) bound to `local_ip`."""
    try:
        if sys.platform == "darwin":
            cmd = ["ifconfig", default_iface] if (default_iface and IFACE_NAME_RE.match(default_iface)) else ["ifconfig"]
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
            pattern = re.compile(
                rf"inet\s+{re.escape(local_ip)}\s+netmask\s+(0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)"
            )
            m = pattern.search(out)
            if m:
                raw_mask = m.group(1)
                mask_str = str(ipaddress.IPv4Address(int(raw_mask, 16))) if raw_mask.startswith("0x") else raw_mask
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


def detect_local_subnet_and_gateway() -> Tuple[Optional[str], Optional[str], Optional[str], Optional[str]]:
    """
    Best-effort detection of active local IPv4 address, subnet (true netmask across
    10.x / 172.16-31.x / 192.168.x), default gateway, and interface.
    """
    local_ip = None
    gateway = None
    default_iface = None

    try:
        # UDP connect() only queries the OS routing table; zero packets are transmitted.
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
            if m_if and IFACE_NAME_RE.match(m_if.group(1)):
                default_iface = m_if.group(1)
        else:
            out = subprocess.check_output(["ip", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL)
            m_gw = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
            if m_gw:
                gateway = m_gw.group(1)
            m_if = re.search(r"dev\s+(\S+)", out)
            if m_if and IFACE_NAME_RE.match(m_if.group(1)):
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
    return local_ip, subnet, gateway, default_iface


def validate_private_target(target: str) -> ipaddress.IPv4Network:
    """Ensure target is an IPv4 RFC 1918 private address or subnet (<= /22)."""
    try:
        net = ipaddress.ip_network(target, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid CIDR or IP target '{target}': {exc}") from exc

    if not isinstance(net, ipaddress.IPv4Network):
        raise ValueError(
            f"Target '{target}' is not an IPv4 address or subnet. "
            "IPv6 hosts are discovered automatically from your local NDP cache."
        )

    if not any(net.subnet_of(rfc_net) for rfc_net in RFC1918_NETWORKS):
        raise ValueError(
            f"Target '{target}' is not inside an RFC 1918 private range "
            "(10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16). "
            "This tool is intended strictly for your own local/home network."
        )

    if net.prefixlen < MAX_IPV4_PREFIX_LEN:
        raise ValueError(
            f"Target '{target}' (/{net.prefixlen}) is broader than /{MAX_IPV4_PREFIX_LEN} "
            f"({net.num_addresses} hosts). Specify a /{MAX_IPV4_PREFIX_LEN} or narrower subnet (e.g., /24)."
        )

    return net


def parse_vlan_specs(spec_str: str) -> List[VlanInterfaceInfo]:
    """
    Parse `--vlan` spec argument: comma-separated `ID:CIDR[:Name]` entries.
    Example: `10:192.168.10.0/24:Main,20:172.16.20.0/24:IoT`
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
                f"Invalid --vlan entry '{item}'. Expected format: ID:CIDR or ID:CIDR:Name "
                "(e.g., 20:192.168.20.0/24:IoT)."
            )
        try:
            vid = int(parts[0].strip())
        except ValueError as exc:
            raise ValueError(f"Invalid VLAN ID '{parts[0]}' in --vlan.") from exc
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
# OS ARP Cache & IPv6 Neighbor Discovery (Unprivileged)
# ---------------------------------------------------------------------------

def read_os_arp_cache() -> Dict[str, str]:
    """
    Read the local OS IPv4 ARP cache without sudo (`arp -an` on macOS, `ip -4 neigh` on Linux).
    Returns mapping: { ipv4: normalized_mac }.
    """
    arp_macs: Dict[str, str] = {}
    try:
        if sys.platform == "darwin":
            out = subprocess.check_output(["arp", "-an"], text=True, stderr=subprocess.DEVNULL)
            for line in out.splitlines():
                m = re.search(r"\((\d+\.\d+\.\d+\.\d+)\)\s+at\s+([0-9a-fA-F:]+)", line)
                if m:
                    mac = _normalize_mac(m.group(2))
                    if mac and mac != "FF:FF:FF:FF:FF:FF":
                        arp_macs[m.group(1)] = mac
        else:
            out = subprocess.check_output(
                ["ip", "-4", "neigh", "show"], text=True, stderr=subprocess.DEVNULL
            )
            for line in out.splitlines():
                if "FAILED" in line or "INCOMPLETE" in line:
                    continue
                m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+.*lladdr\s+([0-9a-fA-F:]+)", line)
                if m:
                    mac = _normalize_mac(m.group(2))
                    if mac and mac != "FF:FF:FF:FF:FF:FF":
                        arp_macs[m.group(1)] = mac
    except (OSError, subprocess.SubprocessError):
        pass
    return arp_macs


def _sanitize_scoped_ipv6(raw_addr: str, expected_iface: Optional[str] = None) -> Optional[Tuple[str, str]]:
    """
    Validate an IPv6 address and optional `%interface` scope suffix.
    Returns `(sanitized_addr, scope_type)` or None if invalid/non-unicast.
    """
    if "%" in raw_addr:
        base_addr, iface = raw_addr.split("%", 1)
        if not IFACE_NAME_RE.match(iface):
            return None
        if expected_iface and iface != expected_iface:
            return None
    else:
        base_addr, iface = raw_addr, ""

    scope = _classify_ipv6_scope(base_addr)
    if not scope:
        return None

    normalized_ip = str(ipaddress.IPv6Address(base_addr))
    if scope == "link-local" and iface:
        return f"{normalized_ip}%{iface}", scope
    return normalized_ip, scope


def discover_ipv6_neighbors(interface: Optional[str] = None) -> Dict[str, Tuple[str, str]]:
    """
    Read the local OS IPv6 Neighbor Discovery (NDP) table.
    Returns mapping: { sanitized_ipv6_addr: (mac, scope_type) }.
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
                sanitized = _sanitize_scoped_ipv6(raw_addr, expected_iface=interface)
                if not sanitized:
                    continue
                clean_addr, scope = sanitized
                neighbors[clean_addr] = (_normalize_mac(raw_mac), scope)
        else:
            cmd = ["ip", "-6", "neigh", "show"]
            if interface and IFACE_NAME_RE.match(interface):
                cmd.extend(["dev", interface])
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
            for line in out.splitlines():
                if "FAILED" in line or "INCOMPLETE" in line:
                    continue
                m = re.match(r"^([0-9a-fA-F:]+)\s+dev\s+(\S+)(?:\s+lladdr\s+([0-9a-fA-F:]+))?", line)
                if not m:
                    continue
                base_addr, dev, raw_mac = m.group(1), m.group(2), m.group(3) or ""
                candidate = f"{base_addr}%{dev}" if dev else base_addr
                sanitized = _sanitize_scoped_ipv6(candidate, expected_iface=interface)
                if not sanitized:
                    continue
                clean_addr, scope = sanitized
                neighbors[clean_addr] = (_normalize_mac(raw_mac), scope)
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
# Scanner Integrations (Offline & Privilege-Separated)
# ---------------------------------------------------------------------------

def run_arp_scan(interface: Optional[str] = None, use_sudo: bool = True) -> Dict[str, Tuple[str, str]]:
    """
    Additive Layer-2 discovery using `arp-scan` (--deep only).
    Elevates only `arp-scan` via `/usr/bin/sudo`.
    Returns mapping: { ip: (mac, vendor) }.
    """
    arp_bin = shutil.which("arp-scan")
    if not arp_bin:
        print("[!] arp-scan not found in PATH; skipping Layer-2 ARP discovery.")
        return {}

    if interface and not IFACE_NAME_RE.match(interface):
        raise ValueError(f"Invalid network interface name: {interface!r}")

    base_cmd = [arp_bin, "--localnet", "--retry=2"]
    if interface:
        base_cmd.extend(["--interface", interface])

    try:
        cmd = _build_privileged_cmd(base_cmd, use_sudo=use_sudo)
    except RuntimeError as exc:
        print(f"[!] {exc}")
        return {}

    print(f"    Running: {' '.join(cmd)}", flush=True)
    try:
        proc = _run_with_heartbeat(cmd, label="arp-scan", timeout_sec=ARP_SCAN_TIMEOUT_SEC, interval_sec=10)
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

    print(f"[+] arp-scan discovered {len(results)} Layer-2 host(s).")
    return results


def run_nmap_scan(
    target_net: ipaddress.IPv4Network,
    fast: bool = False,
    extra_ips: Optional[List[str]] = None,
    timeout_sec: int = NMAP_IPV4_TIMEOUT_SEC,
) -> str:
    """
    Run unprivileged Nmap IPv4 scan with service/version detection and local `vuln`
    NSE scripts (zero external third-party calls), streaming live progress every 15s.
    """
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        raise RuntimeError(
            "nmap is not installed or not in PATH.\n"
            "Install it first (e.g., `brew install nmap` on macOS or `sudo apt install nmap` on Linux),\n"
            "or run with `--demo` to preview the interactive dashboard."
        )

    nse_scripts = ["vuln", "ssl-cert", "http-title", "upnp-info"]
    targets: List[str] = [str(target_net)]
    if extra_ips:
        for raw_ip in sorted(set(extra_ips)):
            try:
                ip_obj = ipaddress.IPv4Address(raw_ip)
            except ValueError:
                continue
            if ip_obj in target_net:
                continue
            if any(ip_obj in rfc_net for rfc_net in RFC1918_NETWORKS):
                targets.append(str(ip_obj))

    with tempfile.NamedTemporaryFile(prefix="homenet_v4_", suffix=".xml", delete=False) as tf:
        xml_tmp = Path(tf.name)

    cmd = [
        nmap_bin,
        "-sV",
        "--version-intensity", "5",
        "-T4",
        "--top-ports", "100" if fast else "1000",
        "--script", ",".join(nse_scripts),
        "--stats-every", NMAP_STATS_INTERVAL,
        "-oX", str(xml_tmp),
        "--",
        *targets,
    ]
    print(f"    Running (unprivileged): {' '.join(cmd)}", flush=True)
    try:
        rc, tail = _run_streaming_nmap(cmd, label="nmap-v4", timeout_sec=timeout_sec)
        if rc != 0:
            raise RuntimeError(f"Nmap IPv4 failed (code {rc}): {tail.splitlines()[-1] if tail else 'unknown error'}")
        return xml_tmp.read_text(encoding="utf-8", errors="replace")
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Nmap IPv4 timed out after {timeout_sec}s. Try `--fast` or scan a narrower subnet."
        ) from exc
    finally:
        xml_tmp.unlink(missing_ok=True)


def run_nmap_os_detect(
    live_ipv4_hosts: List[str],
    timeout_sec: int = NMAP_OS_DETECT_TIMEOUT_SEC,
) -> Dict[str, Tuple[str, str, str]]:
    """
    Minimal privileged Nmap pass (`sudo nmap -O`) on already-discovered live IPv4 hosts.
    No `-sV` and ZERO NSE scripts run as root.
    Returns mapping: { ip: (os_guess, mac, vendor) }.
    """
    nmap_bin = shutil.which("nmap")
    if not nmap_bin or not live_ipv4_hosts:
        return {}

    valid_ips: List[str] = []
    for raw_ip in sorted(set(live_ipv4_hosts)):
        try:
            ip_obj = ipaddress.IPv4Address(raw_ip)
        except ValueError:
            continue
        if any(ip_obj in rfc_net for rfc_net in RFC1918_NETWORKS):
            valid_ips.append(str(ip_obj))

    if not valid_ips:
        return {}

    base_cmd = [
        nmap_bin,
        "-O",
        "--osscan-guess",
        "--top-ports", "20",
        "--max-retries", "1",
        "-T4",
        "-oX", "-",
        "--",
        *valid_ips,
    ]
    try:
        cmd = _build_privileged_cmd(base_cmd, use_sudo=True)
    except RuntimeError as exc:
        print(f"[!] {exc}")
        return {}

    print(f"    Running minimal OS detection against {len(valid_ips)} live host(s) (no NSE scripts as root)...", flush=True)
    try:
        proc = _run_with_heartbeat(cmd, label="nmap-os", timeout_sec=timeout_sec, interval_sec=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[!] OS detection skipped/timed out: {exc}")
        return {}

    if proc.returncode != 0:
        err = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "unknown error"
        print(f"[!] OS detection exited with code {proc.returncode}: {err}")
        return {}

    os_results: Dict[str, Tuple[str, str, str]] = {}
    try:
        root = ET.fromstring(proc.stdout)
    except ET.ParseError:
        return {}

    for host_el in root.findall("host"):
        ip = ""
        mac = ""
        vendor = ""
        for addr_el in host_el.findall("address"):
            atype = addr_el.get("addrtype")
            if atype == "ipv4":
                ip = addr_el.get("addr", "")
            elif atype == "mac":
                mac = addr_el.get("addr", "").upper()
                vendor = addr_el.get("vendor", "")
        if not ip:
            continue
        osmatch = host_el.find("os/osmatch")
        os_guess = osmatch.get("name", "") if osmatch is not None else ""
        os_results[ip] = (os_guess, mac, vendor)

    detected_count = sum(1 for os_g, _, _ in os_results.values() if os_g)
    print(f"[+] OS detection fingerprinted {detected_count}/{len(valid_ips)} live host(s).")
    return os_results


def run_nmap_ipv6_scan(
    ipv6_targets: List[str],
    fast: bool = False,
    timeout_sec: int = NMAP_IPV6_TIMEOUT_SEC,
) -> str:
    """Run unprivileged Nmap `-6` service/version & local `vuln` scan with live progress."""
    nmap_bin = shutil.which("nmap")
    if not nmap_bin or not ipv6_targets:
        return ""

    nse_scripts = ["vuln", "ssl-cert", "http-title"]
    with tempfile.NamedTemporaryFile(prefix="homenet_v6_", suffix=".xml", delete=False) as tf:
        xml_tmp = Path(tf.name)

    cmd = [
        nmap_bin,
        "-6",
        "-sV",
        "--version-intensity", "5",
        "-T4",
        "--top-ports", "100" if fast else "200",
        "--script", ",".join(nse_scripts),
        "--stats-every", NMAP_STATS_INTERVAL,
        "-oX", str(xml_tmp),
        "--",
        *ipv6_targets,
    ]
    print(f"    Running (unprivileged): Nmap -6 against {len(ipv6_targets)} local IPv6 target(s)...", flush=True)
    try:
        rc, tail = _run_streaming_nmap(cmd, label="nmap-v6", timeout_sec=timeout_sec)
        if rc != 0:
            err = tail.splitlines()[-1] if tail else "unknown error"
            print(f"[!] Nmap IPv6 scan exited with code {rc}: {err}")
            return ""
        return xml_tmp.read_text(encoding="utf-8", errors="replace")
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"[!] Nmap IPv6 scan skipped/timed out: {exc}")
        return ""
    finally:
        xml_tmp.unlink(missing_ok=True)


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
                sanitized = _sanitize_scoped_ipv6(raw_addr)
                if sanitized:
                    ipv6_list.append(sanitized[0])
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

            try:
                port_num = int(port_el.get("portid", "0"))
            except ValueError:
                continue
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
    """Convert local Nmap NSE vulnerability/cert script output into structured Finding objects."""
    if not output:
        return

    # 1. `http-title` banner metadata (local only)
    if script_id == "http-title":
        title_line = " ".join(ln.strip() for ln in output.splitlines() if ln.strip())
        lower = title_line.lower()
        if title_line and "did not follow redirect" not in lower and "site doesn't have a title" not in lower:
            entry = f"HTTP title (port {port}): {title_line[:120]}"
            if entry not in host.firmware_info:
                host.firmware_info.append(entry)
        return

    # 2. `upnp-info` model / firmware metadata (local only)
    if script_id == "upnp-info":
        for raw_ln in output.splitlines():
            ln = raw_ln.strip()
            if any(ln.startswith(prefix) for prefix in ("Server:", "Model:", "FriendlyName:", "Manufacturer:")):
                entry = f"UPnP {ln[:140]}"
                if entry not in host.firmware_info:
                    host.firmware_info.append(entry)
        return

    # 3. `ssl-cert` expiration check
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

    # 2. Local `vuln` category scripts (look for VULNERABLE state)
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

    for addr, (mac, _scope) in ndp_map.items():
        if mac and mac in mac_to_host:
            target = mac_to_host[mac]
            if addr not in target.ipv6_addresses:
                target.ipv6_addresses.append(addr)

    for v6_host in ipv6_hosts:
        matched: Optional[HostRecord] = None
        if v6_host.mac and v6_host.mac in mac_to_host:
            matched = mac_to_host[v6_host.mac]
        else:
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
            for fi in v6_host.firmware_info:
                if fi not in matched.firmware_info:
                    matched.firmware_info.append(fi)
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
                    "Pass `--vlan ID:CIDR:Name` to audit additional router-managed VLAN subnets."
                ),
                "remediation": "If your router supports VLANs, consider separating IoT/smart-home devices from laptops and NAS.",
            })

    return notes


# ---------------------------------------------------------------------------
# Offline Per-Host Rate-Limited Nuclei Web Checks (--deep only)
# ---------------------------------------------------------------------------

def _extract_host_port_from_url(raw_url: str) -> Tuple[Optional[str], Optional[int]]:
    """Parse an exact hostname/IP and port from a Nuclei matched URL or host:port string."""
    candidate = raw_url.strip()
    if not candidate:
        return None, None
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None, None
    if port is None and parsed.scheme in ("http", "https"):
        port = 443 if parsed.scheme == "https" else 80
    return host, port


def run_nuclei_scan(hosts: List[HostRecord]) -> None:
    """
    Offline, per-host rate-limited web/IoT checks using `nuclei` (--deep only).
    Disables all external calls (`-ni` no Interactsh/OAST, `-duc` no update checks)
    and runs one device at a time at <= NUCLEI_RATE_LIMIT_PER_HOST req/s with live progress.
    """
    nuclei_bin = shutil.which("nuclei")
    if not nuclei_bin:
        print("[!] nuclei not found in PATH; skipping web/IoT template checks.")
        return

    # Group web URLs by host so rate limit is strictly per device
    host_targets: List[Tuple[HostRecord, List[Tuple[str, int]]]] = []
    for host in hosts:
        host_literal = f"[{host.ip.split('%', 1)[0]}]" if ":" in host.ip else host.ip
        urls: List[Tuple[str, int]] = []
        seen_urls: Set[str] = set()
        for svc in host.services:
            if svc.name in ("http", "https", "http-proxy", "ssl/http") or svc.port in (80, 443, 8080, 8443, 5000, 5001):
                scheme = "https" if ("https" in svc.name or "ssl" in svc.name or svc.port in (443, 8443, 5001)) else "http"
                url = f"{scheme}://{host_literal}:{svc.port}"
                if url not in seen_urls:
                    seen_urls.add(url)
                    urls.append((url, svc.port))
        if urls:
            host_targets.append((host, urls))

    if not host_targets:
        print("[*] No HTTP/HTTPS services found for Nuclei checks.")
        return

    print(
        f"    Checking {len(host_targets)} web-enabled device(s) offline "
        f"(<= {NUCLEI_RATE_LIMIT_PER_HOST} req/s per device, max {NUCLEI_HOST_TIMEOUT_SEC}s/device, -ni -duc)...",
        flush=True,
    )

    total_added = 0
    for idx, (host, urls) in enumerate(host_targets, start=1):
        ports_label = ", ".join(str(p) for _, p in urls)
        print(
            f"    [nuclei {idx}/{len(host_targets)}] {host.hostname or host.ip} ({host.ip}) "
            f"port(s) {ports_label}...",
            flush=True,
        )
        cmd = [
            nuclei_bin,
            "-jsonl",
            "-silent",
            "-ni",   # Disable Interactsh / OAST external callbacks
            "-duc",  # Disable automatic template/version update checks
            "-rl", str(NUCLEI_RATE_LIMIT_PER_HOST),
            "-c", str(NUCLEI_CONCURRENCY),
            "-severity", "medium,high,critical",
            "-tags", "cve,misconfig,exposure,panel",
            "-exclude-tags", "dos,fuzz,intrusive,bruteforce",
        ]

        start = time.monotonic()
        stop_event = threading.Event()
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        def _hb() -> None:
            while not stop_event.wait(15):
                elapsed = int(time.monotonic() - start)
                print(
                    f"      [nuclei {idx}/{len(host_targets)}] still checking {host.ip}... ({elapsed}s/{NUCLEI_HOST_TIMEOUT_SEC}s)",
                    flush=True,
                )

        hb_thread = threading.Thread(target=_hb, daemon=True)
        hb_thread.start()
        stdout_data = ""
        stderr_data = ""
        timed_out = False
        try:
            stdout_data, stderr_data = proc.communicate(
                input="\n".join(u for u, _ in urls) + "\n",
                timeout=NUCLEI_HOST_TIMEOUT_SEC,
            )
        except subprocess.TimeoutExpired:
            timed_out = True
            proc.terminate()
            try:
                stdout_data, stderr_data = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                stdout_data, stderr_data = proc.communicate()
        except KeyboardInterrupt:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
            raise
        finally:
            stop_event.set()
            hb_thread.join(timeout=1.0)

        if stderr_data and "no templates" in stderr_data.lower():
            print("    [!] Nuclei has no local templates cached. Run `nuclei -ut` once to download them for offline use.")
            return

        host_added = 0
        for line in stdout_data.splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            matched_at = item.get("matched-at", "") or item.get("host", "")
            matched_ip, matched_port = _extract_host_port_from_url(matched_at)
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
                    port=matched_port or urls[0][1],
                    ip_version="ipv6" if (matched_ip and ":" in matched_ip) else "ipv4",
                )
            )
            host_added += 1
            total_added += 1

        status_note = f" (capped at {NUCLEI_HOST_TIMEOUT_SEC}s)" if timed_out else f" ({int(time.monotonic() - start)}s)"
        print(f"      -> {host_added} finding(s){status_note}", flush=True)

    print(f"[+] Nuclei added {total_added} total web/IoT finding(s).")


# ---------------------------------------------------------------------------
# Opt-In Online Enrichment (ONLY called when `--online` is passed)
# Sends ONLY generic product/version CPEs — never IPs, MACs, or hostnames.
# ---------------------------------------------------------------------------

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EOL_API_BASE = "https://endoflife.date/api/v1/products"

# Map lowercase product/OS keywords -> endoflife.date product slug
EOL_PRODUCT_MAP: Dict[str, str] = {
    "debian": "debian",
    "ubuntu": "ubuntu",
    "openssh": "openssh",
    "nginx": "nginx",
    "apache httpd": "apache",
    "postgresql": "postgresql",
    "mysql": "mysql",
    "mariadb": "mariadb",
    "redis": "redis",
    "mongodb": "mongodb",
    "python": "python",
    "docker": "docker-engine",
    "mosquitto": "eclipse-mosquitto",
    "openssl": "openssl",
    "php": "php",
    "node.js": "nodejs",
    "samba": "samba",
    "proxmox": "proxmox-ve",
    "openwrt": "openwrt",
    "pfsense": "pfsense",
    "opnsense": "opnsense",
    "synology dsm": "synology-dsm",
    "macos": "macos",
}


def _parse_cvss_to_severity(cvss: Optional[float]) -> str:
    if cvss is None:
        return "INFO"
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    return "LOW"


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
        return None  # Skip versionless CPEs to avoid noisy false positives
    part = parts[0] if parts[0] in ("a", "h", "o") else "a"
    padded = (parts[1:7] + ["*"] * 6)[:6]
    escaped = [_escape_cpe23_component(p) for p in padded]
    return f"cpe:2.3:{part}:{':'.join(escaped)}:*:*:*:*"


def _query_nvd_cpe(cpe23: str) -> List[Tuple[str, Optional[float], str]]:
    """Query NIST NVD 2.0 API for up to 5 CVEs matching a generic CPE 2.3 string."""
    url = f"{NVD_API_URL}?" + urllib.parse.urlencode({"cpeName": cpe23, "resultsPerPage": 5})
    req = urllib.request.Request(url, headers={"User-Agent": "HomeNetInventoryVisualizer/3.2"})
    try:
        with urllib.request.urlopen(req, timeout=ONLINE_HTTP_TIMEOUT_SEC) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        print(f"    [!] NVD lookup skipped for {cpe23}: {exc}", flush=True)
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
                    try:
                        cvss = float(raw_score)
                    except (TypeError, ValueError):
                        cvss = None
                    break
        if cve_id and (cvss is None or cvss >= 4.0):
            matches.append((cve_id, cvss, desc))
    return matches


def enrich_with_nvd_api(hosts: List[HostRecord], max_cpes: int = NVD_MAX_CPES) -> int:
    """Query NIST NVD 2.0 API for unique versioned CPEs discovered by Nmap `-sV`."""
    unique_cpes: List[str] = []
    for host in hosts:
        for svc in host.services:
            for cpe in svc.cpes:
                cpe23 = _nmap_cpe_to_23(cpe)
                if cpe23 and cpe23 not in unique_cpes:
                    unique_cpes.append(cpe23)

    if not unique_cpes:
        print("    [*] No versioned CPE strings detected by Nmap; skipping NVD lookup.")
        return 0

    to_query = unique_cpes[:max_cpes]
    print(f"    Querying {len(to_query)} unique CPE(s) against NIST NVD 2.0 (generic product/version only)...", flush=True)
    seen_cpes: Dict[str, List[Tuple[str, Optional[float], str]]] = {}
    for idx, cpe23 in enumerate(to_query, start=1):
        print(f"    [nvd {idx}/{len(to_query)}] {cpe23}", flush=True)
        seen_cpes[cpe23] = _query_nvd_cpe(cpe23)
        if idx < len(to_query):
            time.sleep(NVD_RATE_LIMIT_DELAY_SEC)

    added = 0
    for host in hosts:
        existing_cves = {f.cve_id for f in host.findings if f.cve_id}
        for svc in host.services:
            for cpe in svc.cpes:
                cpe23 = _nmap_cpe_to_23(cpe)
                if not cpe23 or cpe23 not in seen_cpes:
                    continue
                for cve_id, cvss, desc in seen_cpes[cpe23]:
                    if cve_id in existing_cves:
                        continue
                    existing_cves.add(cve_id)
                    score_label = f" (CVSS {cvss:.1f})" if cvss is not None else ""
                    host.findings.append(
                        Finding(
                            source="nvd-api",
                            severity=_parse_cvss_to_severity(cvss),
                            title=f"{cve_id}{score_label}",
                            description=(desc or f"Matched CPE {cpe23} in NIST NVD.")[:260],
                            remediation="Update the service or device firmware to a version that patches this CVE.",
                            port=svc.port,
                            cve_id=cve_id,
                            cvss=cvss,
                            ip_version=svc.ip_version,
                        )
                    )
                    added += 1

    print(f"[+] NVD API added {added} CVE finding(s).")
    return added


def _load_cisa_kev_catalog(cache_path: Path = KEV_CACHE_PATH) -> Dict[str, Dict[str, Any]]:
    """
    Load CISA Known Exploited Vulnerabilities (KEV) catalog from local cache,
    refreshing from cisa.gov when missing or older than KEV_CACHE_MAX_AGE_DAYS.
    """
    needs_download = True
    if cache_path.is_file():
        age_sec = time.time() - cache_path.stat().st_mtime
        if age_sec < KEV_CACHE_MAX_AGE_DAYS * 86400:
            needs_download = False

    if needs_download:
        print(f"    Downloading CISA KEV catalog (cached at {cache_path} for {KEV_CACHE_MAX_AGE_DAYS} days)...", flush=True)
        req = urllib.request.Request(CISA_KEV_URL, headers={"User-Agent": "HomeNetInventoryVisualizer/3.2"})
        try:
            with urllib.request.urlopen(req, timeout=ONLINE_HTTP_TIMEOUT_SEC) as resp:
                raw_bytes = resp.read()
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = cache_path.with_suffix(".tmp")
            tmp_path.write_bytes(raw_bytes)
            tmp_path.replace(cache_path)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"    [!] Could not refresh CISA KEV catalog: {exc}", flush=True)
            if not cache_path.is_file():
                return {}
            print("    [*] Falling back to existing local CISA KEV cache.", flush=True)
    else:
        print(f"    Using cached CISA KEV catalog: {cache_path}", flush=True)

    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        vulns = data.get("vulnerabilities", [])
        return {str(v.get("cveID", "")): v for v in vulns if v.get("cveID")}
    except (OSError, json.JSONDecodeError) as exc:
        print(f"    [!] Failed to parse CISA KEV cache: {exc}", flush=True)
        return {}


def enrich_with_cisa_kev(hosts: List[HostRecord], cache_path: Path = KEV_CACHE_PATH) -> int:
    """Flag any discovered CVE that appears in CISA's Known Exploited Vulnerabilities catalog."""
    all_cves = {f.cve_id for h in hosts for f in h.findings if f.cve_id}
    if not all_cves:
        print("    [*] No CVE IDs found on hosts; skipping CISA KEV cross-reference.")
        return 0

    kev_map = _load_cisa_kev_catalog(cache_path)
    if not kev_map:
        return 0

    matched_count = 0
    for host in hosts:
        for finding in host.findings:
            if not finding.cve_id or finding.cve_id not in kev_map:
                continue
            entry = kev_map[finding.cve_id]
            finding.is_kev = True
            finding.severity = "CRITICAL"
            if not finding.title.startswith("[KEV]"):
                finding.title = f"[KEV] {finding.title}"
            req_action = str(entry.get("requiredAction", "")).strip()
            if req_action and "CISA KEV" not in finding.remediation:
                finding.remediation = f"CISA KEV (actively exploited): {req_action}"
            matched_count += 1

    print(f"[+] CISA KEV check ({len(kev_map)} catalog entries): {matched_count} actively exploited CVE match(es).")
    return matched_count


def _extract_version_tuple(ver_str: str) -> Tuple[int, ...]:
    """Extract numeric version tuple (e.g. '8.2p1' -> (8, 2, 1)) for loose comparisons."""
    nums = re.findall(r"\d+", ver_str)
    return tuple(int(n) for n in nums[:4]) if nums else ()


def _match_eol_product(product_text: str) -> Optional[Tuple[str, str]]:
    """Return `(matched_label, eol_slug)` if `product_text` matches a known endoflife.date product."""
    lower = product_text.lower()
    for keyword, slug in EOL_PRODUCT_MAP.items():
        if keyword in lower:
            return keyword, slug
    return None


def _parse_eol_releases(data: Any) -> List[Dict[str, Any]]:
    """Normalize endoflife.date API v1 or v0 JSON payload into a list of release dicts."""
    if isinstance(data, list):
        return [r for r in data if isinstance(r, dict)]
    if isinstance(data, dict):
        result = data.get("result")
        if isinstance(result, dict) and isinstance(result.get("releases"), list):
            return [r for r in result["releases"] if isinstance(r, dict)]
        if isinstance(data.get("releases"), list):
            return [r for r in data["releases"] if isinstance(r, dict)]
    return []


def _query_endoflife(slug: str) -> List[Dict[str, Any]]:
    """Fetch release lifecycle info from endoflife.date for a single product slug."""
    url = f"{EOL_API_BASE}/{urllib.parse.quote(slug)}.json"
    req = urllib.request.Request(url, headers={"User-Agent": "HomeNetInventoryVisualizer/3.2"})
    try:
        with urllib.request.urlopen(req, timeout=ONLINE_HTTP_TIMEOUT_SEC) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return _parse_eol_releases(data)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        print(f"    [!] endoflife.date lookup skipped for '{slug}': {exc}", flush=True)
        return []


def _evaluate_eol_release(
    releases: List[Dict[str, Any]],
    detected_version: str,
    today: Optional[dt.date] = None,
) -> Optional[Tuple[str, str, str]]:
    """
    Compare `detected_version` against endoflife.date releases.
    Returns `(severity, summary_title_suffix, remediation_detail)` or None if up-to-date/unmatched.
    """
    if not releases or not detected_version:
        return None
    ref_date = today or dt.date.today()
    m_ver = re.match(r"(\d+(?:\.\d+)*)", detected_version.strip())
    if not m_ver:
        return None
    clean_ver = m_ver.group(1)

    matched_rel: Optional[Dict[str, Any]] = None
    best_len = -1
    for rel in releases:
        cycle = str(rel.get("name") or rel.get("cycle") or "").strip()
        if not cycle:
            continue
        if clean_ver == cycle or clean_ver.startswith(f"{cycle}."):
            if len(cycle) > best_len:
                matched_rel = rel
                best_len = len(cycle)

    if not matched_rel:
        return None

    # Determine EOL status
    eol_date_str = str(matched_rel.get("eolFrom") or matched_rel.get("eol") or "").strip()
    is_eol = False
    if matched_rel.get("isEol") is True or matched_rel.get("isMaintained") is False:
        is_eol = True
    elif isinstance(matched_rel.get("eol"), bool) and matched_rel["eol"] is True:
        is_eol = True
    elif re.match(r"^\d{4}-\d{2}-\d{2}$", eol_date_str):
        try:
            if dt.date.fromisoformat(eol_date_str) < ref_date:
                is_eol = True
        except ValueError:
            pass

    latest_field = matched_rel.get("latest")
    latest_in_cycle = str(latest_field.get("name") if isinstance(latest_field, dict) else (latest_field or "")).strip()

    # Find newest overall cycle for upgrade hint
    newest_cycle = ""
    if releases:
        newest_cycle = str(releases[0].get("name") or releases[0].get("cycle") or "").strip()

    if is_eol:
        since = f" (EOL {eol_date_str})" if re.match(r"^\d{4}-\d{2}-\d{2}$", eol_date_str) else " (EOL)"
        upgrade = f" Upgrade to a supported release (latest cycle: {newest_cycle})." if newest_cycle else ""
        return "HIGH", f"End-of-Life{since}", f"Version {detected_version} is no longer receiving security updates.{upgrade}"

    if latest_in_cycle:
        det_t = _extract_version_tuple(detected_version)
        lat_t = _extract_version_tuple(latest_in_cycle)
        if det_t and lat_t and det_t < lat_t:
            return (
                "LOW",
                f"Outdated Patch (latest: {latest_in_cycle})",
                f"Version {detected_version} is behind latest patch {latest_in_cycle} in its release cycle. Apply updates when convenient.",
            )

    return None


def enrich_with_endoflife(hosts: List[HostRecord]) -> int:
    """Check recognized OS/service versions against endoflife.date (generic product slug only)."""
    candidates: List[Tuple[HostRecord, str, str, str, Optional[int], str]] = []
    slugs_needed: List[str] = []

    for host in hosts:
        for svc in host.services:
            if not svc.product or not svc.version:
                continue
            hit = _match_eol_product(svc.product)
            if hit:
                _kw, slug = hit
                candidates.append((host, svc.product, svc.version, slug, svc.port, svc.ip_version))
                if slug not in slugs_needed:
                    slugs_needed.append(slug)

        if host.os_guess:
            hit = _match_eol_product(host.os_guess)
            if hit:
                _kw, slug = hit
                m_os_ver = re.search(r"(\d+(?:\.\d+)*)", host.os_guess)
                if m_os_ver:
                    candidates.append((host, slug, m_os_ver.group(1), slug, None, "ipv4"))
                    if slug not in slugs_needed:
                        slugs_needed.append(slug)

    if not slugs_needed:
        print("    [*] No recognized endoflife.date OS/service products detected; skipping.")
        return 0

    print(f"    Checking {len(slugs_needed)} product lifecycle(s) on endoflife.date...", flush=True)
    cache: Dict[str, List[Dict[str, Any]]] = {}
    for slug in slugs_needed:
        print(f"    [eol] {slug}", flush=True)
        cache[slug] = _query_endoflife(slug)

    added = 0
    for host, display_name, version, slug, port, ip_ver in candidates:
        res = _evaluate_eol_release(cache.get(slug, []), version)
        if not res:
            continue
        sev, suffix, rem = res
        title = f"{display_name} {version} — {suffix}"
        if any(f.source == "endoflife" and f.title == title for f in host.findings):
            continue
        host.findings.append(
            Finding(
                source="endoflife",
                severity=sev,
                title=title,
                description=f"Detected {display_name} {version}" + (f" on port {port}" if port else " (OS guess)") + f" checked against endoflife.date ({slug}).",
                remediation=rem,
                port=port,
                ip_version=ip_ver,
            )
        )
        added += 1

    print(f"[+] endoflife.date added {added} EOL/outdated-version finding(s).")
    return added


# ---------------------------------------------------------------------------
# Demo Dataset (with IPv4, IPv6, and VLAN examples)
# ---------------------------------------------------------------------------

def build_demo_dataset() -> Tuple[str, List[HostRecord], List[VlanInterfaceInfo], List[Dict[str, str]]]:
    """Create a realistic sample home network dataset showcasing IPv4, IPv6, and VLAN auditing."""
    subnet = "192.168.10.0/24"
    vlans = [
        VlanInterfaceInfo(10, "vlan10", "en0", "192.168.10.0/24", "Main LAN", "os-detected"),
        VlanInterfaceInfo(20, "vlan20", "en0", "172.16.20.0/24", "IoT VLAN", "user-configured"),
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
            firmware_info=["HTTP title (port 80): ASUS Wireless Router RT-AX88U", "UPnP Server: Linux/4.19 UPnP/1.1 MiniUPnPd/2.1"],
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
            firmware_info=["HTTP title (port 80): ASUS Wireless Router RT-AX88U", "UPnP Server: Linux/4.19 UPnP/1.1 MiniUPnPd/2.1"],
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
            ip="172.16.20.24",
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
                Finding("nmap-vuln", "CRITICAL", "[KEV] NSE http-vuln-cve2021-36260 (CVE-2021-36260)",
                        "Command injection vulnerability in legacy IP camera web server.",
                        "CISA KEV (actively exploited): Upgrade camera firmware immediately or replace unsupported hardware.",
                        port=80, cve_id="CVE-2021-36260", is_kev=True),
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
            firmware_info=["HTTP title (port 80): ASUS Wireless Router RT-AX88U", "UPnP Server: Linux/4.19 UPnP/1.1 MiniUPnPd/2.1"],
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
            firmware_info=["HTTP title (port 80): ASUS Wireless Router RT-AX88U", "UPnP Server: Linux/4.19 UPnP/1.1 MiniUPnPd/2.1"],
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
            ip="172.16.20.60",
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
            "detail": "Main LAN (VLAN 10, 192.168.10.0/24) and IoT VLAN (VLAN 20, 172.16.20.0/24) separate personal devices from smart-home hardware.",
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
        "schema_version": "3.1",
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
                "firmware_info": h.firmware_info,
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

    json_path = output_dir / "network_inventory.json"
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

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
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)

    parser = argparse.ArgumentParser(
        description="Offline local-network scanner (IPv4 + IPv6 by default, optional --vlan and --deep) for the standalone dashboard."
    )
    parser.add_argument(
        "--target",
        help=f"Override auto-detected private IPv4 RFC 1918 subnet (max /{MAX_IPV4_PREFIX_LEN}, e.g., 192.168.1.0/24).",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Faster scan (top 100 TCP ports instead of top 1000).",
    )
    parser.add_argument(
        "--no-ipv6",
        action="store_true",
        help="Skip IPv6 neighbor discovery and scanning (IPv4 only).",
    )
    parser.add_argument(
        "--vlan",
        nargs="?",
        const="",
        default=None,
        metavar="SPEC",
        help=(
            "Audit VLAN configuration & segmentation. Use bare `--vlan` to inspect local OS 802.1Q "
            "interfaces, or pass `ID:CIDR[:Name],...` to also scan router-managed VLANs "
            "(e.g., 10:192.168.10.0/24:Main,20:172.16.20.0/24:IoT)."
        ),
    )
    parser.add_argument(
        "--deep",
        action="store_true",
        help=(
            "Privilege-separated deep scan (still LAN-only): runs `sudo arp-scan`, unprivileged Nmap `-sV --script vuln`, "
            "minimal `sudo nmap -O` on live IPs only, and offline rate-limited `nuclei` (if installed)."
        ),
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help=(
            "Opt-in WAN lookups: NIST NVD 2.0 API, CISA KEV catalog (cached locally for 7 days), "
            "and endoflife.date. Sends ONLY generic product/version strings (never IPs, MACs, or hostnames)."
        ),
    )
    parser.add_argument(
        "--open",
        dest="open_browser",
        action="store_true",
        help="Automatically open `dashboard.html` in your default browser when done.",
    )
    parser.add_argument(
        "--output-dir",
        default=str(Path(__file__).resolve().parent),
        help="Directory for `network_inventory.json`, `report_data.js`, and dashboard assets.",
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
            "    Run as your standard user instead; `--deep` elevates only `arp-scan` and minimal `nmap -O`."
        )

    tools_used: List[str] = []
    vlans: List[VlanInterfaceInfo] = []
    segmentation_notes: List[Dict[str, str]] = []
    ipv6_enabled = not args.no_ipv6
    vlan_enabled = args.vlan is not None

    if args.demo:
        subnet, hosts, vlans, segmentation_notes = build_demo_dataset()
        tools_used = ["demo-data", "nmap-vuln (simulated)", "vlan-audit", "hygiene-baseline"]
        ipv6_enabled = True
        vlan_enabled = True
        print(f"[*] Generating v3 demo dataset for {subnet} ({len(hosts)} simulated devices, {len(vlans)} VLANs)...")
    else:
        local_ip, detected_subnet, gateway_ip, default_iface = detect_local_subnet_and_gateway()
        subnet = args.target or detected_subnet
        if not subnet:
            print("[!] Could not auto-detect your local subnet. Please pass --target (e.g., --target 192.168.1.0/24).")
            return 1

        # If auto-detected subnet is broader than /22 (e.g., a /16 router DHCP mask), narrow to local /24
        if not args.target and local_ip:
            try:
                auto_net = ipaddress.ip_network(subnet, strict=False)
                if isinstance(auto_net, ipaddress.IPv4Network) and auto_net.prefixlen < MAX_IPV4_PREFIX_LEN:
                    narrowed = str(ipaddress.IPv4Network(f"{local_ip}/24", strict=False))
                    print(
                        f"[!] Auto-detected subnet {subnet} is broader than /{MAX_IPV4_PREFIX_LEN}; "
                        f"narrowing to local {narrowed} (pass --target to override)."
                    )
                    subnet = narrowed
            except ValueError:
                pass

        try:
            target_net = validate_private_target(subnet)
            subnet = str(target_net)
        except ValueError as exc:
            print(f"[!] {exc}")
            return 1

        # Plan all visible steps upfront
        planned_steps: List[str] = []
        if vlan_enabled:
            planned_steps.append("VLAN inspection")
        if args.deep:
            planned_steps.append("sudo arp-scan (L2 discovery)")
        planned_steps.append(f"Unprivileged IPv4 Nmap ({'top 100' if args.fast else 'top 1000'} ports + local vuln)")
        if args.deep:
            planned_steps.append("Minimal sudo nmap -O (live IPs only)")
        if ipv6_enabled:
            planned_steps.append("IPv6 NDP + unprivileged Nmap -6")
        planned_steps.append("Hygiene & risk analysis")
        if args.deep:
            planned_steps.append(f"Offline Nuclei (<= {NUCLEI_RATE_LIMIT_PER_HOST} req/s/host)")
        if args.online:
            planned_steps.append("NIST NVD 2.0 CVE lookup")
            planned_steps.append("CISA KEV cross-reference")
            planned_steps.append("endoflife.date version check")

        print(f"[*] Target subnet : {subnet}" + (f" (gateway: {gateway_ip})" if gateway_ip else ""))
        print(
            f"[*] Scan mode     : {'DEEP' if args.deep else 'STANDARD'}{' (fast)' if args.fast else ''} | "
            f"IPv6: {'ON' if ipv6_enabled else 'OFF'} | VLAN: {'ON' if vlan_enabled else 'OFF'} | "
            f"External calls: {'NVD + CISA KEV + endoflife.date (--online)' if args.online else 'NONE (LAN-only)'}"
        )
        print(f"[*] Planned steps : {' -> '.join(planned_steps)}")

        sudo_ready = False
        if args.deep:
            sudo_ready = _preauth_sudo()

        step_num = 0
        total_steps = len(planned_steps)

        def next_step(label: str) -> None:
            nonlocal step_num
            step_num += 1
            print(f"\n[{step_num}/{total_steps}] {label}...", flush=True)

        # Step: Optional VLAN inspection
        if vlan_enabled:
            next_step("Inspecting local 802.1Q VLAN interfaces & specs")
            vlans.extend(detect_local_vlan_interfaces())
            try:
                configured_vlans = parse_vlan_specs(args.vlan or "")
            except ValueError as exc:
                print(f"[!] {exc}")
                return 1
            existing_vids = {v.vlan_id for v in vlans}
            for cv in configured_vlans:
                if cv.vlan_id not in existing_vids:
                    vlans.append(cv)
                    existing_vids.add(cv.vlan_id)
            print(f"[+] VLAN interfaces/specs tracked: {len(vlans)}")
            tools_used.append("vlan-audit")

        primary_vlan_id: Optional[int] = None
        primary_vlan_name = ""
        for v in vlans:
            if v.subnet == subnet:
                primary_vlan_id = v.vlan_id
                primary_vlan_name = v.name
                break

        # Step: Optional Layer-2 ARP discovery (--deep)
        arp_map: Dict[str, Tuple[str, str]] = {}
        if args.deep:
            next_step("Running Layer-2 ARP discovery (`sudo arp-scan`)")
            if sudo_ready:
                try:
                    arp_map = run_arp_scan(default_iface, use_sudo=True)
                except ValueError as exc:
                    print(f"[!] {exc}")
                    return 1
                if arp_map:
                    tools_used.append("arp-scan")
            else:
                print("[!] Skipping sudo arp-scan because sudo authentication was not completed.")

        # Step: Primary IPv4 Nmap scan (ALWAYS unprivileged — no NSE scripts as root!)
        next_step(f"Running unprivileged IPv4 Nmap scan + local `vuln` scripts on {subnet}")
        try:
            xml_data = run_nmap_scan(
                target_net=target_net,
                fast=args.fast,
                extra_ips=list(arp_map.keys()) if arp_map else None,
            )
        except RuntimeError as exc:
            print(f"[!] {exc}")
            return 1

        tools_used.append("nmap-ipv4-vuln")
        try:
            hosts = parse_nmap_xml(
                xml_data,
                gateway_ip=gateway_ip,
                ip_version="ipv4",
                vlan_id=primary_vlan_id,
                vlan_name=primary_vlan_name,
            )
        except RuntimeError as exc:
            print(f"[!] {exc}")
            return 1
        print(f"[+] IPv4 Nmap discovered {len(hosts)} active host(s).")

        # Scan additional VLAN subnets if configured or OS-detected
        known_ips = {h.ip for h in hosts}
        for v in vlans:
            if not v.subnet or v.subnet == subnet:
                continue
            try:
                v_net = validate_private_target(v.subnet)
                print(f"[*] Scanning additional VLAN {v.vlan_id} ({v.name}): {v_net}")
                v_xml = run_nmap_scan(target_net=v_net, fast=args.fast)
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

        # Merge MAC/vendor from arp-scan (--deep) and unprivileged OS ARP cache (always)
        os_arp_macs = read_os_arp_cache()
        for h in hosts:
            if h.ip in arp_map:
                mac, vendor = arp_map[h.ip]
                h.mac = h.mac or mac
                h.vendor = h.vendor or vendor
            if not h.mac and h.ip in os_arp_macs:
                h.mac = os_arp_macs[h.ip]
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

        # Step: Minimal privileged OS detection pass (--deep, live IPv4 IPs only, ZERO NSE scripts)
        if args.deep:
            next_step("Running minimal OS fingerprinting (`sudo nmap -O` on live hosts only)")
            if sudo_ready:
                live_v4_ips = [h.ip for h in hosts if ":" not in h.ip]
                os_map = run_nmap_os_detect(live_v4_ips)
                if os_map:
                    tools_used.append("nmap-os-detect")
                    for h in hosts:
                        if h.ip in os_map:
                            os_g, mac, vendor = os_map[h.ip]
                            h.os_guess = h.os_guess or os_g
                            h.mac = h.mac or mac
                            h.vendor = h.vendor or vendor
            else:
                print("[!] Skipping sudo nmap -O because sudo authentication was not completed.")

        # Step: IPv6 discovery & scanning (enabled by default unless --no-ipv6)
        if ipv6_enabled:
            next_step("Discovering local IPv6 neighbors (NDP) and scanning with Nmap `-6`")
            ndp_map = discover_ipv6_neighbors(default_iface)
            v6_targets = sorted(set(ndp_map.keys()))
            print(f"[+] IPv6 neighbor discovery found {len(v6_targets)} local IPv6 address(es).")
            if v6_targets:
                v6_xml = run_nmap_ipv6_scan(ipv6_targets=v6_targets, fast=args.fast)
                try:
                    v6_hosts = parse_nmap_xml(v6_xml, ip_version="ipv6") if v6_xml else []
                except RuntimeError as exc:
                    print(f"[!] Skipping IPv6 XML parse error: {exc}")
                    v6_hosts = []
                merge_ipv6_into_hosts(hosts, v6_hosts, ndp_map)
                tools_used.append("nmap-ipv6-vuln")
            else:
                print("[*] No active IPv6 neighbors in local NDP cache; skipping Nmap `-6`.")

        # Step: Classify devices & run hygiene / IPv6 / VLAN checks
        next_step("Running device classification, hygiene, and protocol security checks")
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
                primary_vlan_id=primary_vlan_id,
            )

        # Step: Offline per-host rate-limited Nuclei (--deep only)
        if args.deep:
            next_step(f"Running offline Nuclei web/IoT checks (<= {NUCLEI_RATE_LIMIT_PER_HOST} req/s per device)")
            run_nuclei_scan(hosts)
            if shutil.which("nuclei"):
                tools_used.append("nuclei-offline")

        # Step: Opt-in online enrichment (--online only)
        if args.online:
            next_step("Querying NIST NVD 2.0 API for detected CPE versions")
            enrich_with_nvd_api(hosts)
            tools_used.append("nvd-api")

            next_step("Cross-referencing CVEs against CISA KEV catalog")
            enrich_with_cisa_kev(hosts)
            tools_used.append("cisa-kev")

            next_step("Checking OS & service lifecycles on endoflife.date")
            enrich_with_endoflife(hosts)
            tools_used.append("endoflife.date")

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
    )

    crit_high = sum(
        1 for h in hosts for f in h.findings if f.severity in ("CRITICAL", "HIGH")
    )
    print("\n[+] Scan complete!")
    print(f"    Devices cataloged  : {len(hosts)}")
    print(f"    IPv6-capable hosts : {sum(1 for h in hosts if h.ipv6_addresses)}")
    print(f"    VLANs tracked      : {len(vlans)}")
    print(f"    Critical/High items: {crit_high}")
    print(f"    Dashboard link     : {dashboard_path.as_uri()}")
    print(f"    Dashboard data JS  : {data_js_path}")
    print(f"    JSON inventory     : {json_path}")

    if args.open_browser:
        if os.geteuid() == 0:
            print("[!] Skipping --open because script is running as root; open dashboard.html as your standard user.")
        else:
            webbrowser.open(dashboard_path.as_uri())

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user (Ctrl+C). Exiting cleanly.", flush=True)
        sys.exit(130)
