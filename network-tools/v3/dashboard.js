"use strict";

const SEV_COLOR = {
  CRITICAL: "#ff4757",
  HIGH: "#ff7f50",
  MEDIUM: "#feca57",
  LOW: "#54a0ff",
  CLEAN: "#2ed573",
  INFO: "#8fa0c9",
};

const DEVICE_ICON = {
  router: "GW",
  nas: "NAS",
  iot: "IoT",
  computer: "PC",
  phone: "MOB",
  unknown: "DEV",
};

let REPORT = window.NETWORK_REPORT || null;
let selectedIp = null;

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
}

function safeSev(s) {
  const key = String(s || "INFO").toUpperCase();
  return Object.prototype.hasOwnProperty.call(SEV_COLOR, key) ? key : "INFO";
}

function sevColor(s) {
  return SEV_COLOR[safeSev(s)] || SEV_COLOR.INFO;
}

function classifyIpv6Label(addr) {
  const lower = String(addr || "").toLowerCase();
  if (lower.startsWith("fe80:")) return "Link-Local";
  if (lower.startsWith("fc") || lower.startsWith("fd")) return "ULA";
  return "Global";
}

function renderAll() {
  if (!REPORT || !Array.isArray(REPORT.hosts)) {
    document.getElementById("summary-bar").innerHTML = "";
    document.getElementById("vlan-section").hidden = true;
    document.getElementById("topology").innerHTML =
      `<text x="410" y="260" fill="#8fa0c9" text-anchor="middle" font-size="14">No scan report loaded. Run home_network_scanner.py or click "Load JSON Report".</text>`;
    document.getElementById("inspector-body").innerHTML =
      `<p class="empty-state">Load a <code>network_inventory.json</code> file or run <code>python3 home_network_scanner.py --demo --open</code>.</p>`;
    document.getElementById("inventory-tbody").innerHTML =
      `<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:20px;">No report loaded.</td></tr>`;
    return;
  }

  document.title = `Home Network Security Map — ${REPORT.subnet || "LAN"}`;
  if (!selectedIp || !REPORT.hosts.some((h) => h.ip === selectedIp)) {
    selectedIp = REPORT.hosts.length ? REPORT.hosts[0].ip : null;
  }

  renderHeader();
  renderSummary();
  renderVlanPanel();
  populateVlanFilter();
  renderTopology();
  renderInspector();
  renderTable();
}

function renderHeader() {
  const sources = Array.isArray(REPORT.tools_used) ? REPORT.tools_used.join(", ") : "nmap";
  document.getElementById("header-meta").textContent =
    `Subnet: ${REPORT.subnet}  •  Scanned: ${REPORT.generated_at}  •  Sources: ${sources}`;

  const demoSlot = document.getElementById("demo-badge-slot");
  demoSlot.innerHTML = REPORT.demo
    ? `<span class="demo-pill">DEMO DATA — Run without --demo to scan your LAN</span>`
    : "";
}

function renderSummary() {
  const hosts = REPORT.hosts;
  const totalFindings = hosts.reduce((a, h) => a + (h.findings?.length || 0), 0);
  const critHigh = hosts.reduce(
    (a, h) => a + (h.findings || []).filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH").length,
    0
  );
  const needsAttn = hosts.filter((h) => h.max_severity === "CRITICAL" || h.max_severity === "HIGH").length;
  const ipv6Hosts = hosts.filter((h) => Array.isArray(h.ipv6_addresses) && h.ipv6_addresses.length > 0).length;
  const vlanCount = (REPORT.vlan_config && Array.isArray(REPORT.vlan_config.vlans))
    ? REPORT.vlan_config.vlans.length
    : 0;
  const cleanCount = hosts.filter((h) => !h.findings || h.findings.length === 0).length;

  const cards = [
    ["Devices Found", hosts.length, "var(--text)"],
    ["Need Urgent Action", needsAttn, needsAttn ? "var(--critical)" : "var(--clean)"],
    ["Critical / High Issues", critHigh, critHigh ? "var(--high)" : "var(--clean)"],
    ["Total Findings", totalFindings, "var(--medium)"],
    ["IPv6-Capable Hosts", ipv6Hosts, ipv6Hosts ? "var(--ipv6)" : "var(--muted)"],
    ["VLANs Tracked", vlanCount, vlanCount ? "var(--vlan)" : "var(--muted)"],
    ["Clean Devices", cleanCount, "var(--clean)"],
  ];

  document.getElementById("summary-bar").innerHTML = cards.map(([label, val, color]) => `
    <div class="stat-card">
      <div class="label">${esc(label)}</div>
      <div class="value" style="color:${color}">${esc(val)}</div>
    </div>
  `).join("");
}

function renderVlanPanel() {
  const section = document.getElementById("vlan-section");
  const cfg = REPORT.vlan_config;
  if (!cfg || !cfg.enabled) {
    section.hidden = true;
    return;
  }

  section.hidden = false;
  const vlans = Array.isArray(cfg.vlans) ? cfg.vlans : [];
  const notes = Array.isArray(cfg.segmentation_notes) ? cfg.segmentation_notes : [];

  document.getElementById("vlan-summary-meta").textContent =
    vlans.length ? `${vlans.length} VLAN(s) tracked` : "No 802.1Q VLAN interfaces detected locally";

  const vlansHtml = vlans.length
    ? vlans.map((v) => `
        <div class="vlan-item">
          <div class="vlan-item-head">
            <span>VLAN ${Number(v.vlan_id)} — ${esc(v.name || "Unnamed")}</span>
            <span class="tag-pill tag-vlan">${esc(v.source || "detected")}</span>
          </div>
          <div class="vlan-item-meta mono">
            Subnet: ${esc(v.subnet || "N/A")} • Interface: ${esc(v.interface || "—")}${v.parent_interface ? ` (parent: ${esc(v.parent_interface)})` : ""}
          </div>
        </div>
      `).join("")
    : `<div class="vlan-item"><div class="vlan-item-meta">No tagged VLAN interfaces found on this machine. Use <code>--vlans ID:CIDR:Name</code> to include router-managed VLANs.</div></div>`;

  const notesHtml = notes.map((n) => {
    const sev = safeSev(n.severity);
    return `
      <div class="finding-item b-${sev}">
        <div class="finding-title">
          <span class="badge sev-${sev}">${esc(sev)}</span>
          <span>${esc(n.title)}</span>
        </div>
        <div class="finding-desc">${esc(n.detail)}</div>
        <div class="finding-fix"><strong>Recommendation:</strong> ${esc(n.remediation)}</div>
      </div>
    `;
  }).join("");

  document.getElementById("vlan-body").innerHTML = `
    <div class="vlan-list">${vlansHtml}</div>
    <div>${notesHtml}</div>
  `;
}

function populateVlanFilter() {
  const select = document.getElementById("vlan-filter");
  const current = select.value;
  const vlanMap = new Map();

  for (const h of REPORT.hosts) {
    if (h.vlan_id !== null && h.vlan_id !== undefined) {
      vlanMap.set(String(h.vlan_id), h.vlan_name || `VLAN ${h.vlan_id}`);
    }
  }

  let options = `<option value="ALL">All VLANs</option>`;
  for (const [vid, name] of vlanMap.entries()) {
    options += `<option value="${esc(vid)}">VLAN ${esc(vid)} (${esc(name)})</option>`;
  }
  if (REPORT.hosts.some((h) => h.vlan_id === null || h.vlan_id === undefined)) {
    options += `<option value="UNTAGGED">Untagged / Flat LAN</option>`;
  }
  select.innerHTML = options;
  if ([...select.options].some((o) => o.value === current)) {
    select.value = current;
  }
}

function renderTopology() {
  const svg = document.getElementById("topology");
  const W = 820, H = 520;
  const cx = W / 2, cy = H / 2;

  const hosts = REPORT.hosts;
  if (!hosts.length) {
    svg.innerHTML = `<text x="${cx}" y="${cy}" fill="#8fa0c9" text-anchor="middle">No active hosts discovered.</text>`;
    return;
  }

  const centerHost = hosts.find((h) => h.is_gateway) || null;
  const ringHosts = hosts.filter((h) => h !== centerHost);

  const positions = new Map();
  if (centerHost) {
    positions.set(centerHost.ip, { x: cx, y: cy });
  }

  const count = ringHosts.length;
  const rx = count > 10 ? 310 : 265;
  const ry = count > 10 ? 195 : 175;
  ringHosts.forEach((h, i) => {
    const angle = (2 * Math.PI * i) / Math.max(1, count) - Math.PI / 2;
    positions.set(h.ip, {
      x: cx + rx * Math.cos(angle),
      y: cy + ry * Math.sin(angle),
    });
  });

  const htmlParts = [];
  htmlParts.push(`<ellipse cx="${cx}" cy="${cy}" rx="${rx}" ry="${ry}" fill="none" stroke="#1e2a4a" stroke-dasharray="4 6" />`);

  ringHosts.forEach((h) => {
    const p = positions.get(h.ip);
    const sev = safeSev(h.max_severity);
    const col = sevColor(sev);
    const strokeW = (sev === "CRITICAL" || sev === "HIGH") ? 2.2 : 1.3;
    const opacity = (h.ip === selectedIp) ? 0.95 : 0.45;
    htmlParts.push(`<line x1="${cx}" y1="${cy}" x2="${p.x}" y2="${p.y}" stroke="${col}" stroke-width="${strokeW}" stroke-opacity="${opacity}" />`);
  });

  if (!centerHost) {
    htmlParts.push(`
      <g>
        <circle cx="${cx}" cy="${cy}" r="26" fill="#1a233d" stroke="#7c8cff" stroke-width="2" />
        <text x="${cx}" y="${cy + 4}" fill="#e6ecff" font-size="11" font-weight="700" text-anchor="middle">LAN</text>
      </g>
    `);
  }

  hosts.forEach((h) => {
    const p = positions.get(h.ip);
    const sev = safeSev(h.max_severity);
    const col = sevColor(sev);
    const isSel = h.ip === selectedIp;
    const radius = h.is_gateway ? 28 : 23;
    const icon = DEVICE_ICON[h.device_type] || "DEV";
    const shortName = String(h.hostname || h.ip).replace(/\.local$/, "").slice(0, 18);
    const hasV6 = Array.isArray(h.ipv6_addresses) && h.ipv6_addresses.length > 0;
    const subLabel = h.vlan_id !== null && h.vlan_id !== undefined
      ? `${h.ip} • V${h.vlan_id}`
      : h.ip;

    htmlParts.push(`
      <g class="node-group" data-ip="${esc(h.ip)}">
        ${isSel ? `<circle cx="${p.x}" cy="${p.y}" r="${radius + 9}" fill="none" stroke="#ffffff" stroke-width="2" stroke-dasharray="4 3" opacity="0.85" />` : ""}
        ${(sev === "CRITICAL" || sev === "HIGH") ? `<circle cx="${p.x}" cy="${p.y}" r="${radius + 5}" fill="none" stroke="${col}" stroke-width="2" opacity="0.5" />` : ""}
        <circle class="node-core" cx="${p.x}" cy="${p.y}" r="${radius}" fill="#131a2e" stroke="${col}" stroke-width="3.5" />
        <text x="${p.x}" y="${p.y + 4}" fill="#e6ecff" font-size="11" font-weight="700" text-anchor="middle">${esc(icon)}</text>
        ${h.findings.length ? `
          <circle cx="${p.x + radius - 2}" cy="${p.y - radius + 2}" r="10" fill="${col}" />
          <text x="${p.x + radius - 2}" y="${p.y - radius + 5.5}" fill="${sev === "CRITICAL" ? "#fff" : "#0b1020"}" font-size="10" font-weight="800" text-anchor="middle">${h.findings.length}</text>
        ` : ""}
        ${hasV6 ? `
          <rect x="${p.x - radius - 8}" y="${p.y - radius - 6}" width="20" height="13" rx="4" fill="#a78bfa" />
          <text x="${p.x - radius + 2}" y="${p.y - radius + 3.5}" fill="#0b1020" font-size="8.5" font-weight="800" text-anchor="middle">v6</text>
        ` : ""}
        <text x="${p.x}" y="${p.y + radius + 15}" fill="#e6ecff" font-size="11.5" font-weight="600" text-anchor="middle">${esc(shortName)}</text>
        <text x="${p.x}" y="${p.y + radius + 28}" fill="#8fa0c9" font-size="9.5" text-anchor="middle">${esc(subLabel)}</text>
      </g>
    `);
  });

  svg.innerHTML = htmlParts.join("");
  svg.querySelectorAll(".node-group").forEach((el) => {
    el.addEventListener("click", () => {
      selectedIp = el.getAttribute("data-ip");
      renderTopology();
      renderInspector();
    });
  });
}

function renderInspector() {
  const host = REPORT.hosts.find((h) => h.ip === selectedIp);
  const titleEl = document.getElementById("inspector-title");
  const badgeEl = document.getElementById("inspector-badge");
  const bodyEl = document.getElementById("inspector-body");

  if (!host) {
    titleEl.textContent = "Device Inspector";
    badgeEl.innerHTML = "";
    bodyEl.innerHTML = `<p class="empty-state">Select a device on the map or table to view ports, IPv6 addresses, VLAN info, and remediation steps.</p>`;
    return;
  }

  const hostSev = safeSev(host.max_severity);
  titleEl.textContent = `${host.hostname} (${host.ip})`;
  badgeEl.innerHTML = `<span class="badge sev-${hostSev}">${esc(hostSev)} • Risk ${Number(host.risk_score) || 0}/100</span>`;

  const ipv6Html = (host.ipv6_addresses && host.ipv6_addresses.length)
    ? host.ipv6_addresses.map((addr) => (
        `<div><span class="mono">${esc(addr)}</span> <span class="tag-pill tag-ipv6">${esc(classifyIpv6Label(addr))}</span></div>`
      )).join("")
    : `<span class="empty-state">None detected</span>`;

  const vlanHtml = (host.vlan_id !== null && host.vlan_id !== undefined)
    ? `<span class="tag-pill tag-vlan">VLAN ${Number(host.vlan_id)}${host.vlan_name ? ` — ${esc(host.vlan_name)}` : ""}</span>`
    : `<span class="empty-state">Untagged / Default</span>`;

  const portsHtml = host.services.length
    ? host.services.map((s) => {
        const isV6 = s.ip_version === "ipv6";
        const label = s.product ? ` (${esc((s.product + " " + (s.version || "")).trim())})` : "";
        return `<span class="port-pill ${isV6 ? "port-ipv6" : ""}">${Number(s.port)}/${esc(s.protocol)}${isV6 ? " [v6]" : ""} ${esc(s.name)}${label}</span>`;
      }).join("")
    : `<span class="empty-state">No open TCP ports detected in scanned range.</span>`;

  const findingsHtml = host.findings.length
    ? host.findings.map((f) => {
        const fSev = safeSev(f.severity);
        const vTag = f.ip_version === "ipv6"
          ? `<span class="tag-pill tag-ipv6">IPv6</span>`
          : (f.ip_version === "network" ? `<span class="tag-pill tag-vlan">VLAN</span>` : "");
        return `
          <div class="finding-item b-${fSev}">
            <div class="finding-title">
              <span class="badge sev-${fSev}">${esc(fSev)}</span>
              ${vTag}
              <span>${esc(f.title)}</span>
              <span class="finding-meta">${esc(f.source)}${f.port ? ` • port ${Number(f.port)}` : ""}</span>
            </div>
            <div class="finding-desc">${esc(f.description)}</div>
            <div class="finding-fix"><strong>Recommended fix:</strong> ${esc(f.remediation)}</div>
          </div>
        `;
      }).join("")
    : `<div class="finding-item b-CLEAN">
         <div class="finding-title"><span class="badge sev-CLEAN">CLEAN</span> No vulnerabilities or risky ports flagged</div>
         <div class="finding-desc">Continue keeping firmware and OS updates enabled.</div>
       </div>`;

  bodyEl.innerHTML = `
    <div class="kv-grid">
      <div class="k">IPv4 / Primary</div><div class="mono">${esc(host.ip)}</div>
      <div class="k">IPv6 Addresses</div><div>${ipv6Html}</div>
      <div class="k">VLAN</div><div>${vlanHtml}</div>
      <div class="k">MAC Address</div><div class="mono">${esc(host.mac || "N/A")}</div>
      <div class="k">Vendor</div><div>${esc(host.vendor)}</div>
      <div class="k">OS / Firmware</div><div>${esc(host.os_guess)}</div>
      <div class="k">Device Type</div><div style="text-transform:uppercase;font-size:0.8rem;">${esc(host.device_type)}${host.is_gateway ? " (Default Gateway)" : ""}</div>
    </div>
    <h3 class="section-subhead">Open Services (${host.services.length})</h3>
    <div style="margin-bottom:14px;">${portsHtml}</div>
    <h3 class="section-subhead">Issues to Address (${host.findings.length})</h3>
    ${findingsHtml}
  `;
}

function renderTable() {
  const query = document.getElementById("search-input").value.trim().toLowerCase();
  const sev = document.getElementById("sev-filter").value;
  const vlanFilter = document.getElementById("vlan-filter").value;
  const protoFilter = document.getElementById("proto-filter").value;

  const filtered = REPORT.hosts.filter((h) => {
    const hostSev = safeSev(h.max_severity);
    if (sev === "ISSUES" && h.findings.length === 0) return false;
    if (sev !== "ALL" && sev !== "ISSUES" && hostSev !== sev) return false;

    if (vlanFilter === "UNTAGGED" && h.vlan_id !== null && h.vlan_id !== undefined) return false;
    if (vlanFilter !== "ALL" && vlanFilter !== "UNTAGGED" && String(h.vlan_id) !== vlanFilter) return false;

    if (protoFilter === "IPV6_HOSTS" && (!h.ipv6_addresses || !h.ipv6_addresses.length)) return false;
    if (protoFilter === "IPV6_ISSUES" && !(h.findings || []).some((f) => f.ip_version === "ipv6")) return false;

    if (!query) return true;
    const hay = [
      h.ip,
      ...(h.ipv6_addresses || []),
      h.hostname,
      h.vendor,
      h.mac,
      h.device_type,
      h.vlan_name || "",
      h.vlan_id !== null && h.vlan_id !== undefined ? `vlan ${h.vlan_id}` : "",
      ...(h.findings || []).map((f) => `${f.title} ${f.cve_id || ""} ${f.description}`),
    ].join(" ").toLowerCase();
    return hay.includes(query);
  });

  const tbody = document.getElementById("inventory-tbody");
  tbody.innerHTML = filtered.map((h) => {
    const hostSev = safeSev(h.max_severity);
    const topAction = h.findings.length
      ? `${h.findings[0].title} — ${h.findings[0].remediation}`
      : "No immediate action needed";
    const v6Sub = (h.ipv6_addresses && h.ipv6_addresses.length)
      ? `<div class="sub-ip mono">${esc(h.ipv6_addresses[0])}${h.ipv6_addresses.length > 1 ? ` (+${h.ipv6_addresses.length - 1})` : ""}</div>`
      : "";
    const vlanCell = (h.vlan_id !== null && h.vlan_id !== undefined)
      ? `<span class="tag-pill tag-vlan">V${Number(h.vlan_id)}</span>`
      : `<span class="empty-state">—</span>`;
    const portsList = h.services.map((s) => `${Number(s.port)}${s.ip_version === "ipv6" ? "⁶" : ""}`).join(", ") || "—";

    return `
      <tr data-ip="${esc(h.ip)}">
        <td><span class="badge sev-${hostSev}">${esc(hostSev)}</span></td>
        <td class="mono">${esc(h.ip)}${v6Sub}</td>
        <td><strong>${esc(h.hostname)}</strong> <span style="color:var(--muted);font-size:0.78rem;">(${esc(h.device_type)})</span></td>
        <td>${vlanCell}</td>
        <td>${esc(h.vendor)}</td>
        <td class="mono">${portsList}</td>
        <td>${h.findings.length}</td>
        <td style="max-width:340px;">${esc(topAction)}</td>
      </tr>
    `;
  }).join("") || `<tr><td colspan="8" style="text-align:center;color:var(--muted);padding:20px;">No matching devices.</td></tr>`;

  tbody.querySelectorAll("tr[data-ip]").forEach((row) => {
    row.addEventListener("click", () => {
      selectedIp = row.getAttribute("data-ip");
      renderTopology();
      renderInspector();
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
  });
}

document.getElementById("search-input").addEventListener("input", renderTable);
document.getElementById("sev-filter").addEventListener("change", renderTable);
document.getElementById("vlan-filter").addEventListener("change", renderTable);
document.getElementById("proto-filter").addEventListener("change", renderTable);

document.getElementById("json-file-input").addEventListener("change", (ev) => {
  const file = ev.target.files && ev.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const parsed = JSON.parse(String(reader.result || "{}"));
      if (!Array.isArray(parsed.hosts)) {
        throw new Error("JSON does not contain a `hosts` array.");
      }
      REPORT = parsed;
      selectedIp = REPORT.hosts.length ? REPORT.hosts[0].ip : null;
      renderAll();
    } catch (err) {
      alert(`Could not load JSON report: ${err.message}`);
    }
  };
  reader.readAsText(file);
});

renderAll();
