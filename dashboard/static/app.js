const SEVERITY_COLORS = {
  critical: "#a855f7",
  high: "#ef4444",
  medium: "#f59e0b",
  low: "#22c55e",
  info: "#38bdf8",
  unknown: "#64748b",
};

const PAGE_SIZE = 20;

const state = {
  charts: { severity: null, rules: null },
  pages: { events: 0, alerts: 0, iocs: 0, incidents: 0 },
};

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function formatDate(value) {
  if (!value) return "–";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString("fr-FR");
}

function severityClass(severity) {
  const normalized = String(severity || "unknown").toLowerCase();
  return SEVERITY_COLORS[normalized] ? normalized : "unknown";
}

function severityBadge(severity) {
  const normalized = String(severity || "unknown").toLowerCase();
  const cls = severityClass(normalized);
  return `<span class="badge badge-${cls}">${escapeHtml(normalized)}</span>`;
}

function statusBadge(status) {
  const normalized = String(status || "unknown").toLowerCase();
  const cls = normalized.replaceAll("_", "-");
  return `<span class="badge badge-status badge-${escapeHtml(cls)}">${escapeHtml(normalized)}</span>`;
}

function showError(message) {
  const box = document.getElementById("error-box");
  box.textContent = message;
  box.classList.remove("hidden");
}

function clearError() {
  const box = document.getElementById("error-box");
  box.classList.add("hidden");
  box.textContent = "";
}

function showModal(title, html) {
  document.getElementById("modal-title").textContent = title;
  document.getElementById("modal-body").innerHTML = html;
  document.getElementById("detail-modal").classList.remove("hidden");
}

function closeModal() {
  document.getElementById("detail-modal").classList.add("hidden");
}

function detailGrid(rows) {
  return `<dl class="detail-grid">${rows
    .map(
      ([label, value]) =>
        `<dt>${escapeHtml(label)}</dt><dd>${value}</dd>`
    )
    .join("")}</dl>`;
}

function jsonBlock(value) {
  return `<pre class="json-block">${escapeHtml(
    JSON.stringify(value ?? {}, null, 2)
  )}</pre>`;
}

async function apiGet(path, params = {}) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value === undefined || value === null) return;
    if (String(value).trim() === "") return;
    search.set(key, String(value));
  });
  const query = search.toString();
  const url = query ? `${path}?${query}` : path;
  const response = await fetch(url);
  let data = null;
  try {
    data = await response.json();
  } catch (error) {
    data = null;
  }
  if (!response.ok) {
    throw new Error((data && data.error) || `Erreur HTTP ${response.status}`);
  }
  return data;
}

async function apiPost(path, body = {}) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  let data = null;
  try {
    data = await response.json();
  } catch (error) {
    data = null;
  }
  if (!response.ok) {
    throw new Error((data && data.error) || `Erreur HTTP ${response.status}`);
  }
  return data;
}

function formParams(form) {
  const params = {};
  new FormData(form).forEach((value, key) => {
    params[key] = typeof value === "string" ? value.trim() : value;
  });
  return params;
}

function updatePagination(prefix, data) {
  const prev = document.getElementById(`${prefix}-prev`);
  const next = document.getElementById(`${prefix}-next`);
  const info = document.getElementById(`${prefix}-page-info`);
  const offset = data.offset || 0;
  const limit = data.limit || 0;
  const total = data.total || 0;
  const shown = data.items ? data.items.length : 0;
  if (total === 0) {
    info.textContent = "0 résultat";
  } else if (shown === 0) {
    info.textContent = `0 résultat affiché sur ${total}`;
  } else {
    info.textContent = `${offset + 1}–${offset + shown} sur ${total}`;
  }
  prev.disabled = offset <= 0;
  next.disabled = offset + limit >= total;
}

// ---------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------
function renderChips(containerId, items) {
  const container = document.getElementById(containerId);
  if (!items || items.length === 0) {
    container.innerHTML = '<span class="empty-state">Aucune donnée</span>';
    return;
  }
  container.innerHTML = items
    .map(
      (item) => `
        <span class="chip">
          ${escapeHtml(item.name)}
          <span class="chip-count">${escapeHtml(item.count)}</span>
        </span>`
    )
    .join("");
}

function renderRules(rules) {
  const container = document.getElementById("rules-list");
  if (!rules || rules.length === 0) {
    container.innerHTML = '<span class="empty-state">Aucune règle chargée</span>';
    return;
  }
  container.innerHTML = rules
    .map(
      (rule) => `
        <article class="rule-card">
          <div class="rule-card-header">
  <span class="rule-id">${escapeHtml(rule.rule_id)}</span>
  <span class="rule-count">${Number(rule.count) || 0} </span>
</div>
          <span class="rule-name">${escapeHtml(rule.name)}</span>
          <div class="rule-meta">
            <span>${escapeHtml(rule.mitre_attack)}</span>
            ${severityBadge(rule.severity)}
          </div>
        </article>`
    )
    .join("");
}

function renderMatchedIocs(iocs) {
  const container = document.getElementById("iocs-list");
  if (!iocs || iocs.length === 0) {
    container.innerHTML =
      '<span class="empty-state">Aucun IoC correspondant aux alertes</span>';
    return;
  }
  container.innerHTML = iocs
    .map(
      (ioc) => `
        <article class="ioc-card">
          <div class="ioc-title">
            <span>${escapeHtml(ioc.ioc_id)}</span>
            <span class="badge badge-medium">${escapeHtml(ioc.alert_count)} alerte(s)</span>
          </div>
          <span class="ioc-value">${escapeHtml(ioc.ioc_value)}</span>
          <div class="ioc-meta">
            Type : ${escapeHtml(ioc.ioc_type)} · Confiance : ${escapeHtml(ioc.confidence)}%
          </div>
          <div class="ioc-meta">
            Menace : ${escapeHtml(ioc.threat_type)} · Source : ${escapeHtml(ioc.source)}
          </div>
          <div class="ioc-meta">
            Règles : ${escapeHtml((ioc.rule_ids || []).join(", "))}
          </div>
        </article>`
    )
    .join("");
}

function renderOverviewIncidents(incidents) {
  const tbody = document.getElementById("incidents-body");
  if (!incidents || incidents.length === 0) {
    tbody.innerHTML =
      '<tr><td colspan="7" class="empty-state">Aucun incident ouvert</td></tr>';
    return;
  }
  tbody.innerHTML = incidents
    .map(
      (incident) => `
        <tr>
          <td class="mono">${escapeHtml(incident.incident_id)}</td>
          <td>${escapeHtml(incident.title)}</td>
          <td>${escapeHtml(incident.incident_type)}</td>
          <td>${severityBadge(incident.severity)}</td>
          <td>${statusBadge(incident.status)}</td>
          <td>
            <strong>${escapeHtml(incident.playbook_id)}</strong>
            ${incident.playbook_name ? `<br><span class="ioc-meta">${escapeHtml(incident.playbook_name)}</span>` : ""}
          </td>
          <td>${escapeHtml(incident.steps_count)}</td>
        </tr>`
    )
    .join("");
}

function renderOverviewAlerts(alerts) {
  const tbody = document.getElementById("alerts-body");
  if (!alerts || alerts.length === 0) {
    tbody.innerHTML =
      '<tr><td colspan="6" class="empty-state">Aucune alerte</td></tr>';
    return;
  }
  tbody.innerHTML = alerts
    .map(
      (alert) => `
        <tr>
          <td class="mono">${escapeHtml(alert.alert_id)}</td>
          <td><strong>${escapeHtml(alert.rule_id)}</strong></td>
          <td>${escapeHtml(alert.title)}</td>
          <td>${severityBadge(alert.severity)}</td>
          <td class="mono">${escapeHtml(alert.mitre_attack)}</td>
          <td>${escapeHtml(alert.host || "–")}</td>
        </tr>`
    )
    .join("");
}

function renderSeverityChart(alertsBySeverity) {
  const canvas = document.getElementById("severity-chart");
  if (!canvas) return;
  if (state.charts.severity) {
    state.charts.severity.destroy();
    state.charts.severity = null;
  }
  const labels = (alertsBySeverity || []).map((item) => item.severity);
  const values = (alertsBySeverity || []).map((item) => item.count);
  const colors = labels.map(
    (label) => SEVERITY_COLORS[String(label).toLowerCase()] || SEVERITY_COLORS.unknown
  );
  if (labels.length === 0) {
    canvas.style.display = "none";
    return;
  }
  canvas.style.display = "";
  state.charts.severity = new Chart(canvas, {
    type: "doughnut",
    data: {
      labels: labels.map((label) => label.toUpperCase()),
      datasets: [
        {
          data: values,
          backgroundColor: colors,
          borderColor: "#0f1729",
          borderWidth: 2,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: "bottom",
          labels: { color: "#e6edf7", boxWidth: 12 },
        },
      },
    },
  });
}

function renderRulesChart(rules) {
  const canvas = document.getElementById("rules-chart");
  if (!canvas) return;
  if (state.charts.rules) {
    state.charts.rules.destroy();
    state.charts.rules = null;
  }
  if (!rules || rules.length === 0) {
    canvas.style.display = "none";
    return;
  }
  canvas.style.display = "";
  state.charts.rules = new Chart(canvas, {
    type: "bar",
    data: {
      labels: rules.map((rule) => rule.rule_id),
      datasets: [
        {
          label: "Alertes",
          data: rules.map((rule) => rule.count),
          backgroundColor: rules.map((rule) =>
            SEVERITY_COLORS[String(rule.severity).toLowerCase()] || "#4f8cff"
          ),
          borderRadius: 6,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: {
          ticks: { color: "#93a4c3" },
          grid: { color: "rgba(36, 50, 83, 0.6)" },
        },
        y: {
          beginAtZero: true,
          ticks: { color: "#93a4c3", precision: 0 },
          grid: { color: "rgba(36, 50, 83, 0.6)" },
        },
      },
    },
  });
}

async function loadOverview() {
  const refreshed = await apiPost("/api/refresh");
  const data = refreshed.data;
    const banner = document.getElementById("data-source-banner");
  const label = document.getElementById("data-source-label");

  if (data.data_mode === "wazuh") {
    banner.className = "demo-banner wazuh-banner";
    label.textContent = "Wazuh connecté — événements réels (IoCs de démonstration)";
  } else {
    banner.className = "demo-banner";
    label.textContent = "Données de démonstration — logs et IoCs synthétiques";
  }
  document.getElementById("kpi-events").textContent = data.events_analyzed;
  document.getElementById("kpi-alerts").textContent = data.alerts_generated;
  document.getElementById("kpi-incidents").textContent = data.open_incident_count;
  document.getElementById("kpi-iocs").textContent = (data.iocs || []).length;
  document.getElementById("kpi-hosts").textContent = (data.hosts || []).length;
  document.getElementById("kpi-users").textContent = (data.users || []).length;
  document.getElementById("last-updated").textContent =
    `Dernière analyse : ${formatDate(data.generated_at)}`;
  document.getElementById("ioc-catalog-hint").textContent =
    `${data.ioc_catalog_count} IoC(s) chargé(s) depuis sample_iocs.json (synthétiques)`;

  renderRules(data.rules);
  renderChips("hosts-list", data.hosts);
  renderChips("users-list", data.users);
  renderMatchedIocs(data.iocs);
  renderOverviewIncidents(data.open_incidents);
  renderOverviewAlerts(data.alerts);
  renderSeverityChart(data.alerts_by_severity);
  renderRulesChart(data.rules);
}

// ---------------------------------------------------------------------
// Events Explorer
// ---------------------------------------------------------------------
async function loadEvents(offset = 0) {
  const params = formParams(document.getElementById("events-filters"));
  params.limit = PAGE_SIZE;
  params.offset = offset;
  const data = await apiGet("/api/events", params);
  state.pages.events = data.offset;
  const tbody = document.getElementById("events-list-body");
  if (!data.items || data.items.length === 0) {
    tbody.innerHTML =
      '<tr><td colspan="9" class="empty-state">Aucun événement trouvé</td></tr>';
  } else {
    tbody.innerHTML = data.items
      .map(
        (event) => `
          <tr>
            <td class="mono">${escapeHtml(formatDate(event.timestamp))}</td>
            <td>${escapeHtml(event.host)}</td>
            <td>${escapeHtml(event.username || "–")}</td>
            <td>${escapeHtml(event.event_type)}</td>
            <td class="mono">${escapeHtml(event.event_id || "–")}</td>
            <td>${escapeHtml(event.source)}</td>
            <td class="mono">${escapeHtml(event.source_ip || "–")}</td>
            <td>${severityBadge(event.severity)}</td>
            <td><button type="button" class="btn btn-small" data-action="event-detail" data-id="${escapeHtml(event.event_uid)}">Détails</button></td>
          </tr>`
      )
      .join("");
  }
  updatePagination("events", data);
}

async function showEventDetail(eventUid) {
  const event = await apiGet(`/api/events/${encodeURIComponent(eventUid)}`);
  const html = `
    ${detailGrid([
      ["Event UID", `<span class="mono">${escapeHtml(event.event_uid)}</span>`],
      ["Horodatage", escapeHtml(formatDate(event.timestamp))],
      ["Hôte", escapeHtml(event.host)],
      ["Utilisateur", escapeHtml(event.username || "–")],
      ["Type", escapeHtml(event.event_type)],
      ["Source", escapeHtml(event.source)],
      ["Event ID", escapeHtml(event.event_id || "–")],
      ["Sévérité", severityBadge(event.severity)],
      ["IP source", escapeHtml(event.source_ip || "–")],
      ["IP destination", escapeHtml(event.destination_ip || "–")],
      ["Processus", escapeHtml(event.process_name || "–")],
      ["PID", escapeHtml(event.process_id || "–")],
      ["Logon type", escapeHtml(event.logon_type || "–")],
      ["Logon ID", escapeHtml(event.logon_id || "–")],
      ["Ligne de commande", escapeHtml(event.command_line || "–")],
    ])}
    <h3>raw_data</h3>
    ${jsonBlock(event.raw_data)}
  `;
  showModal(`Événement ${event.event_uid}`, html);
}

// ---------------------------------------------------------------------
// Alerts Management
// ---------------------------------------------------------------------
async function loadAlerts(offset = 0) {
  const params = formParams(document.getElementById("alerts-filters"));
  params.limit = PAGE_SIZE;
  params.offset = offset;
  const data = await apiGet("/api/alerts", params);
  state.pages.alerts = data.offset;
  const tbody = document.getElementById("alerts-list-body");
  if (!data.items || data.items.length === 0) {
    tbody.innerHTML =
      '<tr><td colspan="8" class="empty-state">Aucune alerte trouvée</td></tr>';
  } else {
    tbody.innerHTML = data.items
      .map((alert) => {
        const evidence = alert.evidence || {};
        const host = alert.host || evidence.host || "–";
        const ctiCount = (alert.cti_matches || []).length;
        return `
          <tr>
            <td class="mono">${escapeHtml(alert.alert_id)}</td>
            <td><strong>${escapeHtml(alert.rule_id)}</strong></td>
            <td>${escapeHtml(alert.title)}</td>
            <td>${severityBadge(alert.severity)}</td>
            <td>${escapeHtml(host)}</td>
            <td class="mono">${escapeHtml(alert.mitre_attack || "–")}</td>
            <td>${ctiCount > 0 ? `<span class="badge badge-medium">${ctiCount}</span>` : "–"}</td>
            <td><button type="button" class="btn btn-small" data-action="alert-detail" data-id="${escapeHtml(alert.alert_id)}">Détails</button></td>
          </tr>`;
      })
      .join("");
  }
  updatePagination("alerts", data);
}

async function showAlertDetail(alertId) {
  const alert = await apiGet(`/api/alerts/${encodeURIComponent(alertId)}`);
  const evidence = alert.evidence || {};
  const matches = alert.cti_matches || [];
  const matchHtml =
    matches.length === 0
      ? '<span class="empty-state">Aucune correspondance CTI</span>'
      : `<div class="table-wrap"><table>
          <thead><tr><th>IoC</th><th>Type</th><th>Valeur</th><th>Champ matché</th><th>Menace</th><th>Confiance</th></tr></thead>
          <tbody>${matches
            .map(
              (match) => `<tr>
                <td class="mono">${escapeHtml(match.ioc_id)}</td>
                <td>${escapeHtml(match.ioc_type)}</td>
                <td class="mono">${escapeHtml(match.ioc_value)}</td>
                <td>${escapeHtml(match.matched_field)}</td>
                <td>${escapeHtml(match.threat_type)}</td>
                <td>${escapeHtml(match.confidence)}%</td>
              </tr>`
            )
            .join("")}</tbody></table></div>`;
  const html = `
    ${detailGrid([
      ["Alert ID", `<span class="mono">${escapeHtml(alert.alert_id)}</span>`],
      ["Règle", `<strong>${escapeHtml(alert.rule_id)}</strong>`],
      ["Titre", escapeHtml(alert.title)],
      ["Sévérité", severityBadge(alert.severity)],
      ["MITRE ATT&CK", `<span class="mono">${escapeHtml(alert.mitre_attack || "–")}</span>`],
      ["Hôte", escapeHtml(alert.host || evidence.host || "–")],
      ["Horodatage", escapeHtml(formatDate(alert.timestamp))],
      ["Incident associé", alert.incident_id ? `<span class="mono">${escapeHtml(alert.incident_id)}</span>` : "–"],
    ])}
    <h3>Description</h3>
    <p>${escapeHtml(alert.description || "–")}</p>
    <h3>Correspondances CTI</h3>
    ${matchHtml}
    <h3>Evidence</h3>
    ${jsonBlock(evidence)}
  `;
  showModal(`Alerte ${alert.rule_id}`, html);
}

// ---------------------------------------------------------------------
// Threat Intelligence
// ---------------------------------------------------------------------
async function loadIocs(offset = 0) {
  const params = formParams(document.getElementById("iocs-filters"));
  params.limit = PAGE_SIZE;
  params.offset = offset;
  const data = await apiGet("/api/iocs", params);
  state.pages.iocs = data.offset;
  const tbody = document.getElementById("iocs-list-body");
  if (!data.items || data.items.length === 0) {
    tbody.innerHTML =
      '<tr><td colspan="8" class="empty-state">Aucun IoC trouvé</td></tr>';
  } else {
    tbody.innerHTML = data.items
      .map(
        (ioc) => `
          <tr>
            <td class="mono">${escapeHtml(ioc.ioc_id)}</td>
            <td>${escapeHtml(ioc.ioc_type)}</td>
            <td class="mono ioc-value">${escapeHtml(ioc.ioc_value)}</td>
            <td>${escapeHtml(ioc.source)}</td>
            <td>${escapeHtml(ioc.threat_type)}</td>
            <td>${escapeHtml(ioc.confidence)}%</td>
            <td>${ioc.matched ? `<span class="badge badge-high">Oui (${escapeHtml(ioc.alert_count)})</span>` : '<span class="badge badge-info">Non matché</span>'}</td>
            <td><button type="button" class="btn btn-small" data-action="ioc-detail" data-id="${escapeHtml(ioc.ioc_id)}">Détails</button></td>
          </tr>`
      )
      .join("");
  }
  updatePagination("iocs", data);
}

async function showIocDetail(iocId) {
  const ioc = await apiGet(`/api/iocs/${encodeURIComponent(iocId)}`);
  const matchHtml =
    ioc.alert_ids && ioc.alert_ids.length > 0
      ? detailGrid([
          ["Champs matchés", escapeHtml((ioc.matched_fields || []).join(", ") || "–")],
          ["Règles", escapeHtml((ioc.rule_ids || []).join(", ") || "–")],
          ["Alertes", (ioc.alert_ids || []).map((id) => `<span class="mono">${escapeHtml(id)}</span>`).join("<br>")],
        ])
      : '<p class="empty-state">Cet IoC est chargé dans le catalogue mais non matché par les alertes actuelles.</p>';
  const html = `
    ${detailGrid([
      ["IoC ID", `<span class="mono">${escapeHtml(ioc.ioc_id)}</span>`],
      ["Type", escapeHtml(ioc.ioc_type)],
      ["Valeur", `<span class="mono">${escapeHtml(ioc.ioc_value)}</span>`],
      ["Source", escapeHtml(ioc.source)],
      ["Type de menace", escapeHtml(ioc.threat_type)],
      ["Confiance", `${escapeHtml(ioc.confidence)}%`],
      ["Matché", ioc.matched ? "Oui" : "Non"],
    ])}
    <h3>Description</h3>
    <p>${escapeHtml(ioc.description || "–")}</p>
    <h3>Correspondances</h3>
    ${matchHtml}
  `;
  showModal(`IoC ${ioc.ioc_id}`, html);
}

// ---------------------------------------------------------------------
// Incident Management
// ---------------------------------------------------------------------
async function loadIncidents(offset = 0) {
  const params = formParams(document.getElementById("incidents-filters"));
  params.limit = PAGE_SIZE;
  params.offset = offset;
  const data = await apiGet("/api/incidents", params);
  state.pages.incidents = data.offset;
  const tbody = document.getElementById("incidents-list-body");
  if (!data.items || data.items.length === 0) {
    tbody.innerHTML =
      '<tr><td colspan="8" class="empty-state">Aucun incident trouvé</td></tr>';
  } else {
    tbody.innerHTML = data.items
      .map(
        (incident) => `
          <tr>
            <td class="mono">${escapeHtml(incident.incident_id)}</td>
            <td>${escapeHtml(incident.title)}</td>
            <td>${escapeHtml(incident.incident_type)}</td>
            <td>${severityBadge(incident.severity)}</td>
            <td>${statusBadge(incident.status)}</td>
            <td><strong>${escapeHtml(incident.playbook_id || "–")}</strong></td>
            <td class="mono">${escapeHtml(formatDate(incident.created_at))}</td>
            <td><button type="button" class="btn btn-small" data-action="incident-detail" data-id="${escapeHtml(incident.incident_id)}">Détails</button></td>
          </tr>`
      )
      .join("");
  }
  updatePagination("incidents", data);
}

function renderIncidentDetail(incident) {
  const stepsRows = (incident.steps || [])
    .map(
      (step) => `
        <tr>
          <td class="mono">${escapeHtml(step.step_id)}</td>
          <td>${escapeHtml(step.phase)}</td>
          <td>${escapeHtml(step.action)}</td>
          <td>${escapeHtml(step.description)}</td>
          <td>${statusBadge(step.status)}</td>
          <td>${escapeHtml(step.result || "–")}</td>
        </tr>`
    )
    .join("");
  const timeline = (incident.timeline || [])
    .map(
      (entry) =>
        `<li><span class="mono">${escapeHtml(formatDate(entry.timestamp))}</span> — ${escapeHtml(entry.message)}</li>`
    )
    .join("");
  return `
    ${detailGrid([
      ["Incident ID", `<span class="mono">${escapeHtml(incident.incident_id)}</span>`],
      ["Alert ID", `<span class="mono">${escapeHtml(incident.alert_id)}</span>`],
      ["Titre", escapeHtml(incident.title)],
      ["Type", escapeHtml(incident.incident_type)],
      ["Sévérité", severityBadge(incident.severity)],
      ["Statut", statusBadge(incident.status)],
      ["Playbook", `${escapeHtml(incident.playbook_id || "–")}${incident.playbook_name ? ` — ${escapeHtml(incident.playbook_name)}` : ""}`],
      ["Créé le", escapeHtml(formatDate(incident.created_at))],
    ])}
    <h3>Étapes</h3>
    <div class="table-wrap"><table>
      <thead><tr><th>ID</th><th>Phase</th><th>Action</th><th>Description</th><th>Statut</th><th>Résultat</th></tr></thead>
      <tbody>${stepsRows || '<tr><td colspan="6" class="empty-state">Aucune étape</td></tr>'}</tbody>
    </table></div>
    <h3>Timeline</h3>
    ${timeline ? `<ul class="timeline-list">${timeline}</ul>` : '<span class="empty-state">Aucune entrée</span>'}
  `;
}

async function showIncidentDetail(incidentId) {
  const incident = await apiGet(`/api/incidents/${encodeURIComponent(incidentId)}`);
  showModal(`Incident ${incident.incident_id}`, renderIncidentDetail(incident));
}

// ---------------------------------------------------------------------
// Playbooks
// ---------------------------------------------------------------------
async function loadPlaybooks() {
  const data = await apiGet("/api/playbooks");
  const container = document.getElementById("playbooks-list");
  if (!data.items || data.items.length === 0) {
    container.innerHTML = '<div class="card empty-state">Aucun playbook chargé</div>';
    return;
  }
  container.innerHTML = data.items
    .map(
      (playbook) => `
        <article class="card playbook-card">
          <div class="playbook-header">
            <div>
              <span class="rule-id">${escapeHtml(playbook.playbook_id)}</span>
              <h2>${escapeHtml(playbook.name)}</h2>
            </div>
            <span class="badge badge-info">${escapeHtml(playbook.incident_type)}</span>
          </div>
          <p class="hint">${escapeHtml(playbook.steps_count)} étapes</p>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Étape</th><th>Phase</th><th>Action</th><th>Description</th></tr></thead>
              <tbody>
                ${(playbook.steps || [])
                  .map(
                    (step) => `<tr>
                      <td class="mono">${escapeHtml(step.step_id)}</td>
                      <td>${escapeHtml(step.phase)}</td>
                      <td>${escapeHtml(step.action)}</td>
                      <td>${escapeHtml(step.description)}</td>
                    </tr>`
                  )
                  .join("")}
              </tbody>
            </table>
          </div>
        </article>`
    )
    .join("");
}

// ---------------------------------------------------------------------
// Response Center
// ---------------------------------------------------------------------
function showResponseMessage(message) {
  const box = document.getElementById("response-message");
  box.textContent = message;
  box.classList.remove("hidden");
}

async function loadResponse() {
  const data = await apiGet("/api/response");
  const container = document.getElementById("response-list");
  const items = data.items || [];
  if (items.length === 0) {
    container.innerHTML = '<span class="empty-state">Aucun incident</span>';
  } else {
    container.innerHTML = items
      .map((incident) => {
        const steps = incident.steps || [];
        const simulatedCount = steps.filter((step) => step.status === "simulated").length;
        const pendingCount = steps.filter((step) => step.status === "pending").length;
        let actions = "";
        if (incident.status === "open") {
          actions += `<button type="button" class="btn btn-primary btn-small" data-action="response-simulate" data-id="${escapeHtml(incident.incident_id)}">Simuler le playbook</button>`;
        } else if (incident.status === "awaiting_approval") {
          actions += `<button type="button" class="btn btn-warning btn-small" data-action="response-approve" data-id="${escapeHtml(incident.incident_id)}">Approuver le containment (simulation)</button>`;
        } else {
          actions += '<span class="hint">Simulation terminée — aucune action réelle.</span>';
        }
        actions += ` <button type="button" class="btn btn-small" data-action="incident-detail" data-id="${escapeHtml(incident.incident_id)}">Voir les étapes</button>`;
        return `
          <article class="response-card">
            <div class="response-card-header">
              <div>
                <span class="mono">${escapeHtml(incident.incident_id)}</span>
                <strong>${escapeHtml(incident.title)}</strong>
              </div>
              ${statusBadge(incident.status)}
            </div>
            <div class="ioc-meta">
              Type : ${escapeHtml(incident.incident_type)} ·
              Sévérité : ${escapeHtml(incident.severity)} ·
              Playbook : ${escapeHtml(incident.playbook_id || "–")} ·
              Étapes simulées : ${escapeHtml(simulatedCount)}/${escapeHtml(steps.length)} ·
              En attente : ${escapeHtml(pendingCount)}
            </div>
            <div class="response-actions">${actions}</div>
          </article>`;
      })
      .join("");
  }

  const auditBody = document.getElementById("response-audit-body");
  const logs = data.audit_log || [];
  if (logs.length === 0) {
    auditBody.innerHTML =
      '<tr><td colspan="6" class="empty-state">Aucune action enregistrée dans cette session</td></tr>';
  } else {
    auditBody.innerHTML = logs
      .map(
        (entry) => `
          <tr>
            <td class="mono">${escapeHtml(formatDate(entry.timestamp))}</td>
            <td class="mono">${escapeHtml(entry.incident_id)}</td>
            <td>${escapeHtml(entry.action)}</td>
            <td>${escapeHtml(entry.analyst || "–")}</td>
            <td>${statusBadge(entry.resulting_status)}</td>
            <td>${escapeHtml(entry.reason || "–")}</td>
          </tr>`
      )
      .join("");
  }
}

async function simulateIncident(incidentId) {
  const result = await apiPost(
    `/api/incidents/${encodeURIComponent(incidentId)}/response/simulate`,
    {}
  );
  showResponseMessage(`${result.message} (SIMULATION UNIQUEMENT)`);
  await loadResponse();
}

async function approveIncident(incidentId) {
  const analyst = window.prompt(
    "Nom de l'analyste approuvant le containment (simulation) :",
    "analyste"
  );
  if (analyst === null) return;
  const reason = window.prompt(
    "Motif de l'approbation :",
    "Approbation humaine explicite via dashboard"
  );
  if (reason === null) return;
  const confirmed = window.confirm(
    "Confirmer l'approbation du containment ?\n\n" +
      "Cette action reste une SIMULATION : aucune isolation réseau, suppression " +
      "ou modification réelle ne sera effectuée."
  );
  if (!confirmed) return;
  const result = await apiPost(
    `/api/incidents/${encodeURIComponent(incidentId)}/response/approve`,
    { approved: true, analyst, reason }
  );
  showResponseMessage(`${result.message} (SIMULATION UNIQUEMENT)`);
  await loadResponse();
}

// ---------------------------------------------------------------------
// Navigation and event binding
// ---------------------------------------------------------------------
const VIEW_LOADERS = {
  overview: () => loadOverview(),
  events: () => loadEvents(0),
  alerts: () => loadAlerts(0),
  "threat-intelligence": () => loadIocs(0),
  incidents: () => loadIncidents(0),
  playbooks: () => loadPlaybooks(),
  response: () => loadResponse(),
};

function switchView(view) {
  const target = VIEW_LOADERS[view] ? view : "overview";
  document.querySelectorAll(".view").forEach((section) => {
    section.classList.toggle(
      "hidden",
      section.dataset.viewPanel !== target
    );
  });
  document.querySelectorAll(".nav-link").forEach((link) => {
    link.classList.toggle("active", link.dataset.view === target);
  });
  clearError();
  Promise.resolve(VIEW_LOADERS[target]()).catch((error) => {
    showError(`Impossible de charger la vue : ${error.message}`);
  });
}

function bindFilters(formId, resetId, loader) {
  const form = document.getElementById(formId);
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    clearError();
    loader(0).catch((error) => showError(error.message));
  });
  document.getElementById(resetId).addEventListener("click", () => {
    form.reset();
    clearError();
    loader(0).catch((error) => showError(error.message));
  });
}

function bindPagination(prefix, loader) {
  document.getElementById(`${prefix}-prev`).addEventListener("click", () => {
    const nextOffset = Math.max(0, state.pages[prefix] - PAGE_SIZE);
    clearError();
    loader(nextOffset).catch((error) => showError(error.message));
  });
  document.getElementById(`${prefix}-next`).addEventListener("click", () => {
    const nextOffset = state.pages[prefix] + PAGE_SIZE;
    clearError();
    loader(nextOffset).catch((error) => showError(error.message));
  });
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("modal-close").addEventListener("click", closeModal);
  document.getElementById("detail-modal").addEventListener("click", (event) => {
    if (event.target.id === "detail-modal") closeModal();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeModal();
  });

  document.getElementById("events-list-body").addEventListener("click", (event) => {
    const button = event.target.closest('[data-action="event-detail"]');
    if (!button) return;
    clearError();
    showEventDetail(button.dataset.id).catch((error) => showError(error.message));
  });
  document.getElementById("alerts-list-body").addEventListener("click", (event) => {
    const button = event.target.closest('[data-action="alert-detail"]');
    if (!button) return;
    clearError();
    showAlertDetail(button.dataset.id).catch((error) => showError(error.message));
  });
  document.getElementById("iocs-list-body").addEventListener("click", (event) => {
    const button = event.target.closest('[data-action="ioc-detail"]');
    if (!button) return;
    clearError();
    showIocDetail(button.dataset.id).catch((error) => showError(error.message));
  });
  document.getElementById("incidents-list-body").addEventListener("click", (event) => {
    const button = event.target.closest('[data-action="incident-detail"]');
    if (!button) return;
    clearError();
    showIncidentDetail(button.dataset.id).catch((error) => showError(error.message));
  });
  document.getElementById("response-list").addEventListener("click", (event) => {
    const button = event.target.closest("[data-action]");
    if (!button) return;
    clearError();
    const id = button.dataset.id;
    if (button.dataset.action === "incident-detail") {
      showIncidentDetail(id).catch((error) => showError(error.message));
    } else if (button.dataset.action === "response-simulate") {
      simulateIncident(id).catch((error) => showError(error.message));
    } else if (button.dataset.action === "response-approve") {
      approveIncident(id).catch((error) => showError(error.message));
    }
  });

  bindFilters("events-filters", "events-reset", loadEvents);
  bindFilters("alerts-filters", "alerts-reset", loadAlerts);
  bindFilters("iocs-filters", "iocs-reset", loadIocs);
  bindFilters("incidents-filters", "incidents-reset", loadIncidents);
  bindPagination("events", loadEvents);
  bindPagination("alerts", loadAlerts);
  bindPagination("iocs", loadIocs);
  bindPagination("incidents", loadIncidents);

  document.querySelectorAll(".nav-link").forEach((link) => {
    link.addEventListener("click", () => {
      const view = link.dataset.view;
      if (window.location.hash === `#${view}`) {
        switchView(view);
      }
    });
  });
  window.addEventListener("hashchange", () => {
    switchView(window.location.hash.replace(/^#/, "") || "overview");
  });

  switchView(window.location.hash.replace(/^#/, "") || "overview");
});


// ---------------------------------------------------------------------
// Bouton Actualiser (relance la collecte Wazuh + detection)
// ---------------------------------------------------------------------
document.addEventListener("DOMContentLoaded", () => {
  const btn = document.getElementById("refresh-btn");
  if (!btn) return;
  btn.addEventListener("click", async () => {
    if (btn.disabled) return;
    btn.disabled = true;
    btn.textContent = "Actualisation...";
    try {
      await loadOverview();
    } catch (err) {
      console.error("Refresh failed:", err);
    } finally {
      btn.disabled = false;
      btn.textContent = "Actualiser";
    }
  });
});
