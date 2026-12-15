package main

import "net/http"

func (s *Server) handleGetDashboard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(dashboardHTML))
}

const dashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure Operations Dashboard</title>
<link rel="icon" href="data:,">
<style>
  *, *::before, *::after {
    box-sizing: border-box;
  }
  [hidden] {
    display: none !important;
  }
  html, body {
    margin: 0;
    padding: 0;
    background: #F8FAFC;
    color: #0F172A;
    font-family: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    font-size: 14px;
    line-height: 20px;
    -webkit-font-smoothing: antialiased;
  }
  main {
    max-width: 1120px;
    margin: 0 auto;
    padding: 24px;
  }
  header {
    margin-bottom: 24px;
  }
  h1 {
    margin: 0 0 4px 0;
    font-size: 24px;
    line-height: 32px;
    font-weight: 700;
    color: #0F172A;
  }
  .subtitle {
    margin: 0;
    font-size: 14px;
    line-height: 20px;
    color: #475569;
  }
  h2 {
    margin: 0;
    font-size: 16px;
    line-height: 24px;
    font-weight: 600;
    color: #0F172A;
  }
  .card {
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 8px;
    padding: 16px;
  }
  .toolbar-card {
    margin-bottom: 16px;
  }
  .toolbar-form {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: 12px;
  }
  .token-group {
    flex: 1 1 280px;
    min-width: 0;
  }
  .field-label {
    display: block;
    margin-bottom: 4px;
    font-size: 14px;
    line-height: 20px;
    font-weight: 600;
    color: #334155;
  }
  .token-input {
    width: 100%;
    height: 40px;
    padding: 8px 12px;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    background: #FFFFFF;
    color: #0F172A;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    font-size: 14px;
    line-height: 20px;
  }
  .token-input::placeholder {
    color: #475569;
  }
  .token-input:focus-visible,
  .btn:focus-visible,
  .filter-select:focus-visible {
    outline: 2px solid #1D4ED8;
    outline-offset: 2px;
  }
  .toolbar-actions {
    display: flex;
    gap: 8px;
  }
  .btn {
    height: 40px;
    padding: 0 16px;
    border-radius: 6px;
    font-family: inherit;
    font-size: 14px;
    line-height: 20px;
    font-weight: 600;
    cursor: pointer;
    transition: background-color 0.12s ease;
  }
  .btn-primary {
    background: #1D4ED8;
    color: #FFFFFF;
    border: 1px solid #1D4ED8;
  }
  .btn-primary:hover:not(:disabled) {
    background: #1E40AF;
    border-color: #1E40AF;
  }
  .btn-secondary {
    background: #FFFFFF;
    color: #0F172A;
    border: 1px solid #CBD5E1;
  }
  .btn-secondary:hover:not(:disabled) {
    background: #F1F5F9;
  }
  .btn:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }
  .status-region {
    margin-bottom: 16px;
  }
  .banner-error {
    background: #FEF2F2;
    border: 1px solid #DC2626;
    color: #991B1B;
    padding: 12px 16px;
    border-radius: 6px;
    font-size: 14px;
    line-height: 20px;
    font-weight: 600;
  }
  .banner-loading {
    background: #EFF6FF;
    border: 1px solid #1D4ED8;
    color: #1E3A8A;
    padding: 12px 16px;
    border-radius: 6px;
    font-size: 14px;
    line-height: 20px;
    font-weight: 600;
  }
  .banner-status {
    background: #F0FDF4;
    border: 1px solid #16A34A;
    color: #166534;
    padding: 8px 12px;
    border-radius: 6px;
    font-size: 14px;
    line-height: 20px;
  }
  .welcome-card {
    padding: 24px;
  }
  .welcome-card h2 {
    margin-bottom: 8px;
  }
  .welcome-card p {
    margin: 0;
    color: #475569;
  }
  .summary-section {
    margin-bottom: 24px;
  }
  .summary-section h2 {
    margin-bottom: 12px;
  }
  .summary-grid {
    margin: 0;
    display: grid;
    grid-template-columns: repeat(5, minmax(0, 1fr));
    gap: 12px;
  }
  .summary-card {
    background: #FFFFFF;
    border: 1px solid #CBD5E1;
    border-radius: 8px;
    padding: 16px;
    min-width: 0;
  }
  .summary-card dt {
    margin: 0 0 4px 0;
    font-size: 12px;
    line-height: 16px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #334155;
  }
  .summary-card dd {
    margin: 0;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    font-size: 28px;
    line-height: 36px;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
    color: #0F172A;
    overflow-wrap: anywhere;
  }
  .exposures-header {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 16px;
  }
  .filter-group {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .filter-label {
    font-size: 14px;
    line-height: 20px;
    font-weight: 600;
    color: #334155;
  }
  .filter-select {
    height: 36px;
    padding: 0 12px;
    border: 1px solid #CBD5E1;
    border-radius: 6px;
    background: #FFFFFF;
    color: #0F172A;
    font-family: inherit;
    font-size: 14px;
    line-height: 20px;
  }
  .table-wrap {
    width: 100%;
    overflow-x: auto;
  }
  .exposures-table {
    width: 100%;
    border-collapse: collapse;
  }
  .exposures-table thead th {
    background: #F1F5F9;
    border-bottom: 1px solid #CBD5E1;
    padding: 10px 12px;
    text-align: left;
    font-size: 12px;
    line-height: 16px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #334155;
  }
  .exposures-table tbody tr {
    border-bottom: 1px solid #E2E8F0;
  }
  .exposures-table tbody tr:hover {
    background: #F1F5F9;
  }
  .exposures-table tbody td {
    padding: 10px 12px;
    vertical-align: middle;
    color: #0F172A;
  }
  .mono, .mono-id {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    font-size: 14px;
    line-height: 20px;
    overflow-wrap: anywhere;
  }
  .mobile-label {
    display: none;
  }
  .badge {
    display: inline-block;
    padding: 2px 10px;
    border-radius: 9999px;
    font-size: 12px;
    line-height: 16px;
    font-weight: 600;
    white-space: nowrap;
  }
  .badge-exploited {
    background: #FEF2F2;
    border: 1px solid #DC2626;
    color: #991B1B;
  }
  .badge-overdue {
    background: #FFFBEB;
    border: 1px solid #D97706;
    color: #92400E;
  }
  .badge-open {
    background: #F1F5F9;
    border: 1px solid #64748B;
    color: #1E293B;
  }
  .empty-state {
    padding: 24px 16px;
    text-align: center;
    color: #475569;
    font-size: 14px;
    line-height: 20px;
    border-top: 1px solid #E2E8F0;
  }
  @media (max-width: 640px) {
    main {
      padding: 12px;
    }
    .toolbar-form {
      flex-direction: column;
      align-items: stretch;
      gap: 8px;
    }
    .token-group {
      flex: 1 1 auto;
      width: 100%;
    }
    .toolbar-actions {
      flex-direction: column;
      width: 100%;
      gap: 8px;
    }
    .toolbar-actions .btn {
      width: 100%;
    }
    .summary-grid {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .summary-card:nth-child(5) {
      grid-column: 1 / -1;
    }
    .summary-card dd {
      font-size: 22px;
      line-height: 28px;
    }
    .table-wrap {
      overflow-x: visible;
    }
    .exposures-table thead {
      display: none;
    }
    .exposures-table,
    .exposures-table tbody {
      display: block;
      width: 100%;
    }
    .exposures-table tbody tr {
      display: block;
      padding: 12px;
      margin-bottom: 12px;
      border: 1px solid #CBD5E1;
      border-radius: 8px;
      background: #FFFFFF;
    }
    .exposures-table tbody tr:last-child {
      margin-bottom: 0;
    }
    .exposures-table tbody td {
      display: flex;
      justify-content: space-between;
      align-items: baseline;
      gap: 8px;
      padding: 4px 0;
      border: none;
    }
    .mobile-label {
      display: inline;
      font-size: 12px;
      line-height: 16px;
      font-weight: 600;
      color: #334155;
      flex-shrink: 0;
    }
    .exposures-table tbody td > span:last-child {
      overflow-wrap: anywhere;
      text-align: right;
      min-width: 0;
    }
  }
</style>
</head>
<body>
<main>
  <header>
    <h1>Exposure Operations Dashboard</h1>
    <p class="subtitle">Fleet risk summary and prioritized open exposures.</p>
  </header>

  <section class="card toolbar-card" aria-label="Dashboard access">
    <form id="access-form" class="toolbar-form" novalidate>
      <div class="token-group">
        <label class="field-label" for="ops-token-input">Ops token</label>
        <input id="ops-token-input" class="token-input" data-testid="dashboard-token" type="text" autocomplete="off" placeholder="Enter ops bearer token">
      </div>
      <div class="toolbar-actions">
        <button type="submit" id="open-btn" class="btn btn-primary" data-testid="dashboard-open">Open</button>
        <button type="button" id="refresh-btn" class="btn btn-secondary" data-testid="dashboard-refresh" disabled>Refresh</button>
      </div>
    </form>
  </section>

  <div class="status-region">
    <div role="alert" id="error-banner" class="banner-error" data-testid="dashboard-error" hidden></div>
    <div role="status" id="loading-banner" class="banner-loading" data-testid="dashboard-loading" hidden>Loading fleet data...</div>
    <div role="status" id="status-banner" class="banner-status" data-testid="dashboard-status" hidden></div>
  </div>

  <section id="welcome-section" class="card welcome-card" data-testid="dashboard-welcome">
    <h2>Sign in with an ops token</h2>
    <p>Enter the operations bearer token above and click Open to inspect fleet summary and open exposures.</p>
  </section>

  <div id="fleet-section" hidden>
    <section class="summary-section" aria-label="Fleet summary">
      <h2>Fleet summary</h2>
      <dl class="summary-grid">
        <div class="summary-card">
          <dt>Day</dt>
          <dd data-testid="summary-day"></dd>
        </div>
        <div class="summary-card">
          <dt>Open exposures</dt>
          <dd data-testid="summary-open-exposures"></dd>
        </div>
        <div class="summary-card">
          <dt>Overdue</dt>
          <dd data-testid="summary-overdue"></dd>
        </div>
        <div class="summary-card">
          <dt>Exploited open</dt>
          <dd data-testid="summary-exploited-open"></dd>
        </div>
        <div class="summary-card">
          <dt>Total risk</dt>
          <dd data-testid="summary-risk"></dd>
        </div>
      </dl>
    </section>

    <section class="card" aria-label="Open exposures">
      <div class="exposures-header">
        <h2>Open exposures</h2>
        <div class="filter-group">
          <label class="filter-label" for="ecosystem-select">Ecosystem</label>
          <select id="ecosystem-select" class="filter-select" data-testid="exposures-ecosystem">
            <option value="">All ecosystems</option>
            <option value="plain">plain</option>
            <option value="wren">wren</option>
            <option value="heron">heron</option>
            <option value="crane">crane</option>
          </select>
        </div>
      </div>

      <div class="table-wrap">
        <table class="exposures-table">
          <thead id="exposures-thead">
            <tr>
              <th scope="col">Deployment / Advisory</th>
              <th scope="col">Package</th>
              <th scope="col">Version</th>
              <th scope="col">Fix by</th>
              <th scope="col">State</th>
            </tr>
          </thead>
          <tbody id="exposures-tbody" data-testid="exposures"></tbody>
        </table>
      </div>
      <div id="exposures-empty" class="empty-state" data-testid="exposures-empty" hidden>No open exposures match the selected filter.</div>
    </section>
  </div>
</main>

<script>
(function() {
  "use strict";

  var accessForm = document.getElementById("access-form");
  var tokenInput = document.getElementById("ops-token-input");
  var openBtn = document.getElementById("open-btn");
  var refreshBtn = document.getElementById("refresh-btn");
  var errorBanner = document.getElementById("error-banner");
  var loadingBanner = document.getElementById("loading-banner");
  var statusBanner = document.getElementById("status-banner");
  var welcomeSection = document.getElementById("welcome-section");
  var fleetSection = document.getElementById("fleet-section");
  var ecoSelect = document.getElementById("ecosystem-select");
  var exposuresThead = document.getElementById("exposures-thead");
  var exposuresTbody = document.getElementById("exposures-tbody");
  var exposuresEmpty = document.getElementById("exposures-empty");

  var elSummaryDay = document.querySelector('[data-testid="summary-day"]');
  var elSummaryOpen = document.querySelector('[data-testid="summary-open-exposures"]');
  var elSummaryOverdue = document.querySelector('[data-testid="summary-overdue"]');
  var elSummaryExploited = document.querySelector('[data-testid="summary-exploited-open"]');
  var elSummaryRisk = document.querySelector('[data-testid="summary-risk"]');

  var activeToken = "";
  var requestSeq = 0;

  // Preserve arbitrary-precision JSON integers (such as large day / fix_by values) as exact base-10 strings.
  function parseJSONExactInts(raw) {
    var out = "";
    var i = 0;
    var n = raw.length;
    var inStr = false;
    while (i < n) {
      var ch = raw[i];
      if (inStr) {
        out += ch;
        if (ch === "\\" && i + 1 < n) {
          out += raw[i + 1];
          i += 2;
          continue;
        }
        if (ch === '"') {
          inStr = false;
        }
        i++;
        continue;
      }
      if (ch === '"') {
        inStr = true;
        out += ch;
        i++;
        continue;
      }
      if ((ch >= "0" && ch <= "9") || (ch === "-" && i + 1 < n && raw[i + 1] >= "0" && raw[i + 1] <= "9")) {
        var start = i;
        if (ch === "-") i++;
        while (i < n && raw[i] >= "0" && raw[i] <= "9") i++;
        var isFloat = false;
        if (i < n && (raw[i] === "." || raw[i] === "e" || raw[i] === "E")) {
          isFloat = true;
          while (i < n && /[0-9eE.+\-]/.test(raw[i])) i++;
        }
        var tok = raw.slice(start, i);
        if (!isFloat && tok.length >= 15) {
          out += '"' + tok + '"';
        } else {
          out += tok;
        }
        continue;
      }
      out += ch;
      i++;
    }
    return JSON.parse(out);
  }

  function clearFleet() {
    exposuresTbody.textContent = "";
    elSummaryDay.textContent = "";
    elSummaryOpen.textContent = "";
    elSummaryOverdue.textContent = "";
    elSummaryExploited.textContent = "";
    elSummaryRisk.textContent = "";
    exposuresEmpty.hidden = true;
    fleetSection.hidden = true;
  }

  function showError(msg) {
    activeToken = "";
    clearFleet();
    welcomeSection.hidden = true;
    loadingBanner.hidden = true;
    statusBanner.hidden = true;
    errorBanner.textContent = msg;
    errorBanner.hidden = false;
    openBtn.disabled = false;
    refreshBtn.disabled = true;
  }

  function makeCell(mobileLabel, childEl) {
    var td = document.createElement("td");
    var lbl = document.createElement("span");
    lbl.className = "mobile-label";
    lbl.setAttribute("aria-hidden", "true");
    lbl.textContent = mobileLabel;
    td.appendChild(lbl);
    td.appendChild(childEl);
    return td;
  }

  function renderExposures(list) {
    exposuresTbody.textContent = "";
    if (list.length === 0) {
      exposuresThead.hidden = true;
      exposuresEmpty.hidden = false;
      return;
    }
    exposuresThead.hidden = false;
    exposuresEmpty.hidden = true;

    var frag = document.createDocumentFragment();
    for (var i = 0; i < list.length; i++) {
      var exp = list[i];
      var key = exp.deployment_id + "/" + exp.advisory_id;
      var state = exp.exploited ? "exploited" : (exp.overdue ? "overdue" : "open");

      var tr = document.createElement("tr");
      tr.setAttribute("data-testid", "exposure-" + key);

      var idSpan = document.createElement("span");
      idSpan.className = "mono-id";
      idSpan.textContent = exp.deployment_id + " / " + exp.advisory_id;

      var pkgSpan = document.createElement("span");
      pkgSpan.className = "mono";
      pkgSpan.setAttribute("data-testid", "exposure-" + key + "-package");
      pkgSpan.textContent = exp.ecosystem + " " + exp.package;

      var verSpan = document.createElement("span");
      verSpan.className = "mono";
      verSpan.setAttribute("data-testid", "exposure-" + key + "-version");
      verSpan.textContent = String(exp.version);

      var dueSpan = document.createElement("span");
      dueSpan.className = "mono";
      dueSpan.setAttribute("data-testid", "exposure-" + key + "-due");
      dueSpan.textContent = String(exp.fix_by);

      var stateSpan = document.createElement("span");
      stateSpan.className = "badge badge-" + state;
      stateSpan.setAttribute("data-testid", "exposure-" + key + "-state");
      stateSpan.textContent = state;

      tr.appendChild(makeCell("Exposure", idSpan));
      tr.appendChild(makeCell("Package", pkgSpan));
      tr.appendChild(makeCell("Version", verSpan));
      tr.appendChild(makeCell("Fix by", dueSpan));
      tr.appendChild(makeCell("State", stateSpan));
      frag.appendChild(tr);
    }
    exposuresTbody.appendChild(frag);
  }

  function loadFleet(token) {
    var seq = ++requestSeq;
    errorBanner.hidden = true;
    loadingBanner.hidden = false;
    openBtn.disabled = true;
    refreshBtn.disabled = true;

    var headers = { "Authorization": "Bearer " + token };
    var eco = ecoSelect.value;
    var expURL = "/exposures?limit=50" + (eco ? "&ecosystem=" + encodeURIComponent(eco) : "");

    Promise.all([
      fetch("/summary", { headers: headers }),
      fetch(expURL, { headers: headers })
    ]).then(function(responses) {
      if (seq !== requestSeq) return null;
      var sumRes = responses[0];
      var expRes = responses[1];
      if (sumRes.status !== 200 || expRes.status !== 200) {
        var badStatus = sumRes.status !== 200 ? sumRes.status : expRes.status;
        if (badStatus === 401 || badStatus === 403) {
          showError("Authentication failed: provide a valid ops token.");
        } else {
          showError("Failed to load fleet data (HTTP " + badStatus + ").");
        }
        return null;
      }
      return Promise.all([sumRes.text(), expRes.text()]);
    }).then(function(texts) {
      if (!texts || seq !== requestSeq) return;
      var summary = parseJSONExactInts(texts[0]);
      var expPayload = parseJSONExactInts(texts[1]);
      var list = Array.isArray(expPayload.exposures) ? expPayload.exposures : [];

      activeToken = token;
      elSummaryDay.textContent = String(summary.day);
      elSummaryOpen.textContent = String(summary.open_exposures);
      elSummaryOverdue.textContent = String(summary.overdue);
      elSummaryExploited.textContent = String(summary.exploited_open);
      elSummaryRisk.textContent = String(summary.risk);

      renderExposures(list);

      statusBanner.textContent = "Fleet loaded for day " + String(summary.day) + " (" + String(list.length) + " exposures shown).";
      welcomeSection.hidden = true;
      errorBanner.hidden = true;
      loadingBanner.hidden = true;
      fleetSection.hidden = false;
      statusBanner.hidden = false;
      openBtn.disabled = false;
      refreshBtn.disabled = false;
    }).catch(function() {
      if (seq !== requestSeq) return;
      showError("Unable to reach the Exposure service.");
    });
  }

  accessForm.addEventListener("submit", function(evt) {
    evt.preventDefault();
    var token = tokenInput.value;
    if (!token || token.trim() === "") {
      showError("Authentication failed: provide a valid ops token.");
      return;
    }
    loadFleet(token);
  });

  refreshBtn.addEventListener("click", function() {
    if (!activeToken) return;
    loadFleet(activeToken);
  });

  ecoSelect.addEventListener("change", function() {
    if (!activeToken) return;
    loadFleet(activeToken);
  });
})();
</script>
</body>
</html>
`
