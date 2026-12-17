(function () {
  const VIEW_TITLES = {
    traffic: "Traffic Waterfall",
    diff: "Semantic Diff",
    openapi: "Schema (OpenAPI 3.1)",
    policy: "Security & SLO Policy",
    codegen: "Contract Codegen",
    audit: "Merkle Audit",
  };

  const state = {
    activeTab: "traffic",
    drawerTab: "overview",
    selectedSeq: null,
    selectedExchange: null,
    exchanges: [],
    allExchanges: [],
    hasInitialExchanges: false,
    maxLatencyMs: 1,
    openapiText: "",
    codegenText: "",
    auditText: "",
    auditData: null,
    summaryData: null,
    currentCurl: "",
    cmdkItems: [],
    cmdkFiltered: [],
    cmdkIndex: 0,
  };

  const qs = (sel) => document.querySelector(sel);
  const qsa = (sel) => Array.from(document.querySelectorAll(sel));

  function escapeHTML(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    }[c]));
  }

  function prettyMaybeJSON(raw) {
    if (!raw) return "(empty)";
    try {
      return JSON.stringify(JSON.parse(raw), null, 2);
    } catch (_) {
      return raw;
    }
  }

  function iconSVG(name, size) {
    const px = size || 16;
    const paths = {
      check: '<polyline points="20 6 9 17 4 12"></polyline>',
      alert: '<circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line>',
      info: '<circle cx="12" cy="12" r="10"></circle><line x1="12" y1="16" x2="12" y2="12"></line><line x1="12" y1="8" x2="12.01" y2="8"></line>',
      search: '<circle cx="11" cy="11" r="8"></circle><line x1="21" y1="21" x2="16.65" y2="16.65"></line>',
      copy: '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>',
      shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path><polyline points="9 12 11 14 15 10"></polyline>',
      terminal: '<polyline points="4 17 10 11 4 5"></polyline><line x1="12" y1="19" x2="20" y2="19"></line>',
      spinner: '<path d="M21 12a9 9 0 1 1-6.219-8.56"></path>',
    };
    return `<svg width="${px}" height="${px}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths[name] || paths.info}</svg>`;
  }

  function showToast(title, variant, description) {
    const region = qs("#toast-region");
    if (!region) return;
    const tone = variant === "ok" || variant === "bad" ? variant : "info";
    const iconName = tone === "ok" ? "check" : tone === "bad" ? "alert" : "info";
    const toast = document.createElement("div");
    toast.className = `toast ${tone} toast-enter`;
    toast.innerHTML = `
      <span class="toast-icon">${iconSVG(iconName, 16)}</span>
      <div class="min-w-0">
        <div class="toast-title">${escapeHTML(title)}</div>
        ${description ? `<div class="toast-desc">${escapeHTML(description)}</div>` : ""}
      </div>
    `;
    region.appendChild(toast);
    while (region.children.length > 4) {
      region.removeChild(region.firstElementChild);
    }
    setTimeout(() => {
      toast.classList.remove("toast-enter");
      toast.classList.add("toast-exit");
      setTimeout(() => {
        if (toast.parentNode) toast.parentNode.removeChild(toast);
      }, 150);
    }, 2600);
  }

  async function copyText(text, successTitle, btnEl) {
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      showToast(successTitle || "Copied to clipboard", "ok");
      if (btnEl) {
        const origHTML = btnEl.innerHTML;
        btnEl.innerHTML = `${iconSVG("check", 16)}<span>Copied</span>`;
        setTimeout(() => { btnEl.innerHTML = origHTML; }, 1200);
      }
    } catch (err) {
      showToast("Clipboard copy failed", "bad", err && err.message ? err.message : "Permission denied");
    }
  }

  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem("refract-ui-theme", t); } catch (_) {}
    const label = qs("#theme-label");
    if (label) label.textContent = t === "dark" ? "Light Mode" : "Dark Mode";
  }

  function initTheme() {
    let saved = "dark";
    try { saved = localStorage.getItem("refract-ui-theme") || "dark"; } catch (_) {}
    applyTheme(saved);
  }

  function switchTab(tab) {
    if (!VIEW_TITLES[tab]) return;
    state.activeTab = tab;
    qsa(".nav-item").forEach((btn) => {
      const active = btn.dataset.tab === tab;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    qsa(".panel").forEach((p) => {
      p.classList.toggle("active", p.id === "panel-" + tab);
    });
    const titleEl = qs("#view-title");
    if (titleEl) titleEl.textContent = VIEW_TITLES[tab];
  }

  function renderErrorState(container, message, retryFn) {
    container.innerHTML = `
      <div class="state-card">
        ${iconSVG("alert", 24)}
        <h3>Unable to load section</h3>
        <p>${escapeHTML(message || "Network or server error")}</p>
        <button class="btn-secondary" type="button" data-retry="1">Retry</button>
      </div>
    `;
    const btn = container.querySelector("[data-retry]");
    if (btn && retryFn) btn.addEventListener("click", retryFn);
  }

  function renderExchangeSkeletons() {
    const tbody = qs("#exchange-rows");
    if (!tbody) return;
    tbody.innerHTML = Array.from({ length: 4 }).map(() => `
      <tr>
        <td><span class="skeleton skeleton-row"></span></td>
        <td><span class="skeleton skeleton-row"></span></td>
        <td><span class="skeleton skeleton-row"></span></td>
        <td><span class="skeleton skeleton-row"></span></td>
        <td><span class="skeleton skeleton-row"></span></td>
        <td><span class="skeleton skeleton-row"></span></td>
      </tr>
    `).join("");
  }

  async function loadSummary() {
    try {
      const res = await fetch("/api/summary");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      state.summaryData = data;
      const tipShort = (data.audit.tip_hash || "").slice(0, 12);

      qs("#tape-meta").textContent = `${data.header.version} · ${data.header.redaction_mode}`;
      qs("#chip-tape-version").textContent = data.header.version || "refract/v1";
      qs("#chip-tape-tip").textContent = `tip: ${tipShort || "genesis"}`;

      qs("#kpi-exchanges").textContent = data.audit.total_exchanges;
      qs("#kpi-exchanges-sub").textContent = data.sse_count > 0
        ? `${data.sse_count} SSE streaming ${data.sse_count === 1 ? "session" : "sessions"}`
        : "Recorded HTTP transactions";

      qs("#kpi-endpoints").textContent = data.audit.unique_endpoints;
      qs("#kpi-endpoints-sub").textContent = "Synthesized route templates";

      const p50 = Number(data.audit.latency_summary.p50_ms || 0);
      const p95 = Number(data.audit.latency_summary.p95_ms || 0);
      qs("#kpi-latency").textContent = `${p50.toFixed(1)} / ${p95.toFixed(1)} ms`;
      const ratio = p95 > 0 ? Math.min(100, Math.max(12, (p50 / p95) * 100)) : 20;
      qs("#kpi-latency-bar").style.width = `${ratio.toFixed(0)}%`;

      qs("#kpi-redactions").textContent = data.total_redactions;
      qs("#kpi-redaction-mode").textContent = `Mode: ${data.header.redaction_mode || "default"}`;
      qs("#nav-count-traffic").textContent = data.audit.total_exchanges;

      renderAuditBadge(data.audit);
      renderSignatureBadge(data);
      renderAuditSection(data.audit, data);
    } catch (err) {
      showToast("Failed to load summary", "bad", err.message);
    }
  }

  function renderSignatureBadge(data) {
    const sig = qs("#sig-badge");
    sig.classList.remove("ok", "warn");
    if (data.signed && data.signature) {
      sig.classList.add("ok");
      sig.textContent = `Ed25519: ${data.signature.key_id}`;
    } else {
      sig.classList.add("warn");
      sig.textContent = "Ed25519: Unsigned";
    }
  }

  function renderAuditBadge(audit) {
    const badge = qs("#merkle-badge");
    const navBadge = qs("#nav-badge-audit");
    badge.classList.remove("ok", "bad");
    navBadge.classList.remove("ok", "bad");
    if (audit && audit.valid) {
      badge.classList.add("ok");
      badge.textContent = "Merkle: VALID";
      navBadge.classList.add("ok");
      navBadge.textContent = "OK";
    } else {
      badge.classList.add("bad");
      badge.textContent = "Merkle: TAMPERED";
      navBadge.classList.add("bad");
      navBadge.textContent = "FAIL";
    }
  }

  function renderAuditSection(audit, summary) {
    state.auditData = audit;
    state.auditText = JSON.stringify(audit, null, 2);
    qs("#audit-view").textContent = state.auditText;
    const cards = qs("#audit-cards");
    if (!cards || !audit) return;
    const signedText = summary && summary.signed && summary.signature
      ? `Signed (${summary.signature.key_id})`
      : "Unsigned";
    cards.innerHTML = `
      <div class="kv-item">
        <div class="kv-key">Chain Integrity</div>
        <div class="kv-val"><span class="pill ${audit.valid ? "ok" : "bad"}">${audit.valid ? "VALID" : "TAMPERED"}</span></div>
      </div>
      <div class="kv-item">
        <div class="kv-key">Exchanges Checked</div>
        <div class="kv-val tabular">${escapeHTML(audit.total_exchanges)}</div>
      </div>
      <div class="kv-item">
        <div class="kv-key">Tip Hash</div>
        <div class="kv-val mono truncate" title="${escapeHTML(audit.tip_hash || "")}">${escapeHTML((audit.tip_hash || "").slice(0, 18) || "-")}</div>
      </div>
      <div class="kv-item">
        <div class="kv-key">Ed25519 Signature</div>
        <div class="kv-val">${escapeHTML(signedText)}</div>
      </div>
    `;
  }

  async function loadExchanges() {
    const q = qs("#filter-query").value.trim();
    const method = qs("#filter-method").value;
    const status = qs("#filter-status").value;
    const hasFilters = Boolean(q || method || status);
    qs("#btn-reset-filters").hidden = !hasFilters;

    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (method) params.set("method", method);
    if (status) params.set("status", status);

    if (!state.hasInitialExchanges) renderExchangeSkeletons();

    try {
      const res = await fetch("/api/exchanges?" + params.toString());
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const list = await res.json();
      state.exchanges = list;
      if (!hasFilters) {
        state.allExchanges = list;
        state.hasInitialExchanges = true;
      }
      state.maxLatencyMs = list.reduce((m, ex) => Math.max(m, Number(ex.duration_ms || 0)), 1);

      const countEl = qs("#traffic-filter-count");
      countEl.textContent = hasFilters ? `${list.length} matching` : `${list.length} total`;

      const tbody = qs("#exchange-rows");
      tbody.innerHTML = "";

      if (list.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 6;
        td.innerHTML = hasFilters
          ? `<div class="state-card">
              ${iconSVG("search", 24)}
              <h3>No matching exchanges</h3>
              <p>Try broadening your query or resetting active method and status filters.</p>
              <button class="btn-secondary" type="button" id="btn-empty-reset">Reset filters</button>
            </div>`
          : `<div class="state-card">
              ${iconSVG("terminal", 24)}
              <h3>No recorded exchanges</h3>
              <p>This tape contains zero HTTP exchanges.</p>
            </div>`;
        tr.appendChild(td);
        tbody.appendChild(tr);
        const emptyReset = qs("#btn-empty-reset");
        if (emptyReset) emptyReset.addEventListener("click", resetFilters);
        return;
      }

      list.forEach((ex) => {
        const tr = document.createElement("tr");
        tr.dataset.seq = String(ex.seq);
        const statusClass = ex.response.status >= 500 ? "bad" : (ex.response.status >= 400 ? "warn" : "ok");
        const methodLower = String(ex.request.method || "GET").toLowerCase();
        const pct = Math.min(100, Math.max(8, (Number(ex.duration_ms || 0) / state.maxLatencyMs) * 100));
        const sseTag = (ex.response.stream_chunks || []).length > 0 ? '<span class="pill">SSE</span>' : "";
        tr.innerHTML = `
          <td class="tabular">${ex.seq}</td>
          <td><span class="method-badge ${escapeHTML(methodLower)}">${escapeHTML(ex.request.method)}</span></td>
          <td class="mono path-cell truncate" title="${escapeHTML(ex.request.path)}">${escapeHTML(ex.request.path)} ${sseTag}</td>
          <td><span class="pill ${statusClass} tabular">${ex.response.status}</span></td>
          <td class="num tabular">
            <div class="latency-cell">
              <span>${Number(ex.duration_ms || 0).toFixed(2)} ms</span>
              <div class="latency-bar" aria-hidden="true"><div class="latency-bar-inner" style="width:${pct.toFixed(0)}%"></div></div>
            </div>
          </td>
          <td class="mono truncate" title="${escapeHTML(ex.entry_hash || "")}">${escapeHTML((ex.entry_hash || "").slice(0, 12))}</td>
        `;
        tr.addEventListener("click", () => selectExchange(ex.seq));
        tbody.appendChild(tr);
      });

      const keepSelected = list.some((ex) => ex.seq === state.selectedSeq);
      const nextSeq = keepSelected ? state.selectedSeq : list[0].seq;
      if (nextSeq !== state.selectedSeq || !state.selectedExchange) {
        selectExchange(nextSeq);
      } else {
        highlightSelectedRow(state.selectedSeq);
      }
      rebuildCommandItems();
    } catch (err) {
      const tbody = qs("#exchange-rows");
      tbody.innerHTML = `<tr><td colspan="6"></td></tr>`;
      renderErrorState(tbody.firstElementChild.firstElementChild, err.message, loadExchanges);
    }
  }

  function highlightSelectedRow(seq) {
    qsa("#exchange-rows tr").forEach((r) => {
      r.classList.toggle("selected", r.dataset.seq === String(seq));
    });
  }

  function resetFilters() {
    qs("#filter-query").value = "";
    qs("#filter-method").value = "";
    qs("#filter-status").value = "";
    loadExchanges();
  }

  async function selectExchange(seq) {
    state.selectedSeq = seq;
    highlightSelectedRow(seq);

    const drawer = qs("#detail-drawer");
    drawer.innerHTML = `
      <div class="skeleton skeleton-line"></div>
      <div class="skeleton skeleton-line short"></div>
      <div class="skeleton skeleton-line"></div>
    `;

    try {
      const [exRes, curlRes] = await Promise.all([
        fetch(`/api/exchanges/${seq}`),
        fetch(`/api/exchanges/${seq}/curl`),
      ]);
      if (!exRes.ok) throw new Error(`Exchange fetch failed (${exRes.status})`);
      const ex = await exRes.json();
      const curlData = curlRes.ok ? await curlRes.json() : { curl: "" };
      state.selectedExchange = ex;
      state.currentCurl = curlData.curl || "";
      const hasSSE = (ex.response.stream_chunks || []).length > 0;
      if (state.drawerTab === "sse" && !hasSSE) state.drawerTab = "overview";
      renderExchangeDrawer();
    } catch (err) {
      renderErrorState(drawer, err.message, () => selectExchange(seq));
    }
  }

  function formatHeadersMap(headersObj) {
    const keys = Object.keys(headersObj || {}).sort();
    if (keys.length === 0) return "(none)";
    return keys.map((k) => `${k}: ${(headersObj[k] || []).join(", ")}`).join("\n");
  }

  function renderExchangeDrawer() {
    const ex = state.selectedExchange;
    const drawer = qs("#detail-drawer");
    if (!ex || !drawer) return;

    const chunks = ex.response.stream_chunks || [];
    const statusClass = ex.response.status >= 500 ? "bad" : (ex.response.status >= 400 ? "warn" : "ok");
    const methodLower = String(ex.request.method || "GET").toLowerCase();

    const subTabs = [
      { id: "overview", label: "Overview" },
      { id: "headers", label: "Headers" },
      ...(chunks.length > 0 ? [{ id: "sse", label: `SSE (${chunks.length})` }] : []),
      { id: "merkle", label: "Merkle Proof" },
    ];

    let bodyHTML = "";
    if (state.drawerTab === "overview") {
      bodyHTML = `
        <div class="drawer-section-label">Request Body</div>
        <pre class="code-box">${escapeHTML(prettyMaybeJSON(ex.request.body || ""))}</pre>
        <div class="drawer-section-label">Response Body (${ex.response.status})</div>
        <pre class="code-box">${escapeHTML(prettyMaybeJSON(ex.response.body || ""))}</pre>
      `;
    } else if (state.drawerTab === "headers") {
      bodyHTML = `
        <div class="drawer-section-label">Request Headers</div>
        <pre class="code-box">${escapeHTML(formatHeadersMap(ex.request.headers))}</pre>
        <div class="drawer-section-label">Response Headers</div>
        <pre class="code-box">${escapeHTML(formatHeadersMap(ex.response.headers))}</pre>
      `;
    } else if (state.drawerTab === "sse") {
      const lines = chunks.map((c, idx) => `#${idx + 1} (+${Number(c.delta_ms || 0).toFixed(2)}ms) ${c.event ? "[" + c.event + "] " : ""}${c.data}`).join("\n");
      bodyHTML = `
        <div class="drawer-section-label">SSE Stream Chunks (${chunks.length})</div>
        <pre class="code-box">${escapeHTML(lines)}</pre>
      `;
    } else if (state.drawerTab === "merkle") {
      bodyHTML = `
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-key">Sequence</div><div class="kv-val tabular">#${ex.seq}</div></div>
          <div class="kv-item"><div class="kv-key">Duration</div><div class="kv-val tabular">${Number(ex.duration_ms || 0).toFixed(2)} ms</div></div>
          <div class="kv-item"><div class="kv-key">Exchange ID</div><div class="kv-val mono">${escapeHTML(ex.id || "-")}</div></div>
          <div class="kv-item"><div class="kv-key">Redactions</div><div class="kv-val tabular">${ex.meta ? ex.meta.redactions_applied : 0}</div></div>
          <div class="kv-item"><div class="kv-key">Prev Hash</div><div class="kv-val mono">${escapeHTML(ex.prev_hash || "-")}</div></div>
          <div class="kv-item"><div class="kv-key">Entry Hash</div><div class="kv-val mono">${escapeHTML(ex.entry_hash || "-")}</div></div>
        </div>
      `;
    }

    drawer.innerHTML = `
      <div class="drawer-header">
        <div class="min-w-0">
          <div class="drawer-title">
            <span class="tabular">#${ex.seq}</span>
            <span class="method-badge ${escapeHTML(methodLower)}">${escapeHTML(ex.request.method)}</span>
            <span class="mono truncate">${escapeHTML(ex.request.path)}</span>
          </div>
          <div class="drawer-meta-line">
            <span class="pill ${statusClass} tabular">${ex.response.status}</span>
            <span class="tabular">${Number(ex.duration_ms || 0).toFixed(2)} ms</span>
            <span class="mono">entry=${escapeHTML((ex.entry_hash || "").slice(0, 12))}</span>
          </div>
        </div>
        <button class="btn-secondary" id="btn-copy-curl" type="button">
          ${iconSVG("copy", 16)}
          <span>Copy cURL</span>
        </button>
      </div>
      <div class="subtabs" role="tablist" aria-label="Exchange detail tabs">
        ${subTabs.map((t) => `<button class="subtab ${state.drawerTab === t.id ? "active" : ""}" data-drawer-tab="${t.id}" type="button">${escapeHTML(t.label)}</button>`).join("")}
      </div>
      ${bodyHTML}
    `;

    drawer.querySelectorAll("[data-drawer-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.drawerTab = btn.dataset.drawerTab;
        renderExchangeDrawer();
      });
    });

    const copyBtn = qs("#btn-copy-curl");
    if (copyBtn) {
      copyBtn.addEventListener("click", () => copyText(state.currentCurl, "Copied cURL command", copyBtn));
    }
  }

  async function loadOpenAPI() {
    const view = qs("#openapi-view");
    try {
      const res = await fetch("/api/openapi");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const doc = await res.json();
      state.openapiText = JSON.stringify(doc, null, 2);
      view.textContent = state.openapiText;
      const pathCount = Object.keys(doc.paths || {}).length;
      qs("#openapi-endpoint-pill").textContent = `${pathCount} ${pathCount === 1 ? "path" : "paths"}`;
    } catch (err) {
      view.textContent = `Error loading OpenAPI specification: ${err.message}`;
    }
  }

  async function loadDiff() {
    const pill = qs("#diff-summary-pill");
    const container = qs("#diff-content");
    const navBadge = qs("#nav-badge-diff");
    try {
      const res = await fetch("/api/diff");
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      if (!data.available) {
        pill.className = "pill";
        pill.textContent = "No candidate tape loaded";
        navBadge.textContent = "-";
        container.innerHTML = `
          <div class="state-card">
            ${iconSVG("terminal", 24)}
            <h3>Single-tape mode</h3>
            <p>Launch the inspector with a candidate tape to compute semantic schema and behavioral diffs.</p>
            <button class="btn-secondary" type="button" id="btn-copy-diff-cli">
              ${iconSVG("copy", 16)}
              <span>Copy Diff CLI Command</span>
            </button>
          </div>
        `;
        const cliBtn = qs("#btn-copy-diff-cli");
        if (cliBtn) {
          cliBtn.addEventListener("click", () => copyText("refract inspect baseline.tape --diff candidate.tape", "Copied CLI command", cliBtn));
        }
        return;
      }
      const rep = data.report;
      const count = (rep.findings || []).length;
      navBadge.className = "nav-badge tabular " + (rep.summary.passed ? "ok" : "bad");
      navBadge.textContent = String(count);
      renderFindingsList(pill, container, rep, "No semantic divergences detected.");
    } catch (err) {
      renderErrorState(container, err.message, loadDiff);
    }
  }

  async function loadPolicy() {
    const container = qs("#policy-content");
    const pill = qs("#policy-summary-pill");
    const navBadge = qs("#nav-badge-policy");
    const reqHSTS = qs("#policy-require-hsts").checked;
    const reqCSP = qs("#policy-require-csp").checked;
    try {
      const res = await fetch(`/api/policy?require_hsts=${reqHSTS}&require_csp=${reqCSP}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const rep = await res.json();
      navBadge.className = "nav-badge tabular " + (rep.summary.passed ? "ok" : "bad");
      navBadge.textContent = rep.summary.passed ? "PASS" : String(rep.summary.breaking);
      renderFindingsList(pill, container, rep, "All security and SLO policy checks passed.");
    } catch (err) {
      renderErrorState(container, err.message, loadPolicy);
    }
  }

  async function loadCodegen() {
    const view = qs("#codegen-view");
    const lang = qs("#codegen-lang").value;
    try {
      const res = await fetch(`/api/codegen?lang=${encodeURIComponent(lang)}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      state.codegenText = data.code || "";
      view.textContent = state.codegenText;
    } catch (err) {
      view.textContent = `Error generating contract tests: ${err.message}`;
    }
  }

  function renderFindingsList(pill, container, rep, emptyText) {
    pill.className = "pill " + (rep.summary.passed ? "ok" : "bad");
    pill.textContent = rep.summary.passed
      ? `PASS (${rep.summary.warnings} warn, ${rep.summary.info} info)`
      : `FAIL (${rep.summary.breaking} breaking, ${rep.summary.warnings} warn)`;
    const findings = rep.findings || [];
    if (findings.length === 0) {
      container.innerHTML = `
        <div class="state-card">
          ${iconSVG("shield", 24)}
          <h3>All checks clear</h3>
          <p>${escapeHTML(emptyText)}</p>
        </div>
      `;
      return;
    }
    container.innerHTML = findings.map((f) => {
      const cls = f.severity === "BREAKING" ? "bad" : (f.severity === "WARNING" ? "warn" : "ok");
      return `
        <div class="diff-card">
          <div class="diff-card-head">
            <span class="pill ${cls}">${escapeHTML(f.severity)}</span>
            <strong>${escapeHTML(f.kind)}</strong>
            <span class="mono">${escapeHTML(f.endpoint)} ${escapeHTML(f.path || "")}</span>
          </div>
          <div class="diff-card-msg">${escapeHTML(f.message)}</div>
        </div>
      `;
    }).join("");
  }

  async function verifyChain() {
    const btn = qs("#btn-verify-chain");
    if (!btn || btn.disabled) return;
    const width = btn.getBoundingClientRect().width;
    if (width > 0) btn.style.minWidth = `${Math.ceil(width)}px`;
    const origHTML = btn.innerHTML;
    btn.disabled = true;
    btn.setAttribute("aria-busy", "true");
    btn.innerHTML = `<span class="spin">${iconSVG("spinner", 16)}</span><span>Verifying...</span>`;

    try {
      const res = await fetch("/api/verify-chain", { method: "POST" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const audit = await res.json();
      renderAuditBadge(audit);
      renderAuditSection(audit, state.summaryData);
      showToast(
        audit.valid ? "Merkle chain verified" : "Merkle tampering detected",
        audit.valid ? "ok" : "bad",
        `tip=${(audit.tip_hash || "").slice(0, 14)} · ${audit.total_exchanges} exchanges`
      );
    } catch (err) {
      showToast("Verification failed", "bad", err.message);
    } finally {
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
      btn.innerHTML = origHTML;
    }
  }

  // Command Palette (0ms instant open)
  function rebuildCommandItems() {
    const base = [
      { id: "tab-traffic", label: "Go to Traffic Waterfall", group: "View", run: () => switchTab("traffic") },
      { id: "tab-diff", label: "Go to Semantic Diff", group: "View", run: () => switchTab("diff") },
      { id: "tab-openapi", label: "Go to OpenAPI 3.1 Schema", group: "View", run: () => switchTab("openapi") },
      { id: "tab-policy", label: "Go to Security & SLO Policy", group: "View", run: () => switchTab("policy") },
      { id: "tab-codegen", label: "Go to Contract Codegen", group: "View", run: () => switchTab("codegen") },
      { id: "tab-audit", label: "Go to Merkle Audit", group: "View", run: () => switchTab("audit") },
      { id: "act-verify", label: "Verify Merkle Chain Integrity", group: "Action", run: () => verifyChain() },
      { id: "act-theme", label: "Toggle Light / Dark Theme", group: "Action", run: () => applyTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark") },
      { id: "act-copy-openapi", label: "Copy OpenAPI 3.1 JSON", group: "Action", run: () => copyText(state.openapiText, "Copied OpenAPI 3.1 JSON") },
      { id: "act-copy-codegen", label: "Copy Generated Contract Tests", group: "Action", run: () => copyText(state.codegenText, "Copied contract tests") },
      { id: "act-reset", label: "Reset Traffic Filters", group: "Action", run: () => resetFilters() },
    ];
    const exItems = (state.allExchanges || []).map((ex) => ({
      id: `ex-${ex.seq}`,
      label: `#${ex.seq} ${ex.request.method} ${ex.request.path} (${ex.response.status})`,
      group: "Exchange",
      run: () => {
        switchTab("traffic");
        selectExchange(ex.seq);
      },
    }));
    state.cmdkItems = base.concat(exItems);
  }

  function openCmdk() {
    rebuildCommandItems();
    const backdrop = qs("#cmdk-backdrop");
    const input = qs("#cmdk-input");
    backdrop.hidden = false;
    input.value = "";
    state.cmdkIndex = 0;
    renderCmdkList("");
    input.focus();
  }

  function closeCmdk() {
    qs("#cmdk-backdrop").hidden = true;
  }

  function renderCmdkList(query) {
    const q = query.trim().toLowerCase();
    state.cmdkFiltered = q
      ? state.cmdkItems.filter((item) => item.label.toLowerCase().includes(q) || item.group.toLowerCase().includes(q))
      : state.cmdkItems;
    if (state.cmdkIndex >= state.cmdkFiltered.length) state.cmdkIndex = 0;

    const listEl = qs("#cmdk-list");
    if (state.cmdkFiltered.length === 0) {
      listEl.innerHTML = `<div class="drawer-empty" style="padding:18px;text-align:center">No matching commands or exchanges.</div>`;
      return;
    }
    listEl.innerHTML = state.cmdkFiltered.map((item, idx) => `
      <button class="cmdk-item ${idx === state.cmdkIndex ? "active" : ""}" data-cmdk-idx="${idx}" role="option" aria-selected="${idx === state.cmdkIndex}" type="button">
        <span class="cmdk-item-left min-w-0">
          <span class="truncate">${escapeHTML(item.label)}</span>
        </span>
        <span class="cmdk-item-group">${escapeHTML(item.group)}</span>
      </button>
    `).join("");

    listEl.querySelectorAll("[data-cmdk-idx]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const chosen = state.cmdkFiltered[Number(btn.dataset.cmdkIdx)];
        closeCmdk();
        if (chosen) chosen.run();
      });
    });
  }

  // Event Wiring
  qsa(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  qs("#btn-toggle-sidebar").addEventListener("click", () => {
    qs("#app-shell").classList.toggle("sidebar-collapsed");
  });

  qs("#btn-theme-toggle").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    applyTheme(cur === "dark" ? "light" : "dark");
  });

  qs("#btn-open-cmdk").addEventListener("click", openCmdk);
  qs("#btn-sidebar-cmdk").addEventListener("click", openCmdk);
  qs("#cmdk-backdrop").addEventListener("click", (e) => {
    if (e.target.id === "cmdk-backdrop") closeCmdk();
  });

  qs("#cmdk-input").addEventListener("input", (e) => {
    state.cmdkIndex = 0;
    renderCmdkList(e.target.value);
  });

  qs("#cmdk-input").addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      closeCmdk();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      if (state.cmdkFiltered.length > 0) {
        state.cmdkIndex = (state.cmdkIndex + 1) % state.cmdkFiltered.length;
        renderCmdkList(e.target.value);
      }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (state.cmdkFiltered.length > 0) {
        state.cmdkIndex = (state.cmdkIndex - 1 + state.cmdkFiltered.length) % state.cmdkFiltered.length;
        renderCmdkList(e.target.value);
      }
    } else if (e.key === "Enter") {
      e.preventDefault();
      const chosen = state.cmdkFiltered[state.cmdkIndex];
      closeCmdk();
      if (chosen) chosen.run();
    }
  });

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (qs("#cmdk-backdrop").hidden) openCmdk();
      else closeCmdk();
      return;
    }
    if (!qs("#cmdk-backdrop").hidden) return;
    const tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : "";
    if (tag === "input" || tag === "select" || tag === "textarea") {
      if (e.key === "Escape") e.target.blur();
      return;
    }
    const tabMap = { "1": "traffic", "2": "diff", "3": "openapi", "4": "policy", "5": "codegen", "6": "audit" };
    if (tabMap[e.key]) {
      switchTab(tabMap[e.key]);
    } else if (e.key === "/") {
      e.preventDefault();
      switchTab("traffic");
      qs("#filter-query").focus();
    } else if (e.key === "v") {
      verifyChain();
    } else if (e.key === "c" && state.activeTab === "traffic" && state.currentCurl) {
      copyText(state.currentCurl, "Copied cURL command", qs("#btn-copy-curl"));
    } else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && state.activeTab === "traffic" && state.exchanges.length > 0) {
      e.preventDefault();
      const idx = state.exchanges.findIndex((ex) => ex.seq === state.selectedSeq);
      const delta = e.key === "ArrowDown" ? 1 : -1;
      const next = idx < 0 ? 0 : Math.max(0, Math.min(state.exchanges.length - 1, idx + delta));
      selectExchange(state.exchanges[next].seq);
    }
  });

  qs("#btn-verify-chain").addEventListener("click", verifyChain);
  qs("#btn-copy-openapi").addEventListener("click", (e) => copyText(state.openapiText, "Copied OpenAPI 3.1 JSON", e.currentTarget));
  qs("#btn-copy-codegen").addEventListener("click", (e) => copyText(state.codegenText, "Copied generated contract tests", e.currentTarget));
  qs("#btn-copy-audit").addEventListener("click", (e) => copyText(state.auditText, "Copied Merkle proof JSON", e.currentTarget));
  qs("#btn-reset-filters").addEventListener("click", resetFilters);

  qs("#policy-require-hsts").addEventListener("change", loadPolicy);
  qs("#policy-require-csp").addEventListener("change", loadPolicy);
  qs("#codegen-lang").addEventListener("change", loadCodegen);
  qs("#filter-query").addEventListener("input", loadExchanges);
  qs("#filter-method").addEventListener("change", loadExchanges);
  qs("#filter-status").addEventListener("change", loadExchanges);

  initTheme();
  rebuildCommandItems();
  loadSummary();
  loadExchanges();
  loadOpenAPI();
  loadDiff();
  loadPolicy();
  loadCodegen();
})();
