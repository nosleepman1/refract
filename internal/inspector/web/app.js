(function () {
  const state = { openapiText: "", codegenText: "", currentCurl: "" };

  function qs(sel) { return document.querySelector(sel); }
  function qsa(sel) { return Array.from(document.querySelectorAll(sel)); }

  qsa(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      qsa(".tab").forEach((b) => b.classList.remove("active"));
      qsa(".panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      qs("#panel-" + btn.dataset.tab).classList.add("active");
    });
  });

  async function loadSummary() {
    const res = await fetch("/api/summary");
    const data = await res.json();
    qs("#tape-meta").textContent = `${data.header.version} | redaction=${data.header.redaction_mode} | tip=${(data.audit.tip_hash || "").slice(0, 12)}`;
    qs("#kpi-exchanges").textContent = data.audit.total_exchanges;
    qs("#kpi-endpoints").textContent = data.audit.unique_endpoints;
    qs("#kpi-latency").textContent = `${data.audit.latency_summary.p50_ms.toFixed(1)} / ${data.audit.latency_summary.p95_ms.toFixed(1)} ms`;
    qs("#kpi-redactions").textContent = data.total_redactions;
    renderAuditBadge(data.audit);
    renderSignatureBadge(data);
    qs("#audit-view").textContent = JSON.stringify(data.audit, null, 2);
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
    badge.classList.remove("ok", "bad");
    if (audit.valid) {
      badge.classList.add("ok");
      badge.textContent = "Merkle: VALID";
    } else {
      badge.classList.add("bad");
      badge.textContent = "Merkle: TAMPERED";
    }
  }

  async function loadExchanges() {
    const params = new URLSearchParams();
    const q = qs("#filter-query").value.trim();
    const method = qs("#filter-method").value;
    const status = qs("#filter-status").value;
    if (q) params.set("q", q);
    if (method) params.set("method", method);
    if (status) params.set("status", status);

    const res = await fetch("/api/exchanges?" + params.toString());
    const list = await res.json();
    const tbody = qs("#exchange-rows");
    tbody.innerHTML = "";
    list.forEach((ex) => {
      const tr = document.createElement("tr");
      const statusClass = ex.response.status >= 500 ? "bad" : (ex.response.status >= 400 ? "warn" : "ok");
      tr.innerHTML = `
        <td class="tabular">${ex.seq}</td>
        <td><span class="method-badge">${escapeHTML(ex.request.method)}</span></td>
        <td class="mono">${escapeHTML(ex.request.path)}</td>
        <td><span class="pill ${statusClass} tabular">${ex.response.status}</span></td>
        <td class="num tabular">${ex.duration_ms.toFixed(2)} ms</td>
        <td class="mono">${escapeHTML((ex.entry_hash || "").slice(0, 12))}</td>
      `;
      tr.addEventListener("click", () => {
        qsa("#exchange-rows tr").forEach((r) => r.classList.remove("selected"));
        tr.classList.add("selected");
        loadExchangeDetail(ex.seq);
      });
      tbody.appendChild(tr);
    });
  }

  async function loadExchangeDetail(seq) {
    const [exRes, curlRes] = await Promise.all([
      fetch(`/api/exchanges/${seq}`),
      fetch(`/api/exchanges/${seq}/curl`),
    ]);
    const ex = await exRes.json();
    const curlData = await curlRes.json();
    state.currentCurl = curlData.curl || "";

    const chunks = ex.response.stream_chunks || [];
    const sseHTML = chunks.length > 0
      ? `<h4>SSE Stream Chunks (${chunks.length})</h4><pre class="code-box">${escapeHTML(chunks.map((c, idx) => `#${idx + 1} (+${c.delta_ms.toFixed(2)}ms) ${c.event ? "[" + c.event + "] " : ""}${c.data}`).join("\n"))}</pre>`
      : "";

    const drawer = qs("#detail-drawer");
    drawer.innerHTML = `
      <div class="panel-header">
        <h2>#${ex.seq} ${escapeHTML(ex.request.method)} ${escapeHTML(ex.request.path)}</h2>
        <button class="btn-secondary" id="btn-copy-curl" type="button">Copy cURL</button>
      </div>
      <div class="mono" style="margin-bottom:8px;color:var(--text-muted)">
        ${escapeHTML(ex.id)} | prev=${escapeHTML((ex.prev_hash || "").slice(0, 14))} | entry=${escapeHTML((ex.entry_hash || "").slice(0, 14))}
      </div>
      <h4>Request Body</h4>
      <pre class="code-box">${escapeHTML(prettyMaybeJSON(ex.request.body || "(empty)"))}</pre>
      <h4>Response (${ex.response.status})</h4>
      <pre class="code-box">${escapeHTML(prettyMaybeJSON(ex.response.body || "(empty)"))}</pre>
      ${sseHTML}
    `;
    const copyBtn = qs("#btn-copy-curl");
    if (copyBtn) {
      copyBtn.addEventListener("click", () => {
        if (navigator.clipboard && state.currentCurl) {
          navigator.clipboard.writeText(state.currentCurl);
          copyBtn.textContent = "Copied!";
          setTimeout(() => { copyBtn.textContent = "Copy cURL"; }, 1200);
        }
      });
    }
  }

  async function loadOpenAPI() {
    const res = await fetch("/api/openapi");
    const doc = await res.json();
    state.openapiText = JSON.stringify(doc, null, 2);
    qs("#openapi-view").textContent = state.openapiText;
  }

  async function loadDiff() {
    const res = await fetch("/api/diff");
    const data = await res.json();
    const pill = qs("#diff-summary-pill");
    const container = qs("#diff-content");
    if (!data.available) {
      pill.textContent = "No candidate tape loaded (use --diff)";
      container.innerHTML = `<div class="drawer-empty">Launch with <code>refract inspect baseline.tape --diff candidate.tape</code> to view semantic contract diffs.</div>`;
      return;
    }
    renderFindingsList(pill, container, data.report, "No divergences detected.");
  }

  async function loadPolicy() {
    const reqHSTS = qs("#policy-require-hsts").checked;
    const res = await fetch(`/api/policy?require_hsts=${reqHSTS}`);
    const rep = await res.json();
    renderFindingsList(qs("#policy-summary-pill"), qs("#policy-content"), rep, "All security and SLO policy checks passed.");
  }

  async function loadCodegen() {
    const lang = qs("#codegen-lang").value;
    const res = await fetch(`/api/codegen?lang=${encodeURIComponent(lang)}`);
    const data = await res.json();
    state.codegenText = data.code || "";
    qs("#codegen-view").textContent = state.codegenText;
  }

  function renderFindingsList(pill, container, rep, emptyText) {
    pill.className = "pill " + (rep.summary.passed ? "ok" : "bad");
    pill.textContent = rep.summary.passed
      ? `PASS (${rep.summary.warnings} warn, ${rep.summary.info} info)`
      : `FAIL (${rep.summary.breaking} breaking, ${rep.summary.warnings} warn)`;
    container.innerHTML = (rep.findings || []).map((f) => {
      const cls = f.severity === "BREAKING" ? "bad" : (f.severity === "WARNING" ? "warn" : "ok");
      return `
        <div class="diff-card">
          <span class="pill ${cls}">${escapeHTML(f.severity)}</span>
          <strong style="margin-left:8px">${escapeHTML(f.kind)}</strong>
          <span class="mono" style="margin-left:8px">${escapeHTML(f.endpoint)} ${escapeHTML(f.path || "")}</span>
          <div style="margin-top:6px;color:var(--text-muted)">${escapeHTML(f.message)}</div>
        </div>
      `;
    }).join("") || `<div class="drawer-empty">${escapeHTML(emptyText)}</div>`;
  }

  qs("#btn-verify-chain").addEventListener("click", async () => {
    const res = await fetch("/api/verify-chain", { method: "POST" });
    const audit = await res.json();
    renderAuditBadge(audit);
    qs("#audit-view").textContent = JSON.stringify(audit, null, 2);
  });

  qs("#btn-copy-openapi").addEventListener("click", () => {
    if (navigator.clipboard && state.openapiText) {
      navigator.clipboard.writeText(state.openapiText);
    }
  });

  qs("#btn-copy-codegen").addEventListener("click", () => {
    if (navigator.clipboard && state.codegenText) {
      navigator.clipboard.writeText(state.codegenText);
    }
  });

  qs("#policy-require-hsts").addEventListener("change", loadPolicy);
  qs("#codegen-lang").addEventListener("change", loadCodegen);
  qs("#filter-query").addEventListener("input", loadExchanges);
  qs("#filter-method").addEventListener("change", loadExchanges);
  qs("#filter-status").addEventListener("change", loadExchanges);

  function prettyMaybeJSON(raw) {
    try { return JSON.stringify(JSON.parse(raw), null, 2); } catch (_) { return raw; }
  }

  function escapeHTML(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
  }

  loadSummary();
  loadExchanges();
  loadOpenAPI();
  loadDiff();
  loadPolicy();
  loadCodegen();
})();
