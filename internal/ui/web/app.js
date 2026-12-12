(() => {
  "use strict";

  let savedConfig = null;
  let draftConfig = null;
  let logFilter = "all";
  let logQuery = "";
  let latestLogEntries = [];
  let autoRefresh = true;
  let refreshTimer = null;
  let toastTimer = null;

  // Host rule editor state
  let editingHostIdx = -1;
  let hrDraftCountries = ["GB"];

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  const REASON_LABELS = {
    disabled: "Geo-blocking paused",
    private_ip: "Private / LAN network",
    ip_allowlist: "IP allowlist",
    ip_blocklist: "IP blocklist",
    country_allowed: "Global country allow",
    country_blocked: "Global country block",
    host_rule_allowed: "Host rule allow",
    host_rule_blocked: "Host rule block",
    host_rule_bypass: "Host rule bypass",
    unknown_allowed: "Unknown country (allowed)",
    unknown_blocked: "Unknown country (blocked)",
    sni_required_blocked: "Missing or incomplete TLS SNI (blocked)",
    host_required_blocked: "Missing HTTP Host header (blocked)",
    direct_ip_blocked: "Direct-IP access blocked",
    threat_ip_blocked: "Known attacker IP list",
    tor_exit_blocked: "Tor exit node",
    scanner_probe_blocked: "HTTP scanner probe blocked",
    auto_banned: "Temporarily auto-banned",
    auto_ban_scanner: "Auto-ban (HTTP scanner probe)",
    auto_ban_errors: "Auto-ban (HTTP error spike)",
    auto_ban_burst: "Auto-ban (connection burst)",
    letsencrypt_http01: "Let's Encrypt HTTP-01",
    letsencrypt_tls_alpn: "Let's Encrypt TLS-ALPN-01"
  };

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg, type = "ok") {
    const el = $("#toast");
    el.textContent = msg;
    el.className = `toast ${type}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 4000);
  }

  async function api(url, opts = {}) {
    const res = await fetch(url, {
      credentials: "same-origin",
      ...opts,
      headers: {
        ...(opts.body && !(opts.body instanceof FormData) ? { "Content-Type": "application/json" } : {}),
        ...(opts.headers || {})
      }
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && url !== "/api/auth/login") {
      showLogin();
      throw new Error("Session expired");
    }
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function showLogin() {
    clearInterval(refreshTimer);
    $("#app").classList.add("hidden");
    $("#login-overlay").classList.remove("hidden");
    $("#login-password").value = "";
    $("#login-error").classList.add("hidden");
    setTimeout(() => $("#login-password").focus(), 50);
  }

  function showApp(authRequired, defaultPassword = false) {
    $("#login-overlay").classList.add("hidden");
    $("#app").classList.remove("hidden");
    $("#logout-btn").classList.toggle("hidden", !authRequired);
    $("#no-auth-banner").classList.toggle("hidden", authRequired);
    $("#default-pw-banner").classList.toggle("hidden", !defaultPassword);
  }

  function deepClone(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function isDirty() {
    return JSON.stringify(savedConfig) !== JSON.stringify(draftConfig);
  }

  function updateSaveBar() {
    const dirty = isDirty();
    $("#save-bar").classList.toggle("hidden", !dirty);
    $("#test-unsaved-note").classList.toggle("hidden", !dirty);
  }

  function renderHeaderSummary(cfg) {
    const modeText = cfg.mode === "allowlist" ? "Allow" : "Block";
    const cList = cfg.countries.length ? cfg.countries.join(", ") : "none";
    const activeHostRules = (cfg.host_rules || []).filter((hr) => hr.enabled).length;
    const hostSuffix = activeHostRules > 0 ? ` (+${activeHostRules} host${activeHostRules === 1 ? "" : "s"})` : "";

    const railPolicy = $("#rail-policy");
    const railUpstream = $("#rail-upstream");
    if (railPolicy) railPolicy.textContent = `${modeText}: ${cList}${hostSuffix}`;
    if (railUpstream) railUpstream.textContent = `${cfg.upstream_host}:${cfg.upstream_http_port}/${cfg.upstream_https_port}`;

    $("#master-enabled").checked = cfg.enabled;
    const lbl = $("#master-status-label");
    lbl.textContent = cfg.enabled ? "Active" : "Paused";
    lbl.className = "gate-label " + (cfg.enabled ? "is-on" : "is-off");
  }

  // Shared country chips + searchable grid renderer (used for both Global rules and Host rule editor)
  function renderCountryPicker({ codes, chipsEl, gridEl, searchEl, removeAttr, toggleAttr, emptyText }) {
    if (!codes.length) {
      chipsEl.innerHTML = `<span class="muted small">${esc(emptyText)}</span>`;
    } else {
      chipsEl.innerHTML = codes
        .map(
          (code) =>
            `<span class="chip"><span class="chip-code">${esc(code)}</span> ${esc(countryLabel(code))} <button type="button" ${removeAttr}="${esc(code)}" aria-label="Remove ${esc(code)}">×</button></span>`
        )
        .join("");
    }

    const q = (searchEl.value || "").trim().toLowerCase();
    const selected = new Set(codes);
    const filtered = COUNTRIES.filter(([code, name]) => !q || code.toLowerCase().includes(q) || name.toLowerCase().includes(q));

    if (!filtered.length) {
      gridEl.innerHTML = `<div class="muted small">No matching countries.</div>`;
      return;
    }
    gridEl.innerHTML = filtered
      .map(([code, name]) => {
        const active = selected.has(code) ? "active" : "";
        return `<button type="button" class="country-item ${active}" ${toggleAttr}="${esc(code)}">
          <span>${esc(name)}</span>
          <span class="country-code">${esc(code)}</span>
        </button>`;
      })
      .join("");
  }

  function renderGlobalCountries() {
    renderCountryPicker({
      codes: draftConfig.countries,
      chipsEl: $("#selected-countries"),
      gridEl: $("#country-list"),
      searchEl: $("#country-search"),
      removeAttr: "data-remove-country",
      toggleAttr: "data-toggle-country",
      emptyText: "No countries selected."
    });
  }

  function renderHostRuleEditorCountries() {
    const mode = $("#hr-mode-select").value;
    $("#hr-countries-section").classList.toggle("hidden", mode === "bypass");
    renderCountryPicker({
      codes: hrDraftCountries,
      chipsEl: $("#hr-selected-chips"),
      gridEl: $("#hr-country-grid"),
      searchEl: $("#hr-country-search"),
      removeAttr: "data-hr-remove",
      toggleAttr: "data-hr-toggle",
      emptyText: "No countries selected for this rule."
    });
  }

  function renderConfig() {
    const cfg = draftConfig;
    if (!Array.isArray(cfg.host_rules)) cfg.host_rules = [];
    renderHeaderSummary(cfg);

    $$('input[name="geo-mode"]').forEach((r) => {
      r.checked = r.value === cfg.mode;
    });
    $("#mode-allowlist-card").classList.toggle("selected", cfg.mode === "allowlist");
    $("#mode-blocklist-card").classList.toggle("selected", cfg.mode === "blocklist");
    $("#countries-heading").textContent =
      cfg.mode === "allowlist"
        ? `Allowed countries (${cfg.countries.length})`
        : `Blocked countries (${cfg.countries.length})`;

    renderGlobalCountries();

    $("#cfg-allow-le").checked = cfg.allow_letsencrypt;
    $("#cfg-allow-le-tls").checked = cfg.allow_letsencrypt_tls;
    $("#cfg-allow-private").checked = cfg.allow_private_ips;
    $("#cfg-allow-unknown").checked = cfg.allow_unknown_country;

    $("#host-rules-count").textContent = String(cfg.host_rules.length);
    const mobileHostCount = $("#host-rules-count-mobile");
    if (mobileHostCount) {
      mobileHostCount.textContent = cfg.host_rules.length > 0 ? String(cfg.host_rules.length) : "";
    }
    renderHostRulesList();
    renderHostRuleEditorCountries();

    renderIPList("#allowed-ip-list", cfg.allowed_ips, "allowed_ips");
    renderIPList("#blocked-ip-list", cfg.blocked_ips, "blocked_ips");

    $("#cfg-upstream-host").value = cfg.upstream_host;
    $("#cfg-upstream-http").value = cfg.upstream_http_port;
    $("#cfg-upstream-https").value = cfg.upstream_https_port;
    $("#cfg-block-action").value = cfg.block_action_http || "drop";
    $("#cfg-proxy-proto").value = cfg.proxy_protocol_https || "off";
    $("#cfg-trust-headers").checked = cfg.trust_proxy_headers;
    $("#cfg-geoip-auto").checked = cfg.geoip_auto_update;
    $("#cfg-geoip-url").value = cfg.geoip_custom_url || "";

    // Additional security tab fields & active count badge
    $("#cfg-block-direct-ip").checked = Boolean(cfg.block_direct_ip);
    $("#cfg-block-threat-ips").checked = Boolean(cfg.block_threat_ips);
    $("#cfg-block-tor-exits").checked = Boolean(cfg.block_tor_exits);
    $("#cfg-threat-auto").checked = cfg.threat_auto_update !== false;
    $("#cfg-autoban-enabled").checked = Boolean(cfg.auto_ban_enabled);
    $("#cfg-autoban-scanners").checked = cfg.auto_ban_scanners !== false;
    $("#cfg-autoban-errors").checked = cfg.auto_ban_errors !== false;
    $("#cfg-autoban-burst").checked = cfg.auto_ban_burst !== false;
    $("#cfg-autoban-error-thresh").value = cfg.auto_ban_error_threshold || 15;
    $("#cfg-autoban-burst-thresh").value = cfg.auto_ban_burst_threshold || 120;
    $("#cfg-autoban-window").value = cfg.auto_ban_window_sec || 60;
    $("#cfg-autoban-duration").value = cfg.auto_ban_duration_min || 60;
    $("#autoban-options").classList.toggle("is-disabled", !cfg.auto_ban_enabled);

    const activeSec = [cfg.block_direct_ip, cfg.block_threat_ips, cfg.block_tor_exits, cfg.auto_ban_enabled].filter(Boolean).length;
    $("#security-active-count").textContent = `${activeSec}/4`;
    const mobileSecCount = $("#security-count-mobile");
    if (mobileSecCount) {
      mobileSecCount.textContent = activeSec > 0 ? String(activeSec) : "";
    }

    updateSaveBar();
    if (latestLogEntries.length) renderLogs();
  }

  function toggleCountry(code) {
    const idx = draftConfig.countries.indexOf(code);
    if (idx >= 0) draftConfig.countries.splice(idx, 1);
    else {
      draftConfig.countries.push(code);
      draftConfig.countries.sort();
    }
    renderConfig();
  }

  function hostRuleHosts(hr) {
    if (Array.isArray(hr.hosts) && hr.hosts.length) return hr.hosts;
    if (hr.host) return hr.host.split(",").map((s) => s.trim()).filter(Boolean);
    return [];
  }

  function openHostEditor(idx = -1) {
    editingHostIdx = idx;
    if (idx >= 0) {
      const hr = savedConfig.host_rules[idx];
      const hosts = hostRuleHosts(hr);
      $("#hr-name-input").value = hr.name || "";
      $("#hr-host-input").value = hosts.join(", ");
      $("#hr-mode-select").value = hr.mode;
      hrDraftCountries = [...(hr.countries || [])];
      $("#host-form-title").textContent = `Edit host rule: ${hr.name || hosts[0] || ""}`;
      $("#hr-submit-btn").textContent = "Update host rule";
    } else {
      $("#hr-name-input").value = "";
      $("#hr-host-input").value = "";
      $("#hr-mode-select").value = "allowlist";
      hrDraftCountries = [...(savedConfig?.countries?.length ? savedConfig.countries : ["GB"])];
      $("#host-form-title").textContent = "New host rule";
      $("#hr-submit-btn").textContent = "Save host rule";
    }
    $("#hr-country-search").value = "";
    $("#host-editor-section").classList.remove("hidden");
    renderHostRuleEditorCountries();
    $("#hr-name-input").focus();
  }

  function closeHostEditor() {
    editingHostIdx = -1;
    $("#host-editor-section").classList.add("hidden");
    $("#hr-name-input").value = "";
    $("#hr-host-input").value = "";
    $("#hr-country-search").value = "";
  }

  function renderHostRulesList() {
    const list = $("#host-rules-list");
    const rules = draftConfig.host_rules || [];
    if (!rules.length) {
      list.innerHTML = `<div class="muted small">No host-specific rules yet. All hosts currently follow global rules — click <strong>+ New host rule</strong> to override a specific domain.</div>`;
      return;
    }

    list.innerHTML = rules
      .map((hr, idx) => {
        const hosts = hostRuleHosts(hr);
        const modeTag =
          hr.mode === "bypass"
            ? `<span class="tag tag-warn">Bypass</span>`
            : hr.mode === "blocklist"
            ? `<span class="tag tag-danger">Blocklist</span>`
            : `<span class="tag tag-ok">Allowlist</span>`;
        const stateTag = hr.enabled ? "" : `<span class="tag tag-muted">Paused</span>`;
        const titleHtml = `<span class="host-rule-name">${esc(hr.name || hosts[0] || "Unnamed rule")}</span>`;
        const hostsHtml = hosts.map((h) => `<span class="host-pill">${esc(h)}</span>`).join("");
        const countriesHtml =
          hr.mode === "bypass"
            ? `<span class="muted small">All countries allowed for these hosts</span>`
            : (hr.countries || []).length
            ? (hr.countries || []).map((c) => `<span class="mini-code">${esc(c)}</span>`).join("")
            : `<span class="muted small">No countries listed</span>`;

        return `<div class="host-rule-row ${hr.enabled ? "" : "is-paused"}">
          <div class="host-rule-main">
            <div class="host-rule-head">${titleHtml}${modeTag}${stateTag}</div>
            <div class="host-pills">${hostsHtml}</div>
            <div class="host-codes">${countriesHtml}</div>
          </div>
          <div class="btn-group">
            <button class="btn btn-outline btn-sm" data-hr-toggle-enabled="${idx}" type="button">${hr.enabled ? "Pause" : "Enable"}</button>
            <button class="btn btn-outline btn-sm" data-hr-edit="${idx}" type="button">Edit</button>
            <button class="btn btn-danger btn-sm" data-hr-delete="${idx}" type="button">Delete</button>
          </div>
        </div>`;
      })
      .join("");
  }

  function renderIPList(selector, items, key) {
    const ul = $(selector);
    if (!items.length) {
      ul.innerHTML = `<li class="muted font-sans">No entries configured.</li>`;
      return;
    }
    ul.innerHTML = items
      .map(
        (ip, i) =>
          `<li><span>${esc(ip)}</span><button type="button" data-remove-ip="${key}:${i}" aria-label="Remove ${esc(ip)}">×</button></li>`
      )
      .join("");
  }

  function renderGeoIPInfo(info) {
    const railGeo = $("#rail-geoip");
    if (railGeo) {
      railGeo.textContent = info && info.loaded ? (info.build_date || "Loaded") : "Not loaded";
    }

    const box = $("#geoip-status-box");
    if (!info || !info.loaded) {
      box.innerHTML = `<div class="text-danger">GeoIP database not loaded. ${esc(info?.error || "")}</div>`;
      return;
    }
    const mb = (info.size_bytes / (1024 * 1024)).toFixed(2);
    box.innerHTML = `
      <div><div class="muted small">Status</div><div class="text-ok text-strong">Loaded</div></div>
      <div><div class="muted small">Source</div><div>${esc(info.source || info.database_type)}</div></div>
      <div><div class="muted small">Build date</div><div class="mono">${esc(info.build_date || "–")}</div></div>
      <div><div class="muted small">Size</div><div class="mono">${mb} MB</div></div>
    `;
  }

  function formatRemaining(sec) {
    if (sec >= 3600) {
      const h = Math.floor(sec / 3600);
      const m = Math.floor((sec % 3600) / 60);
      return `${h}h ${m}m left`;
    }
    if (sec >= 60) return `${Math.ceil(sec / 60)}m left`;
    return `${sec}s left`;
  }

  function renderSecurityStatus(sec) {
    if (!sec) return;
    const t = sec.threats || {};
    const box = $("#threat-status-box");
    const attackerText = t.threat_loaded
      ? `<span class="text-ok text-strong">${t.threat_ip_count.toLocaleString("en-US")} IPs + ${t.threat_cidr_count.toLocaleString("en-US")} CIDRs</span>`
      : t.threat_error
      ? `<span class="text-danger">${esc(t.threat_error)}</span>`
      : `<span class="muted">Not loaded yet</span>`;
    const torText = t.tor_loaded
      ? `<span class="text-ok text-strong">${t.tor_ip_count.toLocaleString("en-US")} exit nodes</span>`
      : t.tor_error
      ? `<span class="text-danger">${esc(t.tor_error)}</span>`
      : `<span class="muted">Not loaded yet</span>`;
    const updatedRaw = t.threat_updated_at || t.tor_updated_at || "";
    const updatedText = updatedRaw ? new Date(updatedRaw).toLocaleString("en-GB", { hour12: false }) : "–";
    const sourceText = [t.threat_source, t.tor_source].filter(Boolean).join(" · ") || "Downloaded on enable or manual update";

    box.innerHTML = `
      <div><div class="muted small">Known attackers</div><div class="mono">${attackerText}</div></div>
      <div><div class="muted small">Tor exit nodes</div><div class="mono">${torText}</div></div>
      <div><div class="muted small">Active feeds</div><div>${esc(sourceText)}</div></div>
      <div><div class="muted small">Last updated</div><div class="mono">${esc(updatedText)}</div></div>
    `;

    const bans = sec.active_bans || [];
    $("#active-bans-count").textContent = String(bans.length);
    $("#clear-bans-btn").classList.toggle("hidden", bans.length === 0);
    const list = $("#active-bans-list");
    if (!bans.length) {
      list.innerHTML = `<div class="muted small">No IPs are currently auto-banned.</div>`;
      return;
    }
    list.innerHTML = bans
      .map((b) => {
        const cc = b.country_code ? `<span class="mini-code">${esc(b.country_code)}</span>` : "";
        const reason = REASON_LABELS[b.reason] || b.reason;
        return `<div class="ban-row">
          <div class="ban-row-left">
            <code>${esc(b.ip)}</code>
            ${cc}
            <span class="muted">${esc(reason)}</span>
            <span class="mono small text-danger">${esc(formatRemaining(b.remaining_sec))}</span>
          </div>
          <button class="btn btn-outline btn-sm" type="button" data-unban-ip="${esc(b.ip)}">Unban</button>
        </div>`;
      })
      .join("");
  }

  async function loadConfig() {
    savedConfig = await api("/api/config");
    if (!Array.isArray(savedConfig.host_rules)) savedConfig.host_rules = [];
    draftConfig = deepClone(savedConfig);
    renderConfig();
  }

  async function saveConfig(cfgToSave = draftConfig, toastMsg = "Changes saved") {
    try {
      const updated = await api("/api/config", {
        method: "PUT",
        body: JSON.stringify(cfgToSave)
      });
      if (!Array.isArray(updated.host_rules)) updated.host_rules = [];
      savedConfig = updated;
      draftConfig = deepClone(updated);
      renderConfig();
      showToast(toastMsg, "ok");
      return true;
    } catch (err) {
      showToast(err.message, "error");
      return false;
    }
  }

  // Atomically persists a single-section change (host rule, IP list, master toggle, 1-click log block)
  // without clobbering or prematurely saving unsaved edits in other tabs.
  async function savePatch(mutateFn, syncField, toastMsg) {
    const next = deepClone(savedConfig);
    if (!Array.isArray(next.host_rules)) next.host_rules = [];
    mutateFn(next);
    try {
      const updated = await api("/api/config", {
        method: "PUT",
        body: JSON.stringify(next)
      });
      if (!Array.isArray(updated.host_rules)) updated.host_rules = [];
      savedConfig = updated;
      if (syncField) {
        draftConfig[syncField] = deepClone(updated[syncField]);
      }
      renderConfig();
      showToast(toastMsg, "ok");
      return true;
    } catch (err) {
      showToast(err.message, "error");
      return false;
    }
  }

  function formatLogMeta(e) {
    const timeStr = new Date(e.timestamp).toLocaleTimeString("en-GB", { hour12: false });
    let badgeClass = "badge-allowed";
    let badgeText = "ALLOW";
    if (e.action === "blocked") {
      badgeClass = "badge-blocked";
      badgeText = "BLOCK";
    } else if (e.action === "bypass_acme") {
      badgeClass = "badge-acme";
      badgeText = "ACME";
    }
    const hostFull = (e.host || "") + (e.path || "");
    let reasonText = REASON_LABELS[e.reason] || e.reason;
    if (e.matched_host) reasonText += ` (${e.matched_host})`;
    return { timeStr, badgeClass, badgeText, hostFull, reasonText };
  }

  function renderLogs() {
    const tbody = $("#logs-tbody");
    const mList = $("#logs-mobile-list");
    const q = logQuery.trim().toLowerCase();
    const blockedSet = new Set(savedConfig?.blocked_ips || []);

    const entries = q
      ? latestLogEntries.filter((e) => {
          const hay = [
            e.client_ip,
            e.country_code,
            countryLabel(e.country_code),
            e.host,
            e.path,
            e.matched_host,
            REASON_LABELS[e.reason] || e.reason
          ]
            .join(" ")
            .toLowerCase();
          return hay.includes(q);
        })
      : latestLogEntries;

    if (!entries.length) {
      const emptyMsg = q ? "No log entries match this search." : "No entries for this filter.";
      tbody.innerHTML = `<tr><td colspan="8" class="muted center">${emptyMsg}</td></tr>`;
      mList.innerHTML = `<div class="log-m-item muted center small">${emptyMsg}</div>`;
      return;
    }

    const desktopRows = [];
    const mobileCards = [];

    for (const e of entries) {
      const m = formatLogMeta(e);
      const alreadyBlocked = e.client_ip && blockedSet.has(e.client_ip);
      const actBtn = !e.client_ip
        ? ""
        : alreadyBlocked
        ? `<span class="log-blocked-pill">Blocked</span>`
        : `<button class="btn btn-xs" type="button" data-quick-block-ip="${esc(e.client_ip)}" title="Permanently block ${esc(e.client_ip)}">Block</button>`;

      const hostHtml = m.hostFull
        ? `<span class="mono" title="${esc(m.hostFull)}">${esc(e.host || "")}<span class="muted">${esc(e.path || "")}</span></span>`
        : `<span class="muted">–</span>`;
      const countryHtml = e.country_code
        ? `<span class="mini-code">${esc(e.country_code)}</span> ${esc(countryLabel(e.country_code))}`
        : `<span class="muted">–</span>`;

      desktopRows.push(`<tr>
        <td class="mono">${esc(m.timeStr)}</td>
        <td><span class="badge ${m.badgeClass}">${m.badgeText}</span></td>
        <td><code>${esc(e.protocol)}:${e.port}</code></td>
        <td><code>${esc(e.client_ip)}</code></td>
        <td>${countryHtml}</td>
        <td class="log-host-cell">${hostHtml}</td>
        <td class="muted">${esc(m.reasonText)}</td>
        <td class="col-act">${actBtn}</td>
      </tr>`);

      const countryCode = e.country_code ? `<span class="mini-code">${esc(e.country_code)}</span>` : "";
      mobileCards.push(`<div class="log-m-item">
        <div class="log-m-top">
          <div class="log-m-left">
            <span class="badge ${m.badgeClass}">${m.badgeText}</span>
            <code>${esc(e.client_ip)}</code>
            ${countryCode}
          </div>
          <span class="mono muted small">${esc(m.timeStr)}</span>
        </div>
        ${m.hostFull ? `<div class="log-m-host mono">${esc(m.hostFull)}</div>` : ""}
        <div class="log-m-meta">
          <span>${esc(m.reasonText)} · <span class="mono">${esc(e.protocol)}:${e.port}</span></span>
          ${actBtn}
        </div>
      </div>`);
    }

    tbody.innerHTML = desktopRows.join("");
    mList.innerHTML = mobileCards.join("");
  }

  async function refreshStatsAndLogs() {
    try {
      const [statsRes, logsRes] = await Promise.all([
        api("/api/stats"),
        api(`/api/logs?action=${encodeURIComponent(logFilter)}&limit=200`)
      ]);

      const s = statsRes.summary;
      $("#stat-allowed").textContent = s.total_allowed.toLocaleString("en-US");
      $("#stat-blocked").textContent = s.total_blocked.toLocaleString("en-US");
      $("#stat-acme").textContent = s.total_acme_bypassed.toLocaleString("en-US");
      $("#stat-active").textContent = s.active_connections.toLocaleString("en-US");
      if (s.max_log_entries) {
        $("#log-limit-label").textContent = `In-memory ring buffer holding the last ${s.max_log_entries} events`;
      }

      renderGeoIPInfo(statsRes.geoip);
      renderSecurityStatus(statsRes.security);

      const topBar = $("#top-countries-bar");
      if (s.top_blocked && s.top_blocked.length) {
        topBar.classList.remove("hidden");
        topBar.innerHTML =
          `<span class="muted">Top blocked:</span>` +
          s.top_blocked.map((c) => `<span class="top-badge">${esc(c.code)} ${c.blocked}</span>`).join("");
      } else {
        topBar.classList.add("hidden");
      }

      latestLogEntries = logsRes.entries || [];
      renderLogs();
    } catch {
      // ignore transient polling errors
    }
  }

  function startPolling() {
    clearInterval(refreshTimer);
    refreshStatsAndLogs();
    refreshTimer = setInterval(() => {
      if (autoRefresh) refreshStatsAndLogs();
    }, 3000);
  }

  function activateTab(tabName) {
    $$("[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
    $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tabName}`));
    window.scrollTo({ top: 0, behavior: "instant" });
  }

  function bindEnterToggleCountry(inputEl, toggleFn) {
    inputEl.addEventListener("keydown", (ev) => {
      if (ev.key !== "Enter") return;
      const q = (inputEl.value || "").trim().toLowerCase();
      if (!q) return;
      const matches = COUNTRIES.filter(([code, name]) => code.toLowerCase().includes(q) || name.toLowerCase().includes(q));
      if (matches.length === 1) {
        ev.preventDefault();
        toggleFn(matches[0][0]);
        inputEl.value = "";
      }
    });
  }

  function bindEvents() {
    $("#login-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      $("#login-error").classList.add("hidden");
      try {
        const res = await api("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({ password: $("#login-password").value })
        });
        showApp(true, Boolean(res.default_password));
        await loadConfig();
        startPolling();
      } catch (err) {
        $("#login-error").textContent = err.message;
        $("#login-error").classList.remove("hidden");
      }
    });

    $("#logout-btn").addEventListener("click", async () => {
      await api("/api/auth/logout", { method: "POST" }).catch(() => {});
      showLogin();
    });

    $("#master-enabled").addEventListener("change", async (ev) => {
      const enabled = ev.target.checked;
      await savePatch(
        (cfg) => { cfg.enabled = enabled; },
        "enabled",
        enabled ? "Geo-blocking resumed" : "Geo-blocking paused"
      );
    });

    $$("[data-tab]").forEach((btn) => {
      btn.addEventListener("click", () => activateTab(btn.dataset.tab));
    });

    $("#save-btn").addEventListener("click", () => saveConfig(draftConfig, "Changes saved"));
    $("#discard-btn").addEventListener("click", () => {
      draftConfig = deepClone(savedConfig);
      closeHostEditor();
      renderConfig();
    });

    $$('input[name="geo-mode"]').forEach((r) => {
      r.addEventListener("change", () => {
        draftConfig.mode = r.value;
        renderConfig();
      });
    });

    $$("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.preset;
        draftConfig.countries = key === "CLEAR" ? [] : [...COUNTRY_PRESETS[key]];
        renderConfig();
      });
    });

    $("#country-search").addEventListener("input", renderGlobalCountries);
    bindEnterToggleCountry($("#country-search"), toggleCountry);
    $("#country-list").addEventListener("click", (ev) => {
      const item = ev.target.closest("[data-toggle-country]");
      if (item) toggleCountry(item.dataset.toggleCountry);
    });
    $("#selected-countries").addEventListener("click", (ev) => {
      const btn = ev.target.closest("[data-remove-country]");
      if (btn) toggleCountry(btn.dataset.removeCountry);
    });

    // Host rules (collapsible editor + instant save)
    $("#hr-new-btn").addEventListener("click", () => openHostEditor(-1));
    $("#hr-cancel-btn").addEventListener("click", closeHostEditor);
    $("#hr-mode-select").addEventListener("change", renderHostRuleEditorCountries);
    $("#hr-country-search").addEventListener("input", renderHostRuleEditorCountries);

    const toggleHrCountry = (code) => {
      const idx = hrDraftCountries.indexOf(code);
      if (idx >= 0) hrDraftCountries.splice(idx, 1);
      else {
        hrDraftCountries.push(code);
        hrDraftCountries.sort();
      }
      renderHostRuleEditorCountries();
    };
    bindEnterToggleCountry($("#hr-country-search"), toggleHrCountry);

    $$("[data-hr-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.hrPreset;
        hrDraftCountries = key === "CLEAR" ? [] : [...COUNTRY_PRESETS[key]];
        renderHostRuleEditorCountries();
      });
    });
    $("#hr-country-grid").addEventListener("click", (ev) => {
      const item = ev.target.closest("[data-hr-toggle]");
      if (item) toggleHrCountry(item.dataset.hrToggle);
    });
    $("#hr-selected-chips").addEventListener("click", (ev) => {
      const btn = ev.target.closest("[data-hr-remove]");
      if (btn) toggleHrCountry(btn.dataset.hrRemove);
    });

    $("#hr-submit-btn").addEventListener("click", async () => {
      const name = $("#hr-name-input").value.trim();
      const hosts = $("#hr-host-input")
        .value.split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
      if (!hosts.length) {
        showToast("Enter at least one hostname (e.g. app01.example.com)", "error");
        return;
      }
      const mode = $("#hr-mode-select").value;
      const countries = mode === "bypass" ? [] : [...hrDraftCountries].sort();
      const isEdit = editingHostIdx >= 0;
      const rule = {
        id: isEdit ? savedConfig.host_rules[editingHostIdx].id : `hr-${Date.now()}`,
        name,
        hosts,
        enabled: isEdit ? savedConfig.host_rules[editingHostIdx].enabled : true,
        mode,
        countries
      };

      const ok = await savePatch(
        (cfg) => {
          if (isEdit) cfg.host_rules[editingHostIdx] = rule;
          else cfg.host_rules.push(rule);
        },
        "host_rules",
        isEdit ? "Host rule updated" : "Host rule saved"
      );
      if (ok) closeHostEditor();
    });

    $("#host-rules-list").addEventListener("click", async (ev) => {
      const toggleBtn = ev.target.closest("[data-hr-toggle-enabled]");
      if (toggleBtn) {
        const idx = Number(toggleBtn.dataset.hrToggleEnabled);
        const willEnable = !savedConfig.host_rules[idx].enabled;
        await savePatch(
          (cfg) => { cfg.host_rules[idx].enabled = willEnable; },
          "host_rules",
          willEnable ? "Host rule enabled" : "Host rule paused"
        );
        return;
      }
      const editBtn = ev.target.closest("[data-hr-edit]");
      if (editBtn) {
        openHostEditor(Number(editBtn.dataset.hrEdit));
        return;
      }
      const delBtn = ev.target.closest("[data-hr-delete]");
      if (delBtn) {
        const idx = Number(delBtn.dataset.hrDelete);
        const ok = await savePatch(
          (cfg) => { cfg.host_rules.splice(idx, 1); },
          "host_rules",
          "Host rule deleted"
        );
        if (ok && editingHostIdx === idx) closeHostEditor();
      }
    });

    $("#cfg-allow-le").addEventListener("change", (e) => { draftConfig.allow_letsencrypt = e.target.checked; updateSaveBar(); });
    $("#cfg-allow-le-tls").addEventListener("change", (e) => { draftConfig.allow_letsencrypt_tls = e.target.checked; updateSaveBar(); });
    $("#cfg-allow-private").addEventListener("change", (e) => { draftConfig.allow_private_ips = e.target.checked; updateSaveBar(); });
    $("#cfg-allow-unknown").addEventListener("change", (e) => { draftConfig.allow_unknown_country = e.target.checked; updateSaveBar(); });

    // IP lists (instant save with server-side CIDR validation)
    const addIP = async (inputSel, key) => {
      const val = $(inputSel).value.trim();
      if (!val) return;
      if ((savedConfig[key] || []).includes(val)) {
        showToast(`${val} is already listed`, "error");
        return;
      }
      const ok = await savePatch(
        (cfg) => { cfg[key].push(val); },
        key,
        key === "allowed_ips" ? `Allowed ${val}` : `Blocked ${val}`
      );
      if (ok) $(inputSel).value = "";
    };
    $("#allow-ip-add").addEventListener("click", () => addIP("#allow-ip-input", "allowed_ips"));
    $("#block-ip-add").addEventListener("click", () => addIP("#block-ip-input", "blocked_ips"));
    $("#allow-ip-input").addEventListener("keydown", (e) => { if (e.key === "Enter") addIP("#allow-ip-input", "allowed_ips"); });
    $("#block-ip-input").addEventListener("keydown", (e) => { if (e.key === "Enter") addIP("#block-ip-input", "blocked_ips"); });

    ["#allowed-ip-list", "#blocked-ip-list"].forEach((sel) => {
      $(sel).addEventListener("click", async (ev) => {
        const btn = ev.target.closest("[data-remove-ip]");
        if (!btn) return;
        const [key, idxStr] = btn.dataset.removeIp.split(":");
        const idx = Number(idxStr);
        const removed = savedConfig[key][idx];
        await savePatch(
          (cfg) => { cfg[key].splice(idx, 1); },
          key,
          `Removed ${removed}`
        );
      });
    });

    $("#cfg-upstream-host").addEventListener("input", (e) => { draftConfig.upstream_host = e.target.value.trim(); updateSaveBar(); });
    $("#cfg-upstream-http").addEventListener("input", (e) => { draftConfig.upstream_http_port = Number(e.target.value) || 8080; updateSaveBar(); });
    $("#cfg-upstream-https").addEventListener("input", (e) => { draftConfig.upstream_https_port = Number(e.target.value) || 8443; updateSaveBar(); });
    $("#cfg-block-action").addEventListener("change", (e) => { draftConfig.block_action_http = e.target.value; updateSaveBar(); });
    $("#cfg-proxy-proto").addEventListener("change", (e) => { draftConfig.proxy_protocol_https = e.target.value; updateSaveBar(); });
    $("#cfg-trust-headers").addEventListener("change", (e) => { draftConfig.trust_proxy_headers = e.target.checked; updateSaveBar(); });
    $("#cfg-geoip-auto").addEventListener("change", (e) => { draftConfig.geoip_auto_update = e.target.checked; updateSaveBar(); });
    $("#cfg-geoip-url").addEventListener("input", (e) => { draftConfig.geoip_custom_url = e.target.value.trim(); updateSaveBar(); });

    // Additional Security controls + Enable all / Disable all
    const setAllAdditionalSecurity = (enabled) => {
      draftConfig.block_direct_ip = enabled;
      draftConfig.block_threat_ips = enabled;
      draftConfig.block_tor_exits = enabled;
      draftConfig.auto_ban_enabled = enabled;
      if (enabled) {
        draftConfig.threat_auto_update = true;
        draftConfig.auto_ban_scanners = true;
        draftConfig.auto_ban_errors = true;
        draftConfig.auto_ban_burst = true;
      }
      renderConfig();
    };
    $("#sec-enable-all-btn").addEventListener("click", () => setAllAdditionalSecurity(true));
    $("#sec-disable-all-btn").addEventListener("click", () => setAllAdditionalSecurity(false));

    $("#cfg-block-direct-ip").addEventListener("change", (e) => { draftConfig.block_direct_ip = e.target.checked; renderConfig(); });
    $("#cfg-block-threat-ips").addEventListener("change", (e) => { draftConfig.block_threat_ips = e.target.checked; renderConfig(); });
    $("#cfg-block-tor-exits").addEventListener("change", (e) => { draftConfig.block_tor_exits = e.target.checked; renderConfig(); });
    $("#cfg-threat-auto").addEventListener("change", (e) => { draftConfig.threat_auto_update = e.target.checked; updateSaveBar(); });
    $("#cfg-autoban-enabled").addEventListener("change", (e) => { draftConfig.auto_ban_enabled = e.target.checked; renderConfig(); });
    $("#cfg-autoban-scanners").addEventListener("change", (e) => { draftConfig.auto_ban_scanners = e.target.checked; updateSaveBar(); });
    $("#cfg-autoban-errors").addEventListener("change", (e) => { draftConfig.auto_ban_errors = e.target.checked; updateSaveBar(); });
    $("#cfg-autoban-burst").addEventListener("change", (e) => { draftConfig.auto_ban_burst = e.target.checked; updateSaveBar(); });
    $("#cfg-autoban-error-thresh").addEventListener("input", (e) => { draftConfig.auto_ban_error_threshold = Number(e.target.value) || 15; updateSaveBar(); });
    $("#cfg-autoban-burst-thresh").addEventListener("input", (e) => { draftConfig.auto_ban_burst_threshold = Number(e.target.value) || 120; updateSaveBar(); });
    $("#cfg-autoban-window").addEventListener("input", (e) => { draftConfig.auto_ban_window_sec = Number(e.target.value) || 60; updateSaveBar(); });
    $("#cfg-autoban-duration").addEventListener("input", (e) => { draftConfig.auto_ban_duration_min = Number(e.target.value) || 60; updateSaveBar(); });

    $("#threat-update-btn").addEventListener("click", async () => {
      const btn = $("#threat-update-btn");
      btn.disabled = true;
      btn.textContent = "Updating lists…";
      try {
        const res = await api("/api/security/update-threats", { method: "POST" });
        const cur = await api("/api/security/status");
        renderSecurityStatus(cur);
        if (res.warning) {
          showToast("Updated with warning: " + res.warning, "error");
        } else {
          showToast("Threat and Tor lists updated", "ok");
        }
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Update threat lists now";
      }
    });

    $("#active-bans-list").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("[data-unban-ip]");
      if (!btn) return;
      const ip = btn.dataset.unbanIp;
      try {
        const res = await api("/api/security/unban", {
          method: "POST",
          body: JSON.stringify({ ip })
        });
        renderSecurityStatus(res);
        showToast(`Unbanned ${ip}`, "ok");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    $("#clear-bans-btn").addEventListener("click", async () => {
      try {
        const res = await api("/api/security/clear-bans", { method: "POST" });
        renderSecurityStatus(res);
        showToast("All temporary bans cleared", "ok");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    const runIPTest = async (overrideIP = null, overrideHost = null, overridePath = null) => {
      const ip = overrideIP !== null ? overrideIP : $("#test-ip-input").value.trim();
      const host = overrideHost !== null ? overrideHost : $("#test-host-input").value.trim();
      const path = overridePath !== null ? overridePath : $("#test-path-input").value.trim();
      const box = $("#test-ip-result");
      try {
        const res = await api("/api/test-ip", {
          method: "POST",
          body: JSON.stringify({ ip, host, path })
        });
        box.classList.remove("hidden", "ok", "blocked", "acme");
        const statusCls = res.acme_bypass ? "acme" : res.allowed ? "ok" : "blocked";
        const statusTxt = res.acme_bypass
          ? "ACME bypass: request allowed"
          : res.allowed
          ? "Allowed: forwarded to upstream"
          : "Blocked: request denied";
        box.classList.add(statusCls);
        const countryTxt = res.country_code
          ? `${res.country_code} (${countryLabel(res.country_code)})`
          : res.is_private
          ? "Private / LAN"
          : "Unknown";
        const hostPart = res.matched_host
          ? `, rule ${esc(res.matched_host)}`
          : res.host
          ? `, host ${esc(res.host)} (global rule)`
          : "";
        box.innerHTML = `<strong>${statusTxt}</strong><br>
          IP <code>${esc(res.ip)}</code>, country <strong>${esc(countryTxt)}</strong>${hostPart}, reason: <strong>${esc(REASON_LABELS[res.reason] || res.reason)}</strong>`;
      } catch (err) {
        box.className = "test-result blocked";
        box.textContent = err.message;
      }
    };
    $("#test-ip-btn").addEventListener("click", () => runIPTest());
    $("#test-acme-btn").addEventListener("click", () => {
      $("#test-ip-input").value = "8.8.8.8";
      $("#test-path-input").value = "/.well-known/acme-challenge/test-token-123";
      runIPTest("8.8.8.8", $("#test-host-input").value.trim(), "/.well-known/acme-challenge/test-token-123");
    });

    $("#test-upstream-btn").addEventListener("click", async () => {
      const box = $("#upstream-test-result");
      box.className = "test-result";
      box.textContent = "Testing upstream TCP ports…";
      try {
        const res = await api("/api/test-upstream", {
          method: "POST",
          body: JSON.stringify({
            host: draftConfig.upstream_host,
            http_port: draftConfig.upstream_http_port,
            https_port: draftConfig.upstream_https_port
          })
        });
        const fmt = (label, r) =>
          r.reachable
            ? `<span class="text-ok mono">OK ${label} (${esc(r.target)}) in ${r.latency_ms} ms</span>`
            : `<span class="text-danger mono">Unreachable ${label} (${esc(r.target)}): ${esc(r.error)}</span>`;
        const allOk = res.http.reachable && res.https.reachable;
        box.className = `test-result ${allOk ? "ok" : "blocked"}`;
        box.innerHTML = `${fmt("HTTP", res.http)}<br>${fmt("HTTPS", res.https)}`;
      } catch (err) {
        box.className = "test-result blocked";
        box.textContent = err.message;
      }
    });

    $("#geoip-update-btn").addEventListener("click", async () => {
      const btn = $("#geoip-update-btn");
      btn.disabled = true;
      btn.textContent = "Updating…";
      try {
        if (isDirty()) await saveConfig(draftConfig, "Changes saved");
        const info = await api("/api/geoip/update", { method: "POST" });
        renderGeoIPInfo(info);
        showToast("Database updated", "ok");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "Update database";
      }
    });

    $("#geoip-upload-input").addEventListener("change", async (ev) => {
      const file = ev.target.files?.[0];
      if (!file) return;
      const fd = new FormData();
      fd.append("file", file);
      try {
        const info = await api("/api/geoip/upload", { method: "POST", body: fd });
        renderGeoIPInfo(info);
        showToast("Database uploaded", "ok");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        ev.target.value = "";
      }
    });

    // Live Log: search, action pills, 1-click IP block
    $("#log-search-input").addEventListener("input", (ev) => {
      logQuery = ev.target.value || "";
      renderLogs();
    });

    $$("[data-log-filter]").forEach((btn) => {
      btn.addEventListener("click", () => {
        $$("[data-log-filter]").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        logFilter = btn.dataset.logFilter;
        refreshStatsAndLogs();
      });
    });

    const handleQuickBlock = async (ev) => {
      const btn = ev.target.closest("[data-quick-block-ip]");
      if (!btn) return;
      const ip = btn.dataset.quickBlockIp;
      if (!ip || (savedConfig.blocked_ips || []).includes(ip)) return;
      await savePatch(
        (cfg) => { cfg.blocked_ips.push(ip); },
        "blocked_ips",
        `Blocked ${ip} permanently`
      );
    };
    $("#logs-tbody").addEventListener("click", handleQuickBlock);
    $("#logs-mobile-list").addEventListener("click", handleQuickBlock);

    $("#toggle-refresh-btn").addEventListener("click", () => {
      autoRefresh = !autoRefresh;
      $("#toggle-refresh-btn").textContent = autoRefresh ? "Pause" : "Resume";
    });

    $("#reset-stats-btn").addEventListener("click", async () => {
      await api("/api/stats/reset", { method: "POST" });
      refreshStatsAndLogs();
      showToast("Log cleared", "ok");
    });
  }

  async function init() {
    bindEvents();
    try {
      const auth = await api("/api/auth/status");
      if (auth.auth_required && !auth.authenticated) {
        showLogin();
        return;
      }
      showApp(auth.auth_required, Boolean(auth.default_password));
      await loadConfig();
      startPolling();
    } catch (err) {
      showToast("Connection error: " + err.message, "error");
    }
  }

  init();
})();
