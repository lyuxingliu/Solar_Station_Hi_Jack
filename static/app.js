const METRICS = [
// 第 1 列：太陽能發電
{ key: "pv_power", label: "太陽能板功率", unit: "W", color: "#14b8a6" },
{ key: "est_potential_pv_wh", label: "預估可發電量", unit: "Wh", color: "#34d399", dashOnly: true },
{ key: "today_pv_kwh", label: "今日發電量", unit: "kWh", color: "#10b981", dashOnly: true },
{ key: "pv_voltage", label: "太陽能板電壓", unit: "V", color: "#0284c7" },
{ key: "pv_current", label: "太陽能板電流", unit: "A", color: "#22d3ee" },
// 第 2 列：儲能電池與 MPPT
{ key: "battery_soc", label: "電池容量", unit: "%", color: "#fde047" },
{ key: "battery_voltage", label: "電池電壓", unit: "V", color: "#f59e0b" },
{ key: "usable_kwh", label: "可用剩餘電量 (50%DoD)", unit: "kWh", color: "#a3e635" },
{ key: "est_rem_hours", label: "推估剩餘可用時數", unit: "h", color: "#eab308" },
{ key: "mppt_eff", label: "MPPT 充電效率", unit: "%", color: "#10b981" },
// 第 3 列：家電負載、交流輸出與機器溫度
{ key: "est_output_w", label: "估算輸出功率", unit: "W", color: "#f43f5e" },
{ key: "load_percent", label: "負載百分比", unit: "%", color: "#ef4444" },
{ key: "output_voltage", label: "輸出電壓", unit: "V", color: "#16a34a" },
{ key: "output_freq", label: "輸出頻率", unit: "Hz", color: "#86efac" },
{ key: "inv_temp", label: "機器溫度", unit: "°C", color: "#f97316" },
// 第 4 列：市電輸入、充電電流與控制器溫度
{ key: "grid_voltage", label: "輸入電壓", unit: "V", color: "#2563eb" },
{ key: "grid_freq", label: "輸入頻率", unit: "Hz", color: "#93c5fd" },
{ key: "ctrl_charge_current", label: "太陽能充電電流", unit: "A", color: "#d8b4fe" },
{ key: "inv_charge_current", label: "市電輸入電流", unit: "A", color: "#7c3aed" },
{ key: "ctrl_temp", label: "控制器溫度", unit: "°C", color: "#ec4899" }
];

const DEFAULT_VISIBLE = ["battery_voltage", "battery_soc", "pv_power", "load_percent"];
let visibleMetrics = JSON.parse(localStorage.getItem("solar_visible_metrics") || "null") || DEFAULT_VISIBLE;
let currentRange = "day";
let cachedMode = "day";
let chartInstance = null;
let chartLineWidth = parseFloat(localStorage.getItem("solar_line_width") || "0.8");
function initLineWidthControl() {
  const s = document.getElementById("lineWidthSlider");
  const v = document.getElementById("lineWidthVal");
  if (s) s.value = chartLineWidth.toFixed(1);
  if (v) v.textContent = chartLineWidth.toFixed(1) + "px";
}
function updateLineWidth(val) {
  chartLineWidth = parseFloat(val) || 0.8;
  localStorage.setItem("solar_line_width", String(chartLineWidth));
  const v = document.getElementById("lineWidthVal");
  if (v) v.textContent = chartLineWidth.toFixed(1) + "px";
  if (chartInstance) {
    chartInstance.data.datasets.forEach(ds => { ds.borderWidth = chartLineWidth; });
    chartInstance.update("none");
  }
}
window.addEventListener("DOMContentLoaded", initLineWidthControl);

let cachedHistory = null;

function escHtml(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// ================= 多語系引擎 (純文字防 XSS 注入) =================
const SUPPORTED_LANGS = ["zh-TW", "zh-CN", "en", "ja", "ko"];
let I18N = {};
let currentLang = "zh-TW";
let _lastStatusResp = null;
let _lastInvParams = null;

function detectSystemLang() {
  const list = (navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || "en"]);
  for (const raw of list) {
    const l = String(raw || "").toLowerCase();
    if (l.startsWith("zh")) {
      if (l.includes("cn") || l.includes("sg") || l.includes("hans")) return "zh-CN";
      return "zh-TW";
    }
    if (l.startsWith("ja")) return "ja";
    if (l.startsWith("ko")) return "ko";
    if (l.startsWith("en")) return "en";
  }
  return "en";
}

function resolveLang(pref) {
  if (pref && pref !== "auto" && SUPPORTED_LANGS.includes(pref)) return pref;
  return detectSystemLang();
}

function t(key, vars, fallback) {
  let s = (I18N && typeof I18N[key] === "string") ? I18N[key] : (fallback !== undefined ? fallback : key);
  if (vars && typeof vars === "object") {
    for (const [k, v] of Object.entries(vars)) {
      s = s.split("{" + k + "}").join(String(v == null ? "" : v));
    }
  }
  return s;
}

function applyI18n() {
  document.documentElement.lang = currentLang;
  if (I18N["app.title"]) document.title = I18N["app.title"];
  document.querySelectorAll("[data-i18n]").forEach(el => {
    const key = el.getAttribute("data-i18n");
    if (I18N[key] !== undefined) el.textContent = I18N[key];
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach(el => {
    const key = el.getAttribute("data-i18n-placeholder");
    if (I18N[key] !== undefined) el.placeholder = I18N[key];
  });
  document.querySelectorAll("[data-i18n-title]").forEach(el => {
    const key = el.getAttribute("data-i18n-title");
    if (I18N[key] !== undefined) el.title = I18N[key];
  });
  applyTheme(document.documentElement.getAttribute("data-theme") || "dark");
  initUI();
  if (_lastStatusResp) applyStatusToDOM(_lastStatusResp);
  if (_lastInvParams && typeof renderInverterParamsForm === "function") renderInverterParamsForm(_lastInvParams);
  if (typeof updatePeakVoltHint === "function") updatePeakVoltHint();
  if (currentTabId === "tou" && typeof loadTouStats === "function") loadTouStats();
}

async function loadI18n(pref) {
  const lang = resolveLang(pref);
  try {
    const res = await fetch("/api/i18n/" + encodeURIComponent(lang));
    if (!res.ok) return;
    const j = await res.json();
    if (!j.ok || !j.messages) return;
    I18N = j.messages;
    currentLang = lang;
    applyI18n();
  } catch (e) {}
}

function previewLanguage(pref) {
  localStorage.setItem("solar_lang", pref);
  loadI18n(pref);
}

async function saveLanguageSettings() {
  const pref = document.getElementById("cfg_ui_language")?.value || "auto";
  localStorage.setItem("solar_lang", pref);
  await loadI18n(pref);
  const res = await fetch("/api/settings", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({ ui_language: pref })
  });
  const j = await res.json();
  toast(j.ok ? t("sys.lang_saved") : ("❌ " + (j.error || "")));
}

// 自動於同源寫入請求附加 X-CSRF-Token
(function() {
  const _origFetch = window.fetch.bind(window);
  window.fetch = function(input, init) {
    init = init || {};
    const method = String(init.method || "GET").toUpperCase();
    const urlStr = typeof input === "string" ? input : (input && input.url ? input.url : "");
    const isSameOrigin = urlStr.startsWith("/") || urlStr.startsWith(location.origin);
    if (isSameOrigin && ["POST", "PUT", "DELETE", "PATCH"].includes(method)) {
      const tok = document.querySelector('meta[name="csrf-token"]')?.content || "";
      if (tok) {
        const hdrs = new Headers(init.headers || {});
        if (!hdrs.has("X-CSRF-Token")) hdrs.set("X-CSRF-Token", tok);
        init = Object.assign({}, init, { headers: hdrs });
      }
    }
    return _origFetch(input, init);
  };
})();

// 主題切換與記憶
function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  const btn = document.getElementById("themeBtn");
  if (btn) btn.textContent = theme === "dark" ? t("nav.theme_light", null, "☀️ 明亮") : t("nav.theme_dark", null, "🌙 暗黑");
  localStorage.setItem("solar_theme", theme);
  if (chartInstance) renderChart();
}
function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme");
  applyTheme(cur === "dark" ? "light" : "dark");
}
applyTheme(localStorage.getItem("solar_theme") || "dark");

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg; el.style.display = "block";
  clearTimeout(window._t); window._t = setTimeout(() => el.style.display = "none", 3000);
}

const TAB_ORDER = ["dash", "hist", "tou", "params", "sys"];
let currentTabId = "dash";

function switchTab(id, btn) {
  currentTabId = id;
  document.querySelectorAll(".tab-pane").forEach(p => p.classList.remove("active"));
  document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
  const pane = document.getElementById("tab-" + id);
  if (pane) pane.classList.add("active");
  const targetBtn = btn || document.querySelector(`.tab-btn[data-tab="${id}"]`);
  if (targetBtn) {
    targetBtn.classList.add("active");
    targetBtn.scrollIntoView({ behavior: "smooth", inline: "center", block: "nearest" });
  }
  if (id === "hist") { loadHistory(currentRange); if (typeof loadReports === "function") loadReports(currentReportMode); }
  if (id === "tou") loadTouStats();
  if (id === "params") {
    if (typeof loadInverterParams === "function") loadInverterParams();
    if (typeof loadParamPresets === "function") loadParamPresets();
  }
  if (id === "sys") {
    if (typeof loadBackups === "function") loadBackups();
    if (typeof loadAuditLogs === "function") loadAuditLogs();
  }
}

// 手機模式左右滑動切換分頁
(function initMobileTabSwipe() {
  let startX = 0, startY = 0, startTime = 0, ignoreSwipe = false;
  const container = document.querySelector(".container");
  if (!container) return;

  function isHorizontallyScrollable(el) {
    while (el && el !== container && el !== document.body) {
      if (el.matches && el.matches("input, select, textarea, canvas, .tabs, [data-no-swipe]")) {
        return true;
      }
      const style = window.getComputedStyle(el);
      const ovX = style.overflowX;
      if ((ovX === "auto" || ovX === "scroll") && el.scrollWidth > el.clientWidth + 6) {
        return true;
      }
      el = el.parentElement;
    }
    return false;
  }

  container.addEventListener("touchstart", (e) => {
    if (e.touches.length !== 1) { ignoreSwipe = true; return; }
    ignoreSwipe = isHorizontallyScrollable(e.target);
    startX = e.touches[0].clientX;
    startY = e.touches[0].clientY;
    startTime = Date.now();
  }, { passive: true });

  container.addEventListener("touchend", (e) => {
    if (ignoreSwipe || !e.changedTouches || e.changedTouches.length !== 1) return;
    const dx = e.changedTouches[0].clientX - startX;
    const dy = e.changedTouches[0].clientY - startY;
    const dt = Date.now() - startTime;
    if (dt > 600 || Math.abs(dx) < 65 || Math.abs(dx) < Math.abs(dy) * 1.6) return;
    const idx = TAB_ORDER.indexOf(currentTabId);
    if (idx < 0) return;
    const nextIdx = dx < 0 ? idx + 1 : idx - 1;
    if (nextIdx >= 0 && nextIdx < TAB_ORDER.length) {
      switchTab(TAB_ORDER[nextIdx]);
    }
  }, { passive: true });
})();

// 初始化儀表板卡片與歷史曲線開關
function initUI() {
  const grid = document.getElementById("metricsGrid");
  grid.innerHTML = METRICS.map(m => {
    const lbl = escHtml(t("metric." + m.key, null, m.label));
    return `
    <div class="metric-card">
      <div class="metric-label">${lbl}</div>
      <div class="metric-val" id="val_${m.key}">--<span class="metric-unit">${escHtml(m.unit)}</span></div>
    </div>`;
  }).join("");

  const chips = document.getElementById("metricChips");
  chips.innerHTML = METRICS.filter(m => !m.dashOnly).map(m => {
    const act = visibleMetrics.includes(m.key) ? "active" : "";
    const lbl = escHtml(t("metric." + m.key, null, m.label));
    return `<div class="chip ${act}" id="chip_${m.key}" data-action="toggleMetric" data-args="${m.key}">
      <span class="dot" style="background:${m.color}"></span>${lbl} (${escHtml(m.unit)})
    </div>`;
  }).join("");
}

function toggleMetric(key) {
  if (visibleMetrics.includes(key)) visibleMetrics = visibleMetrics.filter(k => k !== key);
  else visibleMetrics.push(key);
  localStorage.setItem("solar_visible_metrics", JSON.stringify(visibleMetrics));
  document.getElementById("chip_" + key).classList.toggle("active", visibleMetrics.includes(key));
  renderChart();
}

function applyStatusToDOM(j) {
  const d = j.data;
  METRICS.forEach(m => {
    const el = document.getElementById("val_" + m.key);
    if (el) el.innerHTML = `${escHtml(d[m.key])}<span class="metric-unit">${escHtml(m.unit)}</span>`;
  });

  document.getElementById("lastTime").textContent = t("nav.updated", { time: d.time_str }, "更新：" + d.time_str);
  const modeBadge = document.getElementById("modeBadge");
  if (d.charge_mode_code === 1) {
    modeBadge.className = "badge badge-orange";
    modeBadge.textContent = t("badge.chg_grid", null, "充電模式:使用市電");
  } else if (d.charge_mode_code === 3) {
    modeBadge.className = "badge badge-ok";
    modeBadge.textContent = t("badge.chg_solar", null, "充電模式:使用太陽能");
  } else {
    modeBadge.className = "badge badge-danger";
    modeBadge.textContent = t("badge.chg_other", { mode: d.charge_mode || t("badge.unknown", null, "未知") });
  }
  document.getElementById("schedReason").textContent = j.schedule_status.reason;
  document.getElementById("lastRpc").textContent = d.last_rpc_reply ? `${d.last_rpc_reply} (${d.last_rpc_time})` : t("quick.none", null, "無");

  const hasDanger = j.alerts.some(a => a.level === "danger");
  const onlineBadge = document.getElementById("onlineBadge");
  if (d.timestamp > 0 && !hasDanger) {
    onlineBadge.className = "badge badge-ok"; onlineBadge.textContent = t("badge.normal", null, "系統正常");
  } else {
    onlineBadge.className = "badge badge-danger"; onlineBadge.textContent = hasDanger ? t("badge.alarm", null, "異常告警") : t("badge.waiting", null, "等待連線");
  }

  const banner = document.getElementById("alertBanner");
  if (j.alerts.length > 0) {
    banner.style.display = "block";
    banner.innerHTML = j.alerts.map(a => `<div class="alert-item ${escHtml(a.level)}">⚠️ ${escHtml(a.msg)}</div>`).join("");
  } else {
    banner.style.display = "none";
  }

  const logs = j.logs || [];
  document.getElementById("logList").innerHTML = logs.length
    ? logs.map(l => `<div class="log-item">[${escHtml(l.time_str)}] <b>${escHtml(l.source)}</b>：${escHtml(l.message)}</div>`).join("")
    : escHtml(t("tou.no_logs", null, "尚無紀錄"));

  if (typeof renderSystemFlow === "function") renderSystemFlow(d);
  const peakEl = document.getElementById("peakShaveLiveStatus");
  const dashPeakEl = document.getElementById("dashPeakStatus");
  if (j.peak_shave && j.peak_shave.text) {
    if (peakEl) peakEl.textContent = t("tou.cur_status", { val: j.peak_shave.text }, "目前狀態：" + j.peak_shave.text);
    if (dashPeakEl) dashPeakEl.textContent = j.peak_shave.text;
  }
  const smartEl = document.getElementById("smartSupplyLiveStatus");
  const dashSmartEl = document.getElementById("dashSmartStatus");
  if (j.smart_supply && j.smart_supply.text) {
    if (smartEl) smartEl.textContent = t("tou.cur_status", { val: j.smart_supply.text }, "目前狀態：" + j.smart_supply.text);
    if (dashSmartEl) dashSmartEl.textContent = j.smart_supply.text;
  }
  const surplusEl = document.getElementById("surplusLiveStatus");
  if (surplusEl && j.surplus && j.surplus.text) {
    surplusEl.textContent = t("sh.cur_status", { val: j.surplus.text }, "餘電分流狀態：" + j.surplus.text);
    surplusEl.style.color = j.surplus.active ? "var(--ok)" : "#38bdf8";
  }
  if (j.weather && typeof applyWeatherToDOM === "function") {
    applyWeatherToDOM(j.weather);
  }
}

async function fetchStatus() {
  try {
    const res = await fetch("/api/status");
    if (res.status === 401) { location.href = "/login"; return; }
    const j = await res.json();
    _lastStatusResp = j;
    applyStatusToDOM(j);
    const wmBadge = document.getElementById("touWorkModeBadge");
    if (wmBadge) wmBadge.textContent = "工作模式：" + (d.work_mode || "--");
    const cmBadge = document.getElementById("touChargeModeBadge");
    if (cmBadge) cmBadge.textContent = "充電模式：" + (d.charge_mode || "--");
  } catch (e) {}
}

function formatDateInput(d) {
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

function initDatePicker() {
  const input = document.getElementById("histDate");
  const today = new Date();
  const minDay = new Date(today.getTime() - 29 * 86400000);
  input.max = formatDateInput(today);
  input.min = formatDateInput(minDay);
  input.value = formatDateInput(today);
}

function shiftDate(delta) {
  const input = document.getElementById("histDate");
  const d = new Date(input.value + "T00:00:00");
  d.setDate(d.getDate() + delta);
  const nextStr = formatDateInput(d);
  if (nextStr < input.min || nextStr > input.max) return;
  input.value = nextStr;
  loadHistory("day", document.getElementById("btnDay"));
}

function goToday(btn) {
  document.getElementById("histDate").value = formatDateInput(new Date());
  loadHistory("day", btn);
}

let chartZoom = { start: 0, end: null };

function updateZoomBadge() {
  const btn = document.getElementById("btnZoomReset");
  if (!btn || !cachedHistory || !cachedHistory.labels) return;
  const total = cachedHistory.labels.length;
  const s = Math.max(0, chartZoom.start || 0);
  const e = (chartZoom.end == null || chartZoom.end > total) ? total : chartZoom.end;
  const span = Math.max(1, e - s);
  const ratio = total > 0 ? Math.round((total / span) * 100) : 100;
  btn.textContent = ratio <= 102 ? "↺ 100%" : `↺ ${ratio}%`;
}

function zoomChart(scaleFactor, anchorRatio = 0.5) {
  if (!cachedHistory || !cachedHistory.labels || cachedHistory.labels.length < 6) return;
  const total = cachedHistory.labels.length;
  const curS = Math.max(0, chartZoom.start || 0);
  const curE = (chartZoom.end == null || chartZoom.end > total) ? total : chartZoom.end;
  const curSpan = Math.max(6, curE - curS);
  const minSpan = Math.min(total, Math.max(12, Math.floor(total * 0.04)));
  const nextSpan = Math.max(minSpan, Math.min(total, Math.round(curSpan * scaleFactor)));
  if (nextSpan >= total) {
    chartZoom = { start: 0, end: total };
  } else {
    const center = curS + curSpan * Math.max(0, Math.min(1, anchorRatio));
    let nextS = Math.round(center - nextSpan * anchorRatio);
    nextS = Math.max(0, Math.min(total - nextSpan, nextS));
    chartZoom = { start: nextS, end: nextS + nextSpan };
  }
  renderChart();
}

function panChart(deltaIdx) {
  if (!cachedHistory || !cachedHistory.labels) return;
  const total = cachedHistory.labels.length;
  const curS = Math.max(0, chartZoom.start || 0);
  const curE = (chartZoom.end == null || chartZoom.end > total) ? total : chartZoom.end;
  const span = curE - curS;
  if (span >= total) return;
  const nextS = Math.max(0, Math.min(total - span, curS + deltaIdx));
  if (nextS !== curS) {
    chartZoom = { start: nextS, end: nextS + span };
    renderChart();
  }
}

function resetChartZoom() {
  chartZoom = { start: 0, end: null };
  renderChart();
}

// 滑鼠滾輪縮放、拖曳平移，以及手機雙指縮放與單指平移
(function initChartZoomInteractions() {
  window.addEventListener("DOMContentLoaded", () => {
    const canvas = document.getElementById("histChart");
    if (!canvas) return;
    canvas.style.touchAction = "pan-y";

    canvas.addEventListener("wheel", (e) => {
      if (!cachedHistory || !cachedHistory.labels || cachedHistory.labels.length < 6) return;
      e.preventDefault();
      const rect = canvas.getBoundingClientRect();
      const anchor = rect.width > 0 ? (e.clientX - rect.left) / rect.width : 0.5;
      zoomChart(e.deltaY < 0 ? 0.78 : 1.28, anchor);
    }, { passive: false });

    let dragX = null;
    canvas.addEventListener("mousedown", (e) => {
      if (e.button !== 0) return;
      dragX = e.clientX;
    });
    window.addEventListener("mousemove", (e) => {
      if (dragX === null || !cachedHistory || !cachedHistory.labels) return;
      const dx = e.clientX - dragX;
      if (Math.abs(dx) < 8) return;
      const rect = canvas.getBoundingClientRect();
      const total = cachedHistory.labels.length;
      const curS = Math.max(0, chartZoom.start || 0);
      const curE = (chartZoom.end == null || chartZoom.end > total) ? total : chartZoom.end;
      const span = curE - curS;
      if (span < total && rect.width > 0) {
        const shift = Math.round((-dx / rect.width) * span);
        if (shift !== 0) {
          panChart(shift);
          dragX = e.clientX;
        }
      }
    });
    window.addEventListener("mouseup", () => { dragX = null; });

    let pinchDist = null, touchDragX = null;
    canvas.addEventListener("touchstart", (e) => {
      if (e.touches.length === 2) {
        pinchDist = Math.hypot(
          e.touches[0].clientX - e.touches[1].clientX,
          e.touches[0].clientY - e.touches[1].clientY
        );
        touchDragX = null;
      } else if (e.touches.length === 1) {
        touchDragX = e.touches[0].clientX;
        pinchDist = null;
      }
    }, { passive: true });

    canvas.addEventListener("touchmove", (e) => {
      if (!cachedHistory || !cachedHistory.labels) return;
      const rect = canvas.getBoundingClientRect();
      if (e.touches.length === 2 && pinchDist) {
        e.preventDefault();
        const curDist = Math.hypot(
          e.touches[0].clientX - e.touches[1].clientX,
          e.touches[0].clientY - e.touches[1].clientY
        );
        if (Math.abs(curDist - pinchDist) > 12) {
          const midX = (e.touches[0].clientX + e.touches[1].clientX) / 2;
          const anchor = rect.width > 0 ? (midX - rect.left) / rect.width : 0.5;
          zoomChart(curDist > pinchDist ? 0.84 : 1.19, anchor);
          pinchDist = curDist;
        }
      } else if (e.touches.length === 1 && touchDragX !== null) {
        const total = cachedHistory.labels.length;
        const curS = Math.max(0, chartZoom.start || 0);
        const curE = (chartZoom.end == null || chartZoom.end > total) ? total : chartZoom.end;
        const span = curE - curS;
        if (span < total && rect.width > 0) {
          const dx = e.touches[0].clientX - touchDragX;
          if (Math.abs(dx) >= 10) {
            e.preventDefault();
            const shift = Math.round((-dx / rect.width) * span);
            if (shift !== 0) {
              panChart(shift);
              touchDragX = e.touches[0].clientX;
            }
          }
        }
      }
    }, { passive: false });

    canvas.addEventListener("touchend", () => { pinchDist = null; touchDragX = null; }, { passive: true });
  });
})();

async function loadHistory(range, btn) {
  currentRange = range;
  document.querySelectorAll(".range-btn").forEach(b => b.classList.remove("btn-primary"));
  if (btn) btn.classList.add("btn-primary");
  else if (range === "day") document.getElementById("btnDay").classList.add("btn-primary");

  let url = "/api/history?range=" + range;
  if (range === "day") {
    const dt = document.getElementById("histDate").value || formatDateInput(new Date());
    url += "&date=" + encodeURIComponent(dt);
  }
  const res = await fetch(url);
  const j = await res.json();
  if (j.ok) {
    cachedMode = j.mode || range;
    cachedHistory = j.history;
    chartZoom = { start: 0, end: null };
    renderChart();
  }
}

function renderChart() {
  if (!cachedHistory || !cachedHistory.series) return;
  const isDark = document.documentElement.getAttribute("data-theme") === "dark";
  const gridColor = isDark ? "rgba(148,163,184,0.14)" : "rgba(15,23,42,0.08)";
  const textColor = isDark ? "#cbd5e1" : "#334155";
  const isDay = cachedMode === "day";

  const allLabels = cachedHistory.labels || [];
  const totalLen = allLabels.length;
  const zStart = Math.max(0, Math.min(chartZoom.start || 0, Math.max(0, totalLen - 2)));
  const zEnd = (chartZoom.end == null || chartZoom.end > totalLen) ? totalLen : Math.max(zStart + 2, chartZoom.end);
  const isZoomed = (zStart > 0 || zEnd < totalLen);
  const slicedLabels = allLabels.slice(zStart, zEnd);
  updateZoomBadge();

  const activeMetrics = METRICS.filter(m => visibleMetrics.includes(m.key));
  const hasPowerAxis = activeMetrics.some(m => m.unit === "W");
  const hasTempAxis = activeMetrics.some(m => m.unit.indexOf("C") !== -1);
  const hasMainYAxis = activeMetrics.some(m => m.unit !== "W" && m.unit.indexOf("C") === -1 && m.unit !== "kWh" && m.unit !== "h");
  const hasSmallAxis = activeMetrics.some(m => m.unit === "kWh" || m.unit === "h");

  const datasets = activeMetrics.map(m => {
    let axisId = "y";
    if (m.unit === "W") axisId = "y1";
    else if (m.unit.indexOf("C") !== -1) axisId = "yTemp";
    else if ((m.unit === "kWh" || m.unit === "h") && hasMainYAxis) axisId = "ySmall";

    const rawArr = Array.isArray(cachedHistory.series[m.key]) ? cachedHistory.series[m.key] : [];
    const normArr = rawArr.slice(zStart, zEnd).map(v => (v === undefined || v === null || Number.isNaN(Number(v))) ? null : Number(v));

    return {
      label: `${t("metric." + m.key, null, m.label)} (${m.unit})`,
      data: normArr,
      yAxisID: axisId,
      borderColor: m.color,
      backgroundColor: m.color,
      borderWidth: chartLineWidth,
      pointRadius: 0,
      pointHoverRadius: 4,
      tension: 0.2,
      spanGaps: isDay ? 10 : false
    };
  });

  const dayTicks = new Set(["00:00", "05:00", "10:00", "15:00", "20:00", "23:59"]);
  const xTicks = (isDay && !isZoomed)
    ? {
        color: textColor,
        autoSkip: false,
        maxRotation: 0,
        callback: function(val) {
          const lbl = this.getLabelForValue(val);
          return dayTicks.has(lbl) ? lbl : "";
        }
      }
    : { color: textColor, maxTicksLimit: 10, maxRotation: 0 };

  if (chartInstance) chartInstance.destroy();
  const ctx = document.getElementById("histChart").getContext("2d");
  chartInstance = new Chart(ctx, {
    type: "line",
    data: { labels: slicedLabels, datasets },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: isZoomed ? false : undefined,
      interaction: { mode: "index", intersect: false },
      plugins: { legend: { labels: { color: textColor, boxWidth: 14 } } },
      scales: {
        x: { ticks: xTicks, grid: { color: (ctx) => ((isDay && !isZoomed) ? (ctx.tick && ctx.tick.label ? gridColor : "transparent") : gridColor) } },
        y: {
          type: "linear",
          position: "left",
          display: hasMainYAxis || !hasSmallAxis,
          beginAtZero: false,
          ticks: { color: textColor },
          grid: { color: gridColor },
          title: { display: true, text: hasMainYAxis ? "電壓 / 電流 / 百分比" : "電量 (kWh) / 時數 (h)", color: textColor }
        },
        ySmall: {
          type: "linear",
          position: "right",
          display: hasSmallAxis && hasMainYAxis,
          beginAtZero: true,
          ticks: { color: "#a3e635" },
          grid: { drawOnChartArea: false },
          title: { display: hasSmallAxis && hasMainYAxis, text: "電量 (kWh) / 時數 (h)", color: "#a3e635" }
        },
        yTemp: {
          type: "linear",
          position: hasPowerAxis ? "left" : "right",
          display: hasTempAxis,
          suggestedMin: 20,
          suggestedMax: 70,
          ticks: { color: "#f97316" },
          grid: { drawOnChartArea: false },
          title: { display: hasTempAxis, text: "溫度 (°C)", color: "#f97316" }
        },
        y1: {
          type: "linear",
          position: "right",
          display: hasPowerAxis,
          beginAtZero: false,
          ticks: { color: "#14b8a6" },
          grid: { drawOnChartArea: false },
          title: { display: hasPowerAxis, text: "功率 (W)", color: "#14b8a6" }
        }
      }
    }
  });
}
async function manualPoll() {
  const res = await fetch("/api/control", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({action: "poll"}) });
  const j = await res.json(); toast(j.message || "已發送");
  setTimeout(fetchStatus, 1500);
}
async function oneClickCharge() {
  const hours = document.getElementById("oneClickHours").value;
  const res = await fetch("/api/control", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({action: "one_click_charge", hours}) });
  const j = await res.json(); toast(j.message); fetchStatus();
}
async function cancelOneClick() {
  const res = await fetch("/api/control", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({action: "cancel_one_click"}) });
  const j = await res.json(); toast(j.message); fetchStatus();
}

function applyPreset(type) {
  if (type === "simple") {
    document.getElementById("summer_windows").value = "00:00-09:00";
    document.getElementById("nonsummer_windows").value = "00:00-06:00,11:00-14:00";
    toast("已套用台電簡易型二段式離峰時段（請按儲存）");
  } else {
    document.getElementById("summer_windows").value = "22:30-07:30";
    document.getElementById("nonsummer_windows").value = "22:30-07:30";
    toast("已套用台電標準型二段式離峰時段（請按儲存）");
  }
}

async function loadSettings() {
  const res = await fetch("/api/settings");
  const j = await res.json();
  if (!j.ok) return;
  const s = j.settings;
  document.getElementById("schedule_enabled").checked = s.schedule_enabled === "1";
  document.getElementById("summer_windows").value = s.summer_windows;
  document.getElementById("nonsummer_windows").value = s.nonsummer_windows;
  document.getElementById("weekend_is_holiday").checked = s.weekend_is_holiday === "1";
  document.getElementById("manual_holiday_mode").checked = s.manual_holiday_mode === "1";
  document.getElementById("holiday_all_day_charge").checked = s.holiday_all_day_charge === "1";
  document.getElementById("holiday_windows").value = s.holiday_windows;

  document.getElementById("user_email").value = s.user_email || "";
  document.getElementById("smtp_host").value = s.smtp_host;
  document.getElementById("smtp_port").value = s.smtp_port;
  document.getElementById("smtp_use_ssl").value = s.smtp_use_ssl;
  document.getElementById("smtp_user").value = s.smtp_user;
  document.getElementById("smtp_pass").placeholder = s.smtp_pass_set === "1" ? "（已設定，留空表示不修改）" : "請輸入應用程式密碼";
  document.getElementById("alert_offline_sec").value = s.alert_offline_sec;
  document.getElementById("alert_batt_low_v").value = s.alert_batt_low_v;
  document.getElementById("alert_inv_temp").value = s.alert_inv_temp;
  document.getElementById("alert_ctrl_temp").value = s.alert_ctrl_temp;
  const dtuIpEl = document.getElementById("dtu_ip");
  if (dtuIpEl) dtuIpEl.value = s.dtu_ip || "";
  const pvRatedEl = document.getElementById("pv_array_rated_w");
  if (pvRatedEl) pvRatedEl.value = s.pv_array_rated_w || "1933";
  const costEl = document.getElementById("system_install_cost_ntd");
  if (costEl) costEl.value = s.system_install_cost_ntd || "0";
  const haEnEl = document.getElementById("cfg_ha_discovery_enabled");
  if (haEnEl) haEnEl.checked = String(s.ha_discovery_enabled) === "1";
  const surEnEl = document.getElementById("cfg_surplus_enabled");
  if (surEnEl) surEnEl.checked = String(s.surplus_enabled) === "1";
  const shMap = {
    cfg_ha_discovery_prefix: "ha_discovery_prefix",
    cfg_ha_state_topic: "ha_state_topic",
    cfg_surplus_min_soc: "surplus_min_soc",
    cfg_surplus_on_w: "surplus_on_w",
    cfg_surplus_off_w: "surplus_off_w",
    cfg_surplus_hold_sec: "surplus_hold_sec",
    cfg_surplus_mqtt_topic: "surplus_mqtt_topic",
    cfg_surplus_payload_on: "surplus_payload_on",
    cfg_surplus_payload_off: "surplus_payload_off"
  };
  Object.entries(shMap).forEach(([id, k]) => { const el = document.getElementById(id); if (el && s[k] !== undefined) el.value = String(s[k]); });
  const wxMap = {
    cfg_weather_station_type: "weather_station_type",
    cfg_weather_station_ip: "weather_station_ip",
    cfg_weather_push_port: "weather_push_port",
    cfg_weather_mqtt_topic: "weather_mqtt_topic",
    cfg_weather_lat: "weather_lat",
    cfg_weather_lon: "weather_lon"
  };
  Object.entries(wxMap).forEach(([id, k]) => { const el = document.getElementById(id); if (el && s[k] !== undefined) el.value = String(s[k]); });
  const pCode = document.getElementById("wxPushPortCode");
  if (pCode && s.weather_push_port) pCode.textContent = String(s.weather_push_port);
  const tFields = ["tariff_summer_peak","tariff_summer_offpeak","tariff_nonsummer_peak","tariff_nonsummer_offpeak","batt_pack_cost_ntd","batt_cycle_life"];
  tFields.forEach(k => { const el = document.getElementById(k); if (el && s[k] !== undefined) el.value = s[k]; });
  const smEnEl = document.getElementById("cfg_smart_supply_enabled");
  if (smEnEl && s.smart_supply_enabled !== undefined) smEnEl.checked = String(s.smart_supply_enabled) === "1";
  const smMap = {
    cfg_smart_min_soc: "smart_min_soc",
    cfg_smart_hold_sec: "smart_hold_sec"
  };
  Object.entries(smMap).forEach(([id, k]) => { const el = document.getElementById(id); if (el && s[k] !== undefined) el.value = String(s[k]); });
  const langEl = document.getElementById("cfg_ui_language");
  if (langEl && s.ui_language !== undefined) langEl.value = String(s.ui_language);
}

async function saveSmartSupplySettings() {
  const body = {
    smart_supply_enabled: document.getElementById("cfg_smart_supply_enabled")?.checked ? "1" : "0",
    smart_min_soc: document.getElementById("cfg_smart_min_soc")?.value || "60",
    smart_hold_sec: document.getElementById("cfg_smart_hold_sec")?.value || "180"
  };
  const res = await fetch("/api/settings", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body) });
  const j = await res.json();
  toast(j.message || "智慧供電設定已儲存");
  fetchStatus();
}

async function saveTariffSettings() {
  const keys = ["tariff_summer_peak","tariff_summer_offpeak","tariff_nonsummer_peak","tariff_nonsummer_offpeak","batt_pack_cost_ntd","batt_cycle_life"];
  const body = {};
  keys.forEach(k => { const el = document.getElementById(k); if (el) body[k] = el.value; });
  const res = await fetch("/api/settings", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body) });
  const j = await res.json();
  toast(j.message || "電價設定已儲存");
  loadTouStats();
}

let _touAllSessions = [];
let _touPage = 1;
let _touPageSize = 15;

function renderTouSessionsPage() {
  const tb = document.getElementById("touSessionsBody");
  const infoEl = document.getElementById("touPageInfo");
  const prevBtn = document.getElementById("touPrevBtn");
  const nextBtn = document.getElementById("touNextBtn");
  const pagBox = document.getElementById("touPagination");
  if (!tb) return;

  const total = _touAllSessions.length;
  const totalPages = Math.max(1, Math.ceil(total / _touPageSize));
  if (_touPage > totalPages) _touPage = totalPages;
  if (_touPage < 1) _touPage = 1;

  const startIdx = (_touPage - 1) * _touPageSize;
  const pageList = _touAllSessions.slice(startIdx, startIdx + _touPageSize);

  tb.innerHTML = pageList.length ? pageList.map(it => {
    const isVf = it.type === "valley_fill";
    const tag = isVf
      ? `<span class="badge badge-orange">${escHtml(t("tou.tag_vf"))}</span>`
      : `<span class="badge badge-ok">${escHtml(t("tou.tag_ps"))}</span>`;
    const amt = isVf ? `<span style="color:var(--danger);">-$${escHtml(it.amount_ntd)}</span>` : `<span style="color:var(--ok);">+$${escHtml(it.amount_ntd)}</span>`;
    return `<tr style="border-bottom:1px dashed var(--border);">
      <td style="padding:7px 6px;">${tag}</td>
      <td style="padding:7px 6px;white-space:nowrap;">${escHtml(it.start_str)} ~ ${escHtml((it.end_str || "").slice(6))}</td>
      <td style="padding:7px 6px;">${escHtml(it.duration_min)} ${escHtml(t("tou.min_unit"))}</td>
      <td style="padding:7px 6px;">${escHtml(it.kwh)}</td>
      <td style="padding:7px 6px;">$${escHtml(it.avg_rate)}</td>
      <td style="padding:7px 6px;font-weight:600;">${amt}</td>
      <td style="padding:7px 6px;">${escHtml(it.soc_start)}% → ${escHtml(it.soc_end)}%</td>
    </tr>`;
  }).join("") : `<tr><td colspan="7" style="padding:10px;color:var(--muted);">${escHtml(t("tou.no_sessions"))}</td></tr>`;

  if (pagBox) pagBox.style.display = total > 0 ? "flex" : "none";
  if (infoEl) infoEl.textContent = t("tou.page_info", { page: _touPage, totalPages, total });
  if (prevBtn) { prevBtn.disabled = _touPage <= 1; prevBtn.style.opacity = _touPage <= 1 ? "0.45" : "1"; }
  if (nextBtn) { nextBtn.disabled = _touPage >= totalPages; nextBtn.style.opacity = _touPage >= totalPages ? "0.45" : "1"; }
}

function goTouPage(delta) {
  _touPage += delta;
  renderTouSessionsPage();
}

function setTouPageSize(val) {
  const n = parseInt(val, 10);
  if (n > 0) {
    _touPageSize = n;
    _touPage = 1;
    renderTouSessionsPage();
  }
}

async function loadTouStats() {
  try {
    const res = await fetch("/api/tou_stats?days=30");
    if (!res.ok) return;
    const j = await res.json();
    if (!j.ok) return;
    const s = j.summary;
    const vEl = document.getElementById("touVerdict");
    if (vEl) vEl.textContent = s.verdict || "";
    const kpi = document.getElementById("touKpiGrid");
    if (kpi) {
      kpi.innerHTML = [
        { lbl: t("tou.kpi_vf", { cnt: s.valley_fill_count, min: s.valley_fill_min }), val: `${s.valley_fill_kwh} kWh`, sub: t("tou.kpi_vf_sub", { amt: s.valley_fill_cost_ntd }) },
        { lbl: t("tou.kpi_ps", { cnt: s.peak_shave_count, min: s.peak_shave_min }), val: `${s.peak_shave_kwh} kWh`, sub: t("tou.kpi_ps_sub", { amt: s.peak_shave_saved_ntd }) },
        { lbl: t("tou.kpi_pv"), val: `${s.pv_kwh} kWh`, sub: t("tou.kpi_pv_sub", { amt: s.pv_saved_ntd }) },
        { lbl: t("tou.kpi_net"), val: `${s.net_bill_delta_ntd >= 0 ? "+" : ""}$${s.net_bill_delta_ntd}`, sub: t("tou.kpi_net_sub", { dep: s.total_dep_cost_ntd, rate: s.dep_per_kwh_ntd }) },
        { lbl: t("tou.kpi_dep"), val: `${s.net_with_dep_ntd >= 0 ? "+" : ""}$${s.net_with_dep_ntd}`, sub: t("tou.kpi_dep_sub", { ns: s.ns_spread_ntd, sm: s.sm_spread_ntd }) }
      ].map(c => `<div class="metric-card"><div class="metric-label">${escHtml(c.lbl)}</div><div class="metric-val" style="font-size:1.2rem;">${escHtml(c.val)}</div><div style="font-size:0.78rem;color:var(--muted);margin-top:4px;">${escHtml(c.sub)}</div></div>`).join("");
    }
    const tb = document.getElementById("touSessionsBody");
    if (tb) {
      _touAllSessions = j.sessions || [];
      _touPage = 1;
      renderTouSessionsPage();
    }
  } catch (e) {}
}

async function saveScheduleSettings() {
  const body = {
    schedule_enabled: document.getElementById("schedule_enabled").checked ? "1" : "0",
    summer_windows: document.getElementById("summer_windows").value,
    nonsummer_windows: document.getElementById("nonsummer_windows").value,
    weekend_is_holiday: document.getElementById("weekend_is_holiday").checked ? "1" : "0",
    manual_holiday_mode: document.getElementById("manual_holiday_mode").checked ? "1" : "0",
    holiday_all_day_charge: document.getElementById("holiday_all_day_charge").checked ? "1" : "0",
    holiday_windows: document.getElementById("holiday_windows").value
  };
  const res = await fetch("/api/settings", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body) });
  const j = await res.json(); toast(j.message || "已儲存"); fetchStatus();
}

async function savePvSpecSettings() {
  const dtuIp = document.getElementById("dtu_ip")?.value.trim() || "";
  const val = document.getElementById("pv_array_rated_w")?.value || "1933";
  const cost = document.getElementById("system_install_cost_ntd")?.value || "0";
  const res = await fetch("/api/settings", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({ dtu_ip: dtuIp, pv_array_rated_w: val, system_install_cost_ntd: cost })
  });
  const j = await res.json();
  toast(j.ok ? (j.message || t("common.saved")) : ("❌ " + (j.error || "")));
  fetchStatus();
}

async function testDtuPing() {
  const dtuIp = document.getElementById("dtu_ip")?.value.trim() || "";
  if (!dtuIp) { toast("❌ 請先輸入 RWB1 採集器區網 IP"); return; }
  toast("⏳ 正在測試採集器連線 (" + dtuIp + ")...");
  const res = await fetch("/api/dtu/ping", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({ dtu_ip: dtuIp })
  });
  const j = await res.json();
  toast(j.message || (j.ok ? "✅ 連線正常" : ("❌ " + (j.error || "無回應"))));
}

async function saveSysSettings() {
  const body = {
    user_email: document.getElementById("user_email").value,
    smtp_host: document.getElementById("smtp_host").value,
    smtp_port: document.getElementById("smtp_port").value,
    smtp_use_ssl: document.getElementById("smtp_use_ssl").value,
    smtp_user: document.getElementById("smtp_user").value,
    smtp_pass: document.getElementById("smtp_pass").value,
    alert_offline_sec: document.getElementById("alert_offline_sec").value,
    alert_batt_low_v: document.getElementById("alert_batt_low_v").value,
    alert_inv_temp: document.getElementById("alert_inv_temp").value,
    alert_ctrl_temp: document.getElementById("alert_ctrl_temp").value
  };
  const res = await fetch("/api/settings", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body) });
  const j = await res.json();
  document.getElementById("smtp_pass").value = "";
  toast(j.message || "已儲存"); loadSettings();
}

async function changePassword() {
  const res = await fetch("/api/change_password", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({
      old_password: document.getElementById("old_pw").value,
      new_password: document.getElementById("new_pw").value
    })
  });
  const j = await res.json();
  if (j.ok) {
    if (j.csrf_token) {
      const m = document.querySelector('meta[name="csrf-token"]');
      if (m) m.setAttribute("content", j.csrf_token);
    }
    document.getElementById("old_pw").value = ""; document.getElementById("new_pw").value = "";
    toast("✅ 密碼已修改成功");
  } else {
    toast("❌ " + (j.error || "修改失敗"));
  }
}

initUI();
initDatePicker();
(function bootI18n() {
  const metaLang = document.querySelector('meta[name="ui-lang"]')?.content || "auto";
  const pref = metaLang !== "auto" ? metaLang : (localStorage.getItem("solar_lang") || "auto");
  const sel = document.getElementById("cfg_ui_language");
  if (sel) sel.value = (pref === "auto" || SUPPORTED_LANGS.includes(pref)) ? pref : "auto";
  loadI18n(pref);
})();
loadSettings();
fetchStatus();
setInterval(fetchStatus, 5000);

const INVERTER_PARAM_DEFS = [
  { key: "work_mode", label: "[02] 工作模式", type: "select", cap: "rw", options: ["太陽能優先 (SOL)", "市電優先 (UTI)", "電池優先 (SBU)"] },
  { key: "machine_charge_mode", label: "[03] 機器充電模式", type: "select", cap: "rw", options: ["只用市電 (01)", "混合充電 (SNU)", "只用太陽能 (OSO)"] },
  { key: "input_voltage_range", label: "[00 AIr] 輸入電壓範圍", type: "select", cap: "rw", options: ["寬範圍 (APL)", "窄範圍 (UPS)"] },
  { key: "input_freq_range", label: "[01 AFr] 輸入頻率範圍", type: "select", cap: "rw", options: ["寬範圍 (HI)", "窄範圍 (LO)"] },
  { key: "grid_charge_current_pct", label: "[04 ACP] 市電充電電流 (10~100%)", type: "number", cap: "rw", min: 10, max: 100, step: 10 },
  { key: "solar_charge_current_pct", label: "[05 SCP] 太陽能充電比例 (20~100%)", type: "number", cap: "rw", min: 20, max: 100, step: 10 },
  { key: "bulk_charge_volt", label: "[06 CU] 強充電壓 (N*V, 12.0~16.5)", type: "number", cap: "rw", min: 12.0, max: 16.5, step: 0.1 },
  { key: "float_charge_volt", label: "[07 FLU] 浮充電壓 (N*V, 12.0~16.5)", type: "number", cap: "rw", min: 12.0, max: 16.5, step: 0.1 },
  { key: "cutoff_volt", label: "[08 COU] 鎖機電壓 (N*V, 9.0~13.5)", type: "number", cap: "rw", min: 9.0, max: 13.5, step: 0.1 },
  { key: "back_to_grid_volt", label: "[09 DTA] 返回市電電壓 (N*V, 10.0~14.5)", type: "number", cap: "rw", min: 10.0, max: 14.5, step: 0.1 },
  { key: "back_to_inv_volt", label: "[10 ATD] 返回逆變電壓 (N*V, 11.5~15.5)", type: "number", cap: "rw", min: 11.5, max: 15.5, step: 0.1 },
  { key: "output_volt_110", label: "[11 OU] 輸出電壓 110V (100~120V)", type: "number", cap: "rw", min: 100, max: 120, step: 1 },
  { key: "output_volt_220", label: "[11 OU] 輸出電壓 220V (200~240V)", type: "number", cap: "rw", min: 200, max: 240, step: 1 },
  { key: "grid_sensitivity", label: "[12 CST] 市電靈敏度", type: "select", cap: "rw", options: ["高速 (HI)", "中速 (IDE)", "低速 (LO)"] },
  { key: "output_freq", label: "[13 OF] 輸出頻率", type: "select", cap: "rw", options: ["50Hz", "60Hz"] },
  { key: "fault_restart", label: "[14 RA] 故障重啟", type: "select", cap: "rw", options: ["開啟 (TE)", "關閉 (TD)"] },
  { key: "backlight_mode", label: "[15 BLC] 背光模式", type: "select", cap: "rw", options: ["延時關閉 (LOD)", "常亮 (LON)", "常暗 (LOF)"] },
  { key: "buzzer_mode", label: "[16 BEC] 蜂鳴器模式", type: "select", cap: "rw", options: ["開啟 (AON)", "關閉 (AOF)"] },
  { key: "batt_cap_limit", label: "[17 BOL] 智慧電池保護 (不建議修改)", type: "select", cap: "rw", options: ["關閉 (OFF)", "開啟 (ON)"] },
  { key: "load_limit_func", label: "[18 LL] 變壓器過溫保護 (不建議修改)", type: "select", cap: "rw", options: ["關閉 (OFF)", "開啟 (ON)"] },
  { key: "load_offline_alarm", label: "[19 LEL] 負載告警限制 (此機不適用)", type: "select", cap: "rw", options: ["關閉 (OFF)", "開啟 (ON)"] },
  { key: "comm_baudrate", label: "[20 BAU] 通訊口波特率 (勿隨意更改)", type: "select", cap: "rw", options: ["2400", "4800", "9600"] },
  { key: "inv_output_mode", label: "[21 ODT] 輸出顯示模式", type: "select", cap: "rw", options: ["0", "1"] },
  { key: "startup_batt_volt", label: "[22 BLS] 開機電池電壓 (N*V, 10.5~12.2)", type: "number", cap: "rw", min: 10.5, max: 12.2, step: 0.1 },
  { key: "low_batt_restart_volt", label: "[23 BRU] 低電開機恢復 (N*V, 12.0~14.0)", type: "number", cap: "rw", min: 12.0, max: 14.0, step: 0.1 },
  { key: "battery_type", label: "[24 BTT] 電池類型", type: "select", cap: "rw", options: ["密封鉛酸 (SEL)", "膠體 (GEL)", "富液 (FLD)", "自訂 (USER)", "三元鋰 (TER)", "磷酸鐵鋰 (LIF)", "磷酸鐵鋰2 (LFP)"] },
  { key: "bms_comm_switch", label: "[25 BnS] BMS 通訊開關", type: "select", cap: "rw", options: ["關閉 (OFF)", "開啟 (ON)"] },
  { key: "low_batt_cutoff_soc", label: "[26 BSU] 低電鎖機 SOC (5~50%)", type: "number", cap: "rw", min: 5, max: 50, step: 1 },
  { key: "back_to_grid_soc", label: "[27 STG] 返回市電 SOC (5~50%)", type: "number", cap: "rw", min: 5, max: 50, step: 1 },
  { key: "back_to_inv_soc", label: "[28 STB] 返回逆變 SOC (50~100%)", type: "number", cap: "rw", min: 50, max: 100, step: 1 },
  { key: "low_batt_restart_soc", label: "[29 BSR] 開機恢復 SOC (30~100%)", type: "number", cap: "rw", min: 30, max: 100, step: 1 },
  { key: "low_batt_alarm_volt", label: "[30 LOU] 低電報警電壓 (N*V, 10.0~15.5)", type: "number", cap: "rw", min: 10.0, max: 15.5, step: 0.1 },
  { key: "bms_protocol", label: "[31 BPO] 鋰電池 BMS 協議", type: "select", cap: "rw", options: ["0", "1", "2", "3"] },
  { key: "eco_mode", label: "[ECO] 節能模式", type: "select", cap: "rw", options: ["關閉 (OFF)", "開啟 (ON)"] }
];

function renderInverterParamsForm(values) {
_lastInvParams = values;
const grid = document.getElementById("inverterParamsGrid");
if (!grid) return;
grid.innerHTML = INVERTER_PARAM_DEFS.map(def => {
const val = values[def.key] !== undefined ? values[def.key] : "";
const isRo = def.cap === "ro";
const lbl = escHtml(t("param." + def.key, null, def.label));
const badge = def.cap === "rw"
  ? ""
  : (isRo
    ? `<span class="badge badge-primary" style="margin-left:6px;font-size:0.7rem;">${escHtml(t("params.badge_ro", null, "即時唯讀同步"))}</span>`
    : `<span class="badge" style="margin-left:6px;font-size:0.7rem;background:var(--chip-bg);color:var(--muted);">${escHtml(t("params.badge_local", null, "僅本機紀錄"))}</span>`);
const disAttr = isRo ? 'disabled style="opacity:0.72;cursor:not-allowed;"' : '';
if (def.type === "select") {
  const opts = def.options.map(o => `<option value="${escHtml(o)}" ${String(val) === o ? "selected" : ""}>${escHtml(o)}</option>`).join("");
  return `<div class="field"><label>${lbl}${badge}</label><select id="prm_${def.key}" ${disAttr}>${opts}</select></div>`;
}
const step = def.step || 1;
const btnDis = isRo ? 'disabled style="opacity:0.45;cursor:not-allowed;"' : '';
return `<div class="field"><label>${lbl}${badge}</label><div class="num-stepper"><button type="button" ${btnDis} data-action="stepParam" data-args="${def.key}|-${step}|${def.min}|${def.max}|${step}">-</button><input type="number" id="prm_${def.key}" value="${escHtml(val)}" step="${step}" min="${def.min}" max="${def.max}" ${disAttr}><button type="button" ${btnDis} data-action="stepParam" data-args="${def.key}|${step}|${def.min}|${def.max}|${step}">+</button></div></div>`;
}).join("");
}

function stepParam(key, delta, minV, maxV, step) {
const el = document.getElementById("prm_" + key);
if (!el) return;
const prec = String(step).includes(".") ? String(step).split(".")[1].length : 0;
let cur = parseFloat(el.value || "0") + delta;
if (!isNaN(minV)) cur = Math.max(minV, cur);
if (!isNaN(maxV)) cur = Math.min(maxV, cur);
el.value = cur.toFixed(prec);
}

async function loadInverterParams() {
const grid = document.getElementById("inverterParamsGrid");
try {
const res = await fetch("/api/inverter_params");
const j = await res.json();
if (res.ok && j.ok) {
  renderInverterParamsForm(j.params || {});
} else if (grid) {
  grid.innerHTML = `<div style="color:var(--danger);">讀取參數失敗 (${res.status})：${escHtml(j.error || "")}</div>`;
}
} catch (e) {
if (grid) grid.innerHTML = `<div style="color:var(--danger);">無法連線至 /api/inverter_params：${escHtml(e)}</div>`;
}
}

let _savingInvParams = false;
async function saveInverterParams() {
  if (_savingInvParams) return;
  const params = {};
  const snap = _lastInvParams || {};
  INVERTER_PARAM_DEFS.forEach(def => {
    if (def.cap === "ro") return;
    const el = document.getElementById("prm_" + def.key);
    if (!el) return;
    const curVal = String(el.value).trim();
    const oldVal = snap[def.key] !== undefined ? String(snap[def.key]).trim() : null;
    if (oldVal === null || curVal !== oldVal) {
      params[def.key] = curVal;
    }
  });
  if (Object.keys(params).length === 0) {
    toast(t("common.saved", null, "無變更項目"));
    return;
  }
  _savingInvParams = true;
  const saveBtn = document.querySelector('#tab-params button[data-action="saveInverterParams"]');
  const origTxt = saveBtn ? saveBtn.textContent : "";
  if (saveBtn) { saveBtn.disabled = true; saveBtn.textContent = "⏳ 寫入確認中..."; }
  try {
    const res = await fetch("/api/inverter_params", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({ action: "save", params })
    });
    const j = await res.json();
    if (j.params) {
      renderInverterParamsForm(j.params);
    }
    toast(j.ok ? (j.message || t("common.saved")) : ("❌ " + (j.error || "儲存失敗")));
    fetchStatus();
  } catch (e) {
    toast("❌ 寫入連線失敗：" + e);
  } finally {
    _savingInvParams = false;
    if (saveBtn) { saveBtn.disabled = false; saveBtn.textContent = origTxt; }
  }
}

async function resetDefaultInverterParams() {
const res = await fetch("/api/inverter_params", {
method: "POST",
headers: {"Content-Type": "application/json"},
body: JSON.stringify({ action: "reset_default" })
});
const j = await res.json();
if (j.params) renderInverterParamsForm(j.params);
toast(j.message || "已恢復預設值");
fetchStatus();
}

window.addEventListener("DOMContentLoaded", loadInverterParams);



async function loadNtfySettings() {
  try {
    const res = await fetch("/api/settings");
    if (!res.ok) return;
    const j = await res.json();
    const cfg = j.settings || j.data || j;
    const elEn = document.getElementById("cfg_ntfy_enabled");
    const elUrl = document.getElementById("cfg_ntfy_url");
    if (elEn && cfg.ntfy_enabled !== undefined) elEn.value = String(cfg.ntfy_enabled);
    if (elUrl && cfg.ntfy_url !== undefined) elUrl.value = String(cfg.ntfy_url);
  } catch (e) {
    console.error("loadNtfySettings error:", e);
  }
}

async function saveNtfySettings() {
  const enabled = document.getElementById("cfg_ntfy_enabled")?.value || "0";
  const url = (document.getElementById("cfg_ntfy_url")?.value || "").trim();
  try {
    const res = await fetch("/api/settings", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({ ntfy_enabled: enabled, ntfy_url: url })
    });
    const j = await res.json();
    if (res.ok && j.ok !== false) {
      toast(j.message || "推播設定已儲存");
    } else {
      toast(j.error || "儲存推播設定失敗");
    }
  } catch (e) {
    toast("無法連線至伺服器：" + e);
  }
}

async function testNtfyPush() {
  const url = (document.getElementById("cfg_ntfy_url")?.value || "").trim();
  if (!url) {
    toast("請先輸入 ntfy 推播網址");
    return;
  }
  try {
    const res = await fetch("/api/test_push", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({ ntfy_url: url })
    });
    const j = await res.json();
    toast(j.ok ? (j.message || "測試通知已送出") : (j.error || "推播發送失敗"));
  } catch (e) {
    toast("測試推播請求失敗：" + e);
  }
}

window.addEventListener("DOMContentLoaded", loadNtfySettings);



function setFlowLine(id, mode, color) {
  const el = document.getElementById(id);
  if (!el) return;
  el.classList.remove("active-fwd", "active-rev");
  if (color) el.setAttribute("stroke", color);
  if (mode === "fwd") el.classList.add("active-fwd");
  else if (mode === "rev") el.classList.add("active-rev");
}

function renderSystemFlow(d) {
  if (!d) return;
  const pvV = Number(d.pv_voltage || 0);
  const pvW = Number(d.pv_power || 0);
  const gridV = Number(d.grid_voltage || 0);
  const gridHz = Number(d.grid_freq || 0);
  const outV = Number(d.output_voltage || 0);
  const loadPct = Number(d.load_percent || 0);
  const rawLoadPct = (d.raw_load_percent !== undefined && d.raw_load_percent !== null) ? Number(d.raw_load_percent) : loadPct;
  const estW = Number(d.est_output_w || 0);
  const battSoc = Number(d.battery_soc || 0);
  const battV = Number(d.battery_voltage || 0);
  const invChgA = Number(d.inv_charge_current || 0);
  const ctrlChgA = Number(d.ctrl_charge_current || 0);
  const invTemp = Number(d.inv_temp || 0);
  const modeCode = Number(d.charge_mode_code || 0);
  const modeStr = String(d.charge_mode || "");

  // 1. 太陽能板狀態
  const pvActive = pvW > 5 || ctrlChgA > 0;
  document.getElementById("flowPvVolt").textContent = pvV.toFixed(0) + " V";
  document.getElementById("flowPvPower").textContent = t("flow.pv_power", { val: pvW.toFixed(1) });
  document.getElementById("flowPvStatus").textContent = pvActive ? t("flow.pv_active") : t("flow.pv_idle");
  setFlowLine("linePv", pvActive ? "fwd" : "idle", "#10b981");

  // 2. 市電輸入與旁路判斷（優先採用後端明確的 is_bypass，涵蓋夜間旁路與白天 PV 旁路）
  const isBypass = (typeof d.is_bypass === "boolean")
    ? d.is_bypass
    : (gridV > 80 && outV > 80 && rawLoadPct === 0);
  const isGridChargingMode = (modeCode === 1 || modeCode === 2) || (modeStr.includes("市電") && !modeStr.includes("太陽能"));
  const gridChgDcA = Number(d.grid_chg_dc_a || 0);
  const gridChgDcW = Number(d.grid_chg_dc_w || 0);
  const isGridCharging = isBypass && isGridChargingMode && (invChgA > 0 || gridChgDcA > 0);
  const BYPASS_CURRENT_OFFSET = 2.2;
  const adjBypassA = isBypass
    ? (Number(d.est_bypass_load_a || 0) > 0 ? Number(d.est_bypass_load_a) : (invChgA + BYPASS_CURRENT_OFFSET))
    : 0;
  const dispGridInputA = isBypass
    ? (Number(d.est_grid_input_a || 0) > 0 ? Number(d.est_grid_input_a) : adjBypassA)
    : invChgA;
  const bypassLoadW = isBypass ? (estW > 1 ? estW : (adjBypassA * outV)) : 0;
  const gridActive = (isBypass && gridV > 80) || (invChgA > 0 && gridV > 80);

  document.getElementById("flowGridVolt").textContent = gridV.toFixed(1) + " V";
  document.getElementById("flowGridFreq").textContent = t("flow.grid_freq", { val: gridHz.toFixed(1) });
  let gridStatusText = gridV > 80 ? t("flow.grid_standby") : t("flow.grid_offline");
  if (gridV > 80) {
    if (isBypass && isGridChargingMode) gridStatusText = t("flow.grid_bypass_chg", { a: dispGridInputA.toFixed(1) });
    else if (isBypass && invChgA > 0) gridStatusText = t("flow.grid_bypass_a", { a: adjBypassA.toFixed(1) });
    else if (isBypass) gridStatusText = t("flow.grid_bypass");
    else if (invChgA > 0) gridStatusText = t("flow.grid_chg", { a: invChgA });
  }
  document.getElementById("flowGridStatus").textContent = gridStatusText;
  setFlowLine("lineGrid", gridActive ? "fwd" : "idle", "#f59e0b");

  // 3. 逆變器運作模式
  let invModeLabel = t("flow.mode_standby");
  if (isBypass && pvActive && isGridChargingMode) invModeLabel = t("flow.mode_bypass_pv_grid");
  else if (isBypass && pvActive) invModeLabel = t("flow.mode_bypass_pv");
  else if (isBypass && isGridChargingMode) invModeLabel = t("flow.mode_bypass_grid");
  else if (isBypass) invModeLabel = t("flow.mode_bypass");
  else if (pvActive && loadPct > 0) invModeLabel = t("flow.mode_pv_inv");
  else if (pvActive) invModeLabel = t("flow.mode_pv");
  else if (loadPct > 0) invModeLabel = t("flow.mode_batt_inv");
  const invModeEl = document.getElementById("flowInvMode");
  invModeEl.textContent = invModeLabel;
  invModeEl.style.fontSize = invModeLabel.length >= 10 ? "13.5px" : (invModeLabel.length >= 8 ? "14.5px" : "17px");
  document.getElementById("flowInvTemp").textContent = t("flow.inv_temp", { val: invTemp.toFixed(0) });

  // 4. 家庭負載
  const loadActive = loadPct > 0 || estW > 0 || bypassLoadW > 0 || outV > 80;
  const loadWEl = document.getElementById("flowLoadW");
  if (isBypass) {
    const bypassLabel = t("flow.load_bypass_est");
    document.getElementById("flowLoadPct").textContent = bypassLoadW > 0 ? (bypassLoadW.toFixed(0) + " W") : t("flow.load_bypass_direct");
    const loadTxt = bypassLoadW > 0
      ? (bypassLabel + " " + adjBypassA.toFixed(1) + "A×" + outV.toFixed(0) + "V")
      : t("flow.load_bypass_desc");
    loadWEl.textContent = loadTxt;
    loadWEl.style.fontSize = loadTxt.length > 16 ? "10.5px" : "12px";
    document.getElementById("flowLoadVolt").textContent = t("flow.load_out", { val: outV.toFixed(1) });
  } else {
    document.getElementById("flowLoadPct").textContent = loadPct.toFixed(0) + " %";
    loadWEl.textContent = t("flow.load_est", { val: estW.toFixed(0) });
    loadWEl.style.fontSize = "12px";
    document.getElementById("flowLoadVolt").textContent = t("flow.load_out", { val: outV.toFixed(1) });
  }
  setFlowLine("lineLoad", loadActive ? "fwd" : "idle", "#38bdf8");

  // 5. 儲能電池與充放電方向（旁路模式負載由市電直供，不應扣減負載功率）
  document.getElementById("flowBattSoc").textContent = battSoc.toFixed(0) + " %";
  document.getElementById("flowBattVolt").textContent = t("flow.batt_volt", { val: battV.toFixed(1) });
  const bar = document.getElementById("flowBattBar");
  if (bar) {
    const pct = Math.max(5, Math.min(100, battSoc));
    const h = Math.round(32 * pct / 100);
    bar.setAttribute("y", String(21 + (32 - h)));
    bar.setAttribute("height", String(h));
    bar.setAttribute("fill", pct <= 25 ? "#ef4444" : (pct <= 50 ? "#f59e0b" : "#22c55e"));
  }

  const battStateEl = document.getElementById("flowBattState");
  const pvDcW = battV * ctrlChgA;
  const totalBattChgW = pvDcW + gridChgDcW;
  const totalBattChgA = ctrlChgA + gridChgDcA;
  if (isBypass) {
    if (ctrlChgA > 0 && isGridCharging) {
      battStateEl.textContent = t("flow.batt_pv_grid_chg", { w: totalBattChgW.toFixed(0) }) + (totalBattChgA > 0 ? ` (${totalBattChgA.toFixed(0)}A)` : "");
      battStateEl.style.fill = "#22c55e";
      setFlowLine("lineBatt", "fwd", "#22c55e");
    } else if (ctrlChgA > 0) {
      battStateEl.textContent = t("flow.batt_pv_chg", { w: pvDcW.toFixed(0) });
      battStateEl.style.fill = "#22c55e";
      setFlowLine("lineBatt", "fwd", "#22c55e");
    } else if (isGridCharging) {
      battStateEl.textContent = gridChgDcW > 0 ? `${t("flow.batt_grid_chg")} ${gridChgDcW.toFixed(0)}W (${gridChgDcA.toFixed(0)}A)` : t("flow.batt_grid_chg");
      battStateEl.style.fill = "#22c55e";
      setFlowLine("lineBatt", "fwd", "#22c55e");
    } else {
      battStateEl.textContent = t("flow.batt_standby");
      battStateEl.style.fill = "#94a3b8";
      setFlowLine("lineBatt", "idle", "#22c55e");
    }
  } else {
    const netBattW = pvDcW - estW;
    if (estW > 30 && netBattW < -30) {
      battStateEl.textContent = t("flow.batt_disch", { w: Math.abs(netBattW).toFixed(0) });
      battStateEl.style.fill = "#f97316";
      setFlowLine("lineBatt", "rev", "#f97316");
    } else if (ctrlChgA > 0 && netBattW > 30) {
      battStateEl.textContent = t("flow.batt_net_chg", { w: netBattW.toFixed(0) });
      battStateEl.style.fill = "#22c55e";
      setFlowLine("lineBatt", "fwd", "#22c55e");
    } else {
      battStateEl.textContent = t("flow.batt_float");
      battStateEl.style.fill = "#94a3b8";
      setFlowLine("lineBatt", "idle", "#22c55e");
    }
  }

  const upd = document.getElementById("flowUpdatedText");
  if (upd && d.time_str) upd.textContent = t("flow.updated", { time: d.time_str });
}



function updatePeakVoltHint() {
  const v12 = parseFloat(document.getElementById("cfg_peak_shave_min_volt_12v")?.value || "11.0");
  const hint = document.getElementById("peakVolt48Hint");
  if (hint && !Number.isNaN(v12)) {
    hint.textContent = t("tou.peak_v48_hint", { v: (v12 * 4).toFixed(1) });
  }
}

async function loadPeakShaveSettings() {
  try {
    const res = await fetch("/api/settings");
    if (!res.ok) return;
    const j = await res.json();
    const cfg = j.settings || j.data || j;
    const setVal = (id, key, def) => {
      const el = document.getElementById(id);
      if (el && cfg[key] !== undefined) el.value = String(cfg[key]);
      else if (el && def !== undefined) el.value = def;
    };
    const setChk = (id, key, def) => {
      const el = document.getElementById(id);
      if (!el) return;
      const v = cfg[key] !== undefined ? String(cfg[key]) : def;
      el.checked = (v === "1");
    };
    setChk("cfg_peak_shave_enabled", "peak_shave_enabled", "0");
    setChk("cfg_peak_shave_notify", "peak_shave_notify", "1");
    setVal("cfg_peak_shave_start", "peak_shave_start", "16:00");
    setVal("cfg_peak_shave_end", "peak_shave_end", "22:00");
    setVal("cfg_peak_shave_min_soc", "peak_shave_min_soc", "50");
    setVal("cfg_peak_shave_min_volt_12v", "peak_shave_min_volt_12v", "12.0");
    updatePeakVoltHint();
  } catch (e) {}
}

async function savePeakShaveSettings() {
  const payload = {
    peak_shave_enabled: document.getElementById("cfg_peak_shave_enabled")?.checked ? "1" : "0",
    peak_shave_notify: document.getElementById("cfg_peak_shave_notify")?.checked ? "1" : "0",
    peak_shave_start: document.getElementById("cfg_peak_shave_start")?.value || "17:00",
    peak_shave_end: document.getElementById("cfg_peak_shave_end")?.value || "22:00",
    peak_shave_min_soc: document.getElementById("cfg_peak_shave_min_soc")?.value || "50",
    peak_shave_min_volt_12v: document.getElementById("cfg_peak_shave_min_volt_12v")?.value || "11.0"
  };
  try {
    const res = await fetch("/api/peak_shave", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload)
    });
    const j = await res.json();
    if (res.ok && j.ok !== false) {
      toast(j.message || "削峰設定已儲存");
      const el = document.getElementById("peakShaveLiveStatus");
      if (el && j.peak_shave && j.peak_shave.text) {
        el.textContent = "目前狀態：" + j.peak_shave.text;
      }
    } else {
      toast(j.error || "儲存失敗");
    }
  } catch (e) {
    toast("儲存失敗：" + e);
  }
}

window.addEventListener("DOMContentLoaded", () => {
  loadPeakShaveSettings();
});



let _invParamSyncing = false;
async function syncInverterParamsFromHost() {
  if (_invParamSyncing) return;
  _invParamSyncing = true;
  try {
    if (typeof toast === "function") toast("🔄 正在向主機讀取最新參數...");
    const res = await fetch("/api/inverter_params/sync", { method: "POST" });
    if (!res.ok) return;
    const j = await res.json();
    const params = j.params || {};
    // 優先呼叫頁面既有的參數載入函式
    if (typeof loadInverterParams === "function") {
      await loadInverterParams();
    }
    // 同步直接回填對應 id/name 的表單欄位，確保畫面即時刷新
    Object.entries(params).forEach(([k, v]) => {
      const candidates = [
        document.getElementById(k),
        document.getElementById("param_" + k),
        document.getElementById("ip_" + k),
        document.getElementById("inv_" + k),
        document.querySelector('[name="' + k + '"]')
      ];
      candidates.forEach(el => {
        if (el && ("value" in el)) el.value = String(v);
      });
    });
    if (typeof toast === "function") {
      toast(j.fresh ? "✅ 已從主機同步最新參數" : "✅ 已更新為最新封包參數");
    }
  } catch (e) {
    if (typeof toast === "function") toast("同步主機參數失敗：" + e);
  } finally {
    _invParamSyncing = false;
  }
}

// 已由 switchTab('params') 統一呼叫 loadInverterParams()，移除舊版重複 click 競態監聽

// ================= 1. 發電統計與效益報表（日／月／年） =================
let currentReportMode = "daily";
let reportBarChartInst = null;

async function loadReports(mode) {
  currentReportMode = mode || "daily";
  ["daily", "monthly", "yearly"].forEach(m => {
    const b = document.getElementById("repBtn" + m.charAt(0).toUpperCase() + m.slice(1));
    if (b) b.className = (m === currentReportMode) ? "btn-primary" : "";
  });
  try {
    const res = await fetch("/api/reports/summary?mode=" + encodeURIComponent(currentReportMode));
    const j = await res.json();
    if (!j.ok) return;
    const tot = j.totals || {};
    const paybackSub = (tot.payback_pct !== null && tot.payback_pct !== undefined)
      ? `回本進度 ${tot.payback_pct}%（成本 $${Number(tot.system_install_cost_ntd).toLocaleString()}）`
      : `累計 ${tot.recorded_days || 0} 天｜總省 $${tot.all_time_saved_ntd || 0}`;
    const kpiEl = document.getElementById("reportKpiGrid");
    if (kpiEl) {
      kpiEl.innerHTML = [
        { lbl: t("rep.kpi_pv", null, "區間太陽能發電"), val: `${tot.period_pv_kwh || 0} kWh`, sub: `累計總發電 ${tot.all_time_pv_kwh || 0} kWh` },
        { lbl: t("rep.kpi_saved", null, "區間省下電費"), val: `NT$ ${tot.period_saved_ntd || 0}`, sub: `累計省下 NT$ ${tot.all_time_saved_ntd || 0}` },
        { lbl: t("rep.kpi_co2", null, "減少碳排放"), val: `${tot.period_co2_kg || 0} kg`, sub: `累計減碳 ${tot.all_time_co2_kg || 0} kg CO₂` },
        { lbl: t("rep.kpi_roi", null, "長期累積 / 回本"), val: (tot.payback_pct !== null && tot.payback_pct !== undefined) ? `${tot.payback_pct}%` : `${tot.all_time_pv_kwh || 0} kWh`, sub: paybackSub }
      ].map(c => `<div class="card"><div class="label">${escHtml(c.lbl)}</div><div class="val">${escHtml(c.val)}</div><div style="font-size:0.78rem;color:var(--muted);margin-top:4px;">${escHtml(c.sub)}</div></div>`).join("");
    }
    const items = j.items || [];
    const tbody = document.getElementById("reportTableBody");
    if (tbody) {
      if (!items.length) {
        tbody.innerHTML = `<tr><td colspan="6" style="padding:10px;color:var(--muted);">尚無彙總資料</td></tr>`;
      } else {
        tbody.innerHTML = [...items].reverse().map(r => `
          <tr style="border-bottom:1px solid var(--border);">
            <td style="padding:6px;">${escHtml(r.label)}</td>
            <td style="padding:6px;font-weight:600;color:var(--ok);">${Number(r.pv_kwh || 0).toFixed(2)}</td>
            <td style="padding:6px;">$${Number(r.saved_ntd || 0).toFixed(1)}</td>
            <td style="padding:6px;">${Number(r.co2_kg || 0).toFixed(2)}</td>
            <td style="padding:6px;">${Number(r.peak_pv_w || 0).toFixed(0)} W</td>
            <td style="padding:6px;">${Number(r.avg_soc || 0).toFixed(0)}%</td>
          </tr>
        `).join("");
      }
    }
    const ctx = document.getElementById("reportBarChart");
    if (ctx && typeof Chart !== "undefined") {
      if (reportBarChartInst) reportBarChartInst.destroy();
      const isLight = document.body.classList.contains("light");
      const textCol = isLight ? "#334155" : "#cbd5e1";
      const gridCol = isLight ? "rgba(15,23,42,0.08)" : "rgba(148,163,184,0.12)";
      reportBarChartInst = new Chart(ctx, {
        type: "bar",
        data: {
          labels: items.map(x => x.label),
          datasets: [{
            label: t("rep.col_pv", null, "太陽能發電 (kWh)"),
            data: items.map(x => Number(x.pv_kwh || 0)),
            backgroundColor: "rgba(16, 185, 129, 0.75)",
            borderColor: "#10b981",
            borderWidth: 1,
            borderRadius: 4
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { labels: { color: textCol } },
            tooltip: {
              callbacks: {
                afterLabel: (c) => {
                  const row = items[c.dataIndex];
                  return row ? `省下電費: NT$ ${Number(row.saved_ntd || 0).toFixed(1)} | 減碳: ${Number(row.co2_kg || 0).toFixed(2)} kg` : "";
                }
              }
            }
          },
          scales: {
            x: { ticks: { color: textCol, maxRotation: 45 }, grid: { color: gridCol } },
            y: { beginAtZero: true, ticks: { color: textCol }, grid: { color: gridCol } }
          }
        }
      });
    }
  } catch (e) {}
}

// ================= 2. 智慧家庭 (HA MQTT + 餘電分流) =================
async function saveSmartHomeSettings() {
  const body = {
    ha_discovery_enabled: document.getElementById("cfg_ha_discovery_enabled")?.checked ? "1" : "0",
    ha_discovery_prefix: document.getElementById("cfg_ha_discovery_prefix")?.value.trim() || "homeassistant",
    ha_state_topic: document.getElementById("cfg_ha_state_topic")?.value.trim() || "solar_hijack/state",
    surplus_enabled: document.getElementById("cfg_surplus_enabled")?.checked ? "1" : "0",
    surplus_min_soc: document.getElementById("cfg_surplus_min_soc")?.value || "92",
    surplus_on_w: document.getElementById("cfg_surplus_on_w")?.value || "400",
    surplus_off_w: document.getElementById("cfg_surplus_off_w")?.value || "100",
    surplus_hold_sec: document.getElementById("cfg_surplus_hold_sec")?.value || "180",
    surplus_mqtt_topic: document.getElementById("cfg_surplus_mqtt_topic")?.value.trim() || "cmnd/solar_surplus/POWER",
    surplus_payload_on: document.getElementById("cfg_surplus_payload_on")?.value.trim() || "ON",
    surplus_payload_off: document.getElementById("cfg_surplus_payload_off")?.value.trim() || "OFF"
  };
  const res = await fetch("/api/settings", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body) });
  const j = await res.json();
  toast(j.ok ? (j.message || t("common.saved")) : ("❌ " + (j.error || "")));
  fetchStatus();
}

async function publishHaNow() {
  const res = await fetch("/api/ha/publish", { method: "POST", headers: {"Content-Type": "application/json"}, body: "{}" });
  const j = await res.json();
  toast(j.ok ? ("✅ " + j.message) : ("❌ " + (j.error || "")));
}

async function testSurplus(state) {
  const res = await fetch("/api/surplus/test", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({ state }) });
  const j = await res.json();
  toast(j.ok ? ("✅ " + j.message) : ("❌ " + (j.error || "")));
}

// ================= 4A. 逆變器參數情境設定檔 (Presets) =================
let _cachedPresets = [];

async function loadParamPresets() {
  try {
    const res = await fetch("/api/param_presets");
    const j = await res.json();
    if (!j.ok) return;
    _cachedPresets = j.presets || [];
    const sel = document.getElementById("presetSelect");
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = `<option value="">-- ${escHtml(t("preset.choose", null, "選擇情境設定檔"))} (${_cachedPresets.length}) --</option>` +
      _cachedPresets.map(p => `<option value="${p.id}">${escHtml(p.name)} (${escHtml(p.updated_at)})</option>`).join("");
    if (prev && _cachedPresets.some(p => String(p.id) === String(prev))) sel.value = prev;
  } catch (e) {}
}

async function saveCurrentAsPreset() {
  const name = prompt(t("preset.prompt_name", null, "請輸入情境設定檔名稱（例如：夏季晴天、陰雨備電、颱風備援）："));
  if (!name || !name.trim()) return;
  const params = {};
  if (typeof INVERTER_PARAM_DEFS !== "undefined") {
    INVERTER_PARAM_DEFS.forEach(p => {
      const el = document.getElementById("ip_" + p.key);
      if (el) params[p.key] = String(el.value).trim();
    });
  }
  const res = await fetch("/api/param_presets", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({ name: name.trim(), params })
  });
  const j = await res.json();
  toast(j.ok ? ("✅ " + j.message) : ("❌ " + (j.error || "")));
  if (j.ok) loadParamPresets();
}

async function applySelectedPreset() {
  const sel = document.getElementById("presetSelect");
  const pid = sel?.value;
  if (!pid) { toast(t("preset.select_first", null, "請先選擇一個設定檔")); return; }
  const preset = _cachedPresets.find(p => String(p.id) === String(pid));
  if (!confirm(`確定要將設定檔「${preset ? preset.name : pid}」的差異參數寫入逆變器嗎？`)) return;
  toast("⏳ 正在比對差異並寫入逆變器，請稍候...");
  const res = await fetch(`/api/param_presets/${encodeURIComponent(pid)}/apply`, {
    method: "POST", headers: {"Content-Type": "application/json"}, body: "{}"
  });
  const j = await res.json();
  toast(j.ok ? j.message : ("❌ " + (j.error || "")));
  if (j.params && typeof renderInverterParamsForm === "function") renderInverterParamsForm(j.params);
}

async function deleteSelectedPreset() {
  const pid = document.getElementById("presetSelect")?.value;
  if (!pid) { toast(t("preset.select_first", null, "請先選擇一個設定檔")); return; }
  const preset = _cachedPresets.find(p => String(p.id) === String(pid));
  if (!confirm(`確定要刪除設定檔「${preset ? preset.name : pid}」嗎？`)) return;
  const res = await fetch(`/api/param_presets/${encodeURIComponent(pid)}`, { method: "DELETE" });
  const j = await res.json();
  toast(j.ok ? ("✅ " + j.message) : ("❌ " + (j.error || "")));
  if (j.ok) loadParamPresets();
}

function exportPresetsJson() {
  if (!_cachedPresets.length) { toast("目前尚無可匯出的設定檔"); return; }
  const blob = new Blob([JSON.stringify({ presets: _cachedPresets.map(p => ({ name: p.name, params: p.params })) }, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `solar_presets_${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}

async function importPresetsJson(input) {
  const file = input?.files?.[0];
  if (!file) return;
  try {
    const text = await file.text();
    const parsed = JSON.parse(text);
    const res = await fetch("/api/param_presets/import", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify(parsed)
    });
    const j = await res.json();
    toast(j.ok ? ("✅ " + j.message) : ("❌ " + (j.error || "")));
    if (j.ok) loadParamPresets();
  } catch (e) {
    toast("❌ JSON 格式錯誤：" + e.message);
  } finally {
    input.value = "";
  }
}

// ================= 4B & 4C. 資料庫備份與審計日誌 =================
async function loadBackups() {
  try {
    const res = await fetch("/api/backups");
    const j = await res.json();
    const tbody = document.getElementById("backupTableBody");
    if (!tbody || !j.ok) return;
    const list = j.backups || [];
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="4" style="padding:8px;color:var(--muted);">尚無備份檔，可點擊上方「立即建立備份」</td></tr>`;
      return;
    }
    tbody.innerHTML = list.map(b => `
      <tr style="border-bottom:1px solid var(--border);">
        <td style="padding:6px;font-family:monospace;">${escHtml(b.filename)}</td>
        <td style="padding:6px;">${Number(b.size_kb).toFixed(1)} KB</td>
        <td style="padding:6px;">${escHtml(b.mtime)}</td>
        <td style="padding:6px;"><a href="/api/backups/download/${encodeURIComponent(b.filename)}" style="color:var(--primary);font-weight:600;text-decoration:none;">⬇️ 下載</a></td>
      </tr>
    `).join("");
  } catch (e) {}
}

async function createBackupNow() {
  toast("⏳ 正在建立線上壓縮備份...");
  const res = await fetch("/api/backups/create", { method: "POST", headers: {"Content-Type": "application/json"}, body: "{}" });
  const j = await res.json();
  toast(j.ok ? ("✅ " + j.message) : ("❌ " + (j.error || "")));
  if (j.ok) { loadBackups(); loadAuditLogs(); }
}

async function loadAuditLogs() {
  try {
    const cat = document.getElementById("auditCategoryFilter")?.value || "";
    const res = await fetch("/api/audit_logs?limit=80" + (cat ? "&category=" + encodeURIComponent(cat) : ""));
    const j = await res.json();
    const tbody = document.getElementById("auditTableBody");
    if (!tbody || !j.ok) return;
    const list = j.logs || [];
    const catLabel = { mode: "模式切換", params: "參數設定", surplus: "餘電分流", inverter: "逆變器", system: "系統運維" };
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="4" style="padding:8px;color:var(--muted);">尚無審計紀錄</td></tr>`;
      return;
    }
    tbody.innerHTML = list.map(l => `
      <tr style="border-bottom:1px solid var(--border);">
        <td style="padding:6px;white-space:nowrap;color:var(--muted);">${escHtml(l.time_str)}</td>
        <td style="padding:6px;white-space:nowrap;">${escHtml(l.actor)}</td>
        <td style="padding:6px;white-space:nowrap;"><span class="badge">${escHtml(catLabel[l.category] || l.category)}</span></td>
        <td style="padding:6px;">${escHtml(l.detail)}</td>
      </tr>
    `).join("");
  } catch (e) {}
}

// ================= 氣象站與 Open-Meteo 整合 =================
function applyWeatherToDOM(w) {
  if (!w) return;
  const iconEl = document.getElementById("wxIcon");
  const condEl = document.getElementById("wxCondBadge");
  const srcEl = document.getElementById("wxSourceLabel");
  const updEl = document.getElementById("wxUpdatedAt");
  const tempEl = document.getElementById("wxTemp");
  const humEl = document.getElementById("wxHum");
  const rainEl = document.getElementById("wxRain");
  const radEl = document.getElementById("wxSolarRad");
  const sunEl = document.getElementById("wxSunTimes");
  const lanIpEl = document.getElementById("wxLanIpCode");
  if (lanIpEl && w.lan_push_ip) lanIpEl.textContent = w.lan_push_ip;
  if (iconEl) iconEl.textContent = w.condition_icon || "🌤️";
  if (condEl) condEl.textContent = w.condition || "--";
  if (srcEl) srcEl.textContent = w.source_label || "--";
  if (updEl) updEl.textContent = w.updated_str ? ("@" + w.updated_str) : "";
  if (tempEl) tempEl.textContent = (w.temp_c !== null && w.temp_c !== undefined) ? `${Number(w.temp_c).toFixed(1)} °C` : "-- °C";
  if (humEl) humEl.textContent = (w.humidity !== null && w.humidity !== undefined) ? `${w.humidity} %` : "-- %";
  if (rainEl) {
    const rd = Number(w.rain_daily_mm || 0).toFixed(1);
    const rr = Number(w.rain_rate_mm || 0).toFixed(1);
    rainEl.textContent = `${rd} mm (${rr}/h)`;
  }
  if (radEl) radEl.textContent = (w.solar_radiation !== null && w.solar_radiation !== undefined) ? `${Number(w.solar_radiation).toFixed(0)} W/m²` : "-- W/m²";
  if (sunEl) sunEl.textContent = `🌅 ${w.sunrise || "--:--"} / 🌇 ${w.sunset || "--:--"}`;
}

async function saveWeatherSettings() {
  const body = {
    weather_station_type: document.getElementById("cfg_weather_station_type")?.value || "auto",
    weather_station_ip: document.getElementById("cfg_weather_station_ip")?.value.trim() || "",
    weather_push_port: document.getElementById("cfg_weather_push_port")?.value.trim() || "8081",
    weather_mqtt_topic: document.getElementById("cfg_weather_mqtt_topic")?.value.trim() || "weather/loop",
    weather_lat: document.getElementById("cfg_weather_lat")?.value.trim() || "24.15",
    weather_lon: document.getElementById("cfg_weather_lon")?.value.trim() || "120.67"
  };
  const res = await fetch("/api/settings", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body) });
  const j = await res.json();
  toast(j.ok ? (j.message || t("common.saved")) : ("❌ " + (j.error || "")));
  if (j.ok) {
    const pCode = document.getElementById("wxPushPortCode");
    if (pCode) pCode.textContent = body.weather_push_port;
    setTimeout(fetchStatus, 1500);
  }
}

async function refreshWeatherNow() {
  toast("⏳ 正在更新氣象資料...");
  const res = await fetch("/api/weather/refresh", { method: "POST", headers: {"Content-Type": "application/json"}, body: "{}" });
  const j = await res.json();
  if (j.weather) applyWeatherToDOM(j.weather);
  toast(j.ok ? ("✅ " + j.message) : ("❌ " + (j.error || "更新失敗")));
  fetchStatus();
}

if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => {});
  });
}
// ================= Delegated Event Dispatcher (CSP Nonce Safe) =================
const ACTION_MAP = {
  manualPoll: () => manualPoll(),
  toggleTheme: () => toggleTheme(),
  switchTab: (el, tab) => switchTab(tab, el),
  oneClickCharge: () => oneClickCharge(),
  cancelOneClick: () => cancelOneClick(),
  shiftDate: (_el, delta) => shiftDate(Number(delta)),
  goToday: (el) => goToday(el),
  loadHistory: (el, mode) => loadHistory(mode, el),
  loadHistoryDate: () => loadHistory("day"),
  updateLineWidth: (el) => updateLineWidth(el.value),
  zoomChart: (_el, factor) => zoomChart(Number(factor)),
  resetChartZoom: () => resetChartZoom(),
  loadReports: (_el, mode) => loadReports(mode),
  saveSmartSupplySettings: () => saveSmartSupplySettings(),
  savePeakShaveSettings: () => savePeakShaveSettings(),
  updatePeakVoltHint: () => updatePeakVoltHint(),
  saveScheduleSettings: () => saveScheduleSettings(),
  applyPreset: (_el, name) => applyPreset(name),
  loadTouStats: () => loadTouStats(),
  saveTariffSettings: () => saveTariffSettings(),
  setTouPageSize: (el) => setTouPageSize(el.value),
  goTouPage: (_el, delta) => goTouPage(Number(delta)),
  saveInverterParams: () => saveInverterParams(),
  resetDefaultInverterParams: () => resetDefaultInverterParams(),
  applySelectedPreset: () => applySelectedPreset(),
  saveCurrentAsPreset: () => saveCurrentAsPreset(),
  deleteSelectedPreset: () => deleteSelectedPreset(),
  exportPresetsJson: () => exportPresetsJson(),
  triggerPresetImport: () => {
    const f = document.getElementById("presetImportFile");
    if (f) f.click();
  },
  importPresetsJson: (el) => importPresetsJson(el),
  saveLanguageSettings: () => saveLanguageSettings(),
  previewLanguage: (el) => previewLanguage(el.value),
  savePvSpecSettings: () => savePvSpecSettings(),
  testDtuPing: () => testDtuPing(),
  saveWeatherSettings: () => saveWeatherSettings(),
  refreshWeatherNow: () => refreshWeatherNow(),
  saveSmartHomeSettings: () => saveSmartHomeSettings(),
  publishHaNow: () => publishHaNow(),
  testSurplus: (_el, mode) => testSurplus(mode),
  createBackupNow: () => createBackupNow(),
  loadBackups: () => loadBackups(),
  loadAuditLogs: () => loadAuditLogs(),
  saveNtfySettings: () => saveNtfySettings(),
  testNtfyPush: () => testNtfyPush(),
  changePassword: () => changePassword(),
  saveSysSettings: () => saveSysSettings(),
  toggleMetric: (_el, key) => toggleMetric(key),
  stepParam: (_el, key, delta, minV, maxV, step) =>
    stepParam(key, Number(delta), Number(minV), Number(maxV), Number(step)),
};

function _dispatchAction(attrName, target) {
  const el = target && target.closest ? target.closest("[" + attrName + "]") : null;
  if (!el) return;
  const act = el.getAttribute(attrName);
  const fn = ACTION_MAP[act];
  if (!fn) return;
  const rawArgs = el.getAttribute("data-args");
  const args = rawArgs ? rawArgs.split("|") : [];
  fn(el, ...args);
}

document.addEventListener("click", (ev) => _dispatchAction("data-action", ev.target));
document.addEventListener("change", (ev) => _dispatchAction("data-change", ev.target));
document.addEventListener("input", (ev) => _dispatchAction("data-input", ev.target));
