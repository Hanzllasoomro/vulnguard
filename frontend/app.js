// VulnGuard dashboard — talks to the FastAPI backend.
const API = (location.port === "8000" || location.protocol === "file:")
  ? "http://127.0.0.1:8000" : "";
document.getElementById("apiBase").textContent = API || location.origin;

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, c => (
  { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

async function api(path, opts) {
  const r = await fetch(API + path, opts);
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || r.statusText);
  return r.json();
}

// ── Tabs ────────────────────────────────────────────────────
document.querySelectorAll(".tab").forEach(t => t.onclick = () => {
  document.querySelectorAll(".tab").forEach(x => x.classList.remove("active"));
  document.querySelectorAll(".panel").forEach(x => x.classList.remove("active"));
  t.classList.add("active");
  $(t.dataset.tab).classList.add("active");
  if (t.dataset.tab === "analytics") loadAnalytics();
  if (t.dataset.tab === "model") loadModel();
});

// ── Health ──────────────────────────────────────────────────
async function health() {
  try {
    const h = await api("/api/health");
    $("healthDot").className = "dot " + (h.model_ready ? "ok" : "bad");
    $("healthText").textContent = h.model_ready
      ? `online · ${h.dataset.total} samples` : "model not trained";
  } catch {
    $("healthDot").className = "dot bad";
    $("healthText").textContent = "backend offline";
  }
}

// ── Samples ─────────────────────────────────────────────────
const SAMPLES = {
  python: `def get_user(request):\n    uid = request.args.get("id")\n    cur = db.cursor()\n    cur.execute("SELECT * FROM users WHERE id = " + uid)\n    return cur.fetchall()`,
  c: `void copy_name(char *input) {\n    char buffer[64];\n    strcpy(buffer, input);\n    printf(buffer);\n}`,
  cpp: `int getIndex(const std::vector<int>& v, int i) {\n    return v[i];  // no bounds check\n}`,
  java: `public User load(String id) throws Exception {\n    Statement st = conn.createStatement();\n    return st.executeQuery("SELECT * FROM users WHERE id=" + id);\n}`,
};
$("sampleBtn").onclick = () => {
  const lang = $("language").value;
  $("code").value = SAMPLES[lang] || SAMPLES.python || "";
};

// ── Analyze ─────────────────────────────────────────────────
$("analyzeBtn").onclick = analyze;
async function analyze() {
  const code = $("code").value.trim();
  if (!code) return;
  $("analyzeBtn").textContent = "Analyzing…"; $("analyzeBtn").disabled = true;
  try {
    const d = await api("/api/detect", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, language: $("language").value }),
    });
    renderResult(d);
  } catch (e) {
    alert("Analysis failed: " + e.message);
  } finally {
    $("analyzeBtn").textContent = "Analyze ▸"; $("analyzeBtn").disabled = false;
  }
}

let CWE_CAT = {};
function renderResult(d) {
  $("resultEmpty").classList.add("hidden");
  $("result").classList.remove("hidden");
  const v = $("verdict");
  v.className = "verdict " + (d.is_vulnerable ? "vuln" : "safe");
  const langNote = d.language_auto_detected
    ? ` · ${d.language} (auto${d.language_confidence != null ? " " + Math.round(d.language_confidence * 100) + "%" : ""})`
    : ` · ${d.language}`;
  v.textContent = (d.is_vulnerable ? "⚠  Vulnerable" : "✓  No vulnerability detected") + langNote;

  const pct = Math.round(d.score * 100);
  $("gaugeFill").style.width = pct + "%";
  $("scoreLabel").textContent = pct + "%";

  const cat = (CWE_CAT[d.predicted_cwe] || {}).category || "";
  $("cweBox").innerHTML = d.predicted_cwe
    ? `<div class="cwe-id">${esc(d.predicted_cwe)}</div><div class="cwe-cat">${esc(cat)}</div>`
    : `<div class="cwe-cat">no CWE</div>`;

  // signals
  const sig = $("signals"); sig.innerHTML = "";
  (d.signals || []).forEach(s => { const li = document.createElement("li"); li.textContent = s; sig.appendChild(li); });
  $("signalsBlock").style.display = (d.signals || []).length ? "" : "none";

  // remediation
  const rb = $("remediationBlock"), rem = d.remediation;
  if (rem && rem.available) {
    rb.style.display = "";
    let html = `<div class="rem-advice">${esc(rem.suggestion)}</div>`;
    if (rem.verification) {
      const st = rem.verification.status;
      html += `<div class="rem-verify">Reference fix verification:
        <span class="badge ${st}">${esc(st)}</span> — ${esc(rem.verification.detail)}</div>`;
    }
    if (rem.reference_fix)
      html += `<details class="ref-fix"><summary>Reference fix</summary><pre>${esc(rem.reference_fix)}</pre></details>`;
    $("remediation").innerHTML = html;
  } else rb.style.display = "none";

  // match
  const mb = $("matchBlock"), m = d.match;
  if (m) {
    mb.style.display = "";
    $("match").innerHTML =
      `<div>${m.cve_id ? `<b>${esc(m.cve_id)}</b>` : "unlabelled sample"}
       ${m.cwe_id ? `· ${esc(m.cwe_id)}` : ""} · similarity
       <b>${(m.similarity * 100).toFixed(0)}%</b> · source ${esc(m.source || "?")}</div>
       ${m.snippet ? `<pre>${esc(m.snippet)}</pre>` : ""}`;
  } else mb.style.display = "none";

  // functions
  const fb = $("functionsBlock"), tb = $("functions"); tb.innerHTML = "";
  if ((d.functions || []).length) {
    fb.style.display = "";
    d.functions.forEach(f => {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${esc(f.func_name)}</td><td>${f.start_line}–${f.end_line}</td>
        <td class="${f.is_vulnerable ? "tag-vuln" : "tag-safe"}">${f.is_vulnerable ? "vuln" : "safe"}</td>
        <td>${Math.round(f.score * 100)}%</td><td>${esc(f.predicted_cwe || "—")}</td>`;
      tb.appendChild(tr);
    });
  } else fb.style.display = "none";

  $("metrics").textContent = JSON.stringify(d.metrics, null, 2);
}

// ── Analytics ───────────────────────────────────────────────
function barChart(el, obj) {
  const entries = Object.entries(obj || {}).filter(([k]) => k != null)
    .sort((a, b) => b[1] - a[1]);
  const max = Math.max(1, ...entries.map(e => e[1]));
  el.innerHTML = entries.map(([k, val]) => `
    <div class="bar-row"><span>${esc(k)}</span>
      <div class="bar-track"><div class="bar-fill" style="width:${(val / max * 100).toFixed(0)}%"></div></div>
      <span class="bar-val">${val}</span></div>`).join("") || `<div class="muted">no data</div>`;
}
async function loadAnalytics() {
  try {
    const a = await api("/api/analytics");
    barChart($("cweChart"), a.cwe_distribution);
    barChart($("langChart"), a.language_distribution);
    barChart($("sourceChart"), a.source_distribution);
    const rt = $("recent"); rt.innerHTML = "";
    (a.recent_detections || []).forEach(r => {
      const tr = document.createElement("tr");
      tr.innerHTML = `<td>${esc((r.time || "").slice(0, 19))}</td><td>${esc(r.language)}</td>
        <td class="${r.is_vulnerable ? "tag-vuln" : "tag-safe"}">${r.is_vulnerable ? "vuln" : "safe"}</td>
        <td>${r.score != null ? Math.round(r.score * 100) + "%" : "—"}</td><td>${esc(r.predicted_cwe || "—")}</td>`;
      rt.appendChild(tr);
    });
  } catch (e) { console.error(e); }
}

// ── Model & Data ────────────────────────────────────────────
async function loadModel() {
  try {
    const s = await api("/api/stats");
    const m = s.model, v = m && m.vuln;
    const tiles = $("metricTiles");
    const tile = (num, lbl) => `<div class="card tile"><div class="num">${num}</div><div class="lbl">${lbl}</div></div>`;
    tiles.innerHTML = v ? (
      tile((v.precision * 100).toFixed(0) + "%", "Precision") +
      tile((v.recall * 100).toFixed(0) + "%", "Recall") +
      tile((v.f1 * 100).toFixed(0) + "%", "F1 score")
    ) : tile("—", "not trained");

    const cm = v && v.confusion_matrix;
    if (cm) {
      $("confusion").innerHTML =
        `<div class="cm"><div class="tn">TN ${cm[0][0]}</div><div class="fp">FP ${cm[0][1]}</div>
         <div class="fn">FN ${cm[1][0]}</div><div class="tp">TP ${cm[1][1]}</div></div>
         <div class="cm-legend">rows = actual (safe / vulnerable), cols = predicted ·
         ${m.n_samples} samples · AUC ${v.roc_auc ?? "—"}</div>`;
    }
    const cat = await api("/api/cwe-catalog"); CWE_CAT = cat;
    $("cweCatalog").innerHTML = Object.entries(cat).map(([id, o]) =>
      `<div class="item"><b>${esc(id)}</b> — ${esc(o.category)}<p>${esc(o.advice)}</p></div>`).join("");
  } catch (e) { console.error(e); }
}

// ── init ────────────────────────────────────────────────────
(async function init() {
  await health();
  try { CWE_CAT = await api("/api/cwe-catalog"); } catch {}
  $("code").value = SAMPLES.python;
  setInterval(health, 15000);
})();
