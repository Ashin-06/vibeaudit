// vibeaudit studio. Everything from the scanned repository is untrusted text: it is only ever put into the
// page with textContent (the el() helper below); nothing is parsed as HTML.
"use strict";

const token = new URLSearchParams(location.hash.slice(1)).get("token") || sessionStorage.getItem("vibeaudit-token") || "";
if (token) {
  sessionStorage.setItem("vibeaudit-token", token);
  history.replaceState(null, "", location.pathname);  // keep the token out of the address bar and history
}
let data = null;
let view = "score";

function el(tag, attrs, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

async function api(path, method, body) {
  const headers = { "X-Studio-Token": token };
  if (body) headers["Content-Type"] = "application/json";
  const resp = await fetch(path, { method: method || "GET", headers, body: body ? JSON.stringify(body) : undefined });
  if (!resp.ok) throw new Error((await resp.json().catch(() => ({}))).error || resp.statusText);
  return resp.json();
}

function fail(err) {
  const box = document.getElementById("error");
  box.hidden = false;
  box.textContent = "Error: " + err.message + (token ? "" : " (open the link printed by `vibeaudit studio`)");
}

function wrap(table) { return el("div", { class: "table-wrap" }, table); }
function sev(s) { return el("span", { class: "badge sev-" + s }, s); }
function yesno(v, yes, no) { return el("span", { class: "badge " + (v ? "yes" : "no") }, v ? yes : no); }
function byFp(fp) { return data.findings.find((f) => f.fingerprint === fp); }

function render() {
  const root = document.getElementById("view");
  root.replaceChildren();
  document.querySelectorAll("nav button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.view === view)));
  ({ score: renderScore, routes: renderRoutes, flows: renderFlows, paths: renderPaths, findings: renderFindings })[view](root);
}

function renderScore(root) {
  root.append(el("div", { class: "cards" },
    el("div", { class: "card" }, "Score", el("b", {}, `${data.score}/100`), `Grade ${data.grade}`),
    data.domains.map((d) => el("div", { class: "card" }, d.domain, el("b", {}, d.score),
      el("div", { class: "bar", role: "img", "aria-label": `${d.domain} ${d.score} of 100` },
        el("span", {}))))));
  root.querySelectorAll(".bar span").forEach((bar, i) => { bar.style.width = data.domains[i].score + "%"; });
  for (const d of data.domains) {
    if (!d.categories.length) continue;
    root.append(el("h2", {}, `${d.domain}: ${d.score}/100`));
    for (const c of d.categories) {
      root.append(el("details", {},
        el("summary", {}, `${c.category}: -${c.points} points`),
        wrap(el("table", {}, el("tbody", {}, c.rules.map((r) => el("tr", {},
          el("td", {}, el("code", {}, r.rule_id)), el("td", {}, r.title), el("td", {}, `-${r.points}`),
          el("td", {}, r.findings.map((fp) => {
            const f = byFp(fp);
            return el("button", { type: "button", onclick: () => showFinding(fp) }, `${f.file}:${f.line}`);
          })))))))));
    }
  }
  if (data.notes.length) root.append(el("h3", {}, "Notes"), el("ul", {}, data.notes.map((n) => el("li", {}, n))));
}

function renderRoutes(root) {
  const flagged = data.routes.filter((r) => r.anomalies.length).length;
  root.append(el("h2", {}, `${data.routes.length} routes`),
    el("p", { class: "muted" }, `Authorization matrix: the guards visible in each route's code, each present, missing, unknown (a custom helper it cannot read) or conflicting; hover a cell for its evidence. ${flagged} routes have anomalies, such as a guard most routes of the same file have.`));
  // each control is present, missing, unknown (a custom helper the matrix cannot read) or conflicting
  const check = (r, k) => {
    const c = r.controls[k], v = c.state;
    const ev = c.evidence && typeof c.evidence === "object"
      ? `${c.evidence.expression || ""}${c.evidence.restricts === false ? " (does not restrict the query)" : ""}` : c.evidence;
    const title = [c.via, ev].filter(Boolean).join(": ");
    if (v === "n/a") return el("span", { class: "muted", title }, c.via === "public path" ? "public" : "n/a");
    if (v === "unknown" || v === "conflicting") return el("span", { class: "badge neutral", title }, v);
    return el("span", { title }, yesno(v === "present", v, v));
  };
  root.append(wrap(el("table", {}, el("thead", {}, el("tr", {}, ["Method", "Path", "Auth", "Rate limit", "Validation", "Owner check", "Writes", "AI", "Findings", "Location"].map((h) => el("th", {}, h)))),
    el("tbody", {}, data.routes.flatMap((r) => [el("tr", { class: "clickable" + (r.anomalies.length ? " anomaly" : ""), tabindex: "0",
      onclick: () => showCode(r.file, r.line), onkeydown: (e) => { if (e.key === "Enter") showCode(r.file, r.line); } },
      el("td", {}, r.methods.join("/")), el("td", {}, el("code", {}, r.path)),
      el("td", {}, check(r, "auth"), (r.authenticated && r.auth_evidence) ? el("span", { class: "muted" }, ` (${r.auth_evidence})`) : ""),
      el("td", {}, check(r, "rate_limit")), el("td", {}, check(r, "validation")), el("td", {}, check(r, "owner_check")),
      el("td", {}, r.writes_data ? el("span", { class: "badge neutral" }, "writes") : ""),
      el("td", {}, r.calls_llm ? el("span", { class: "badge neutral" }, "calls AI") : ""),
      el("td", {}, r.findings.length ? r.findings.map((fp) => sev(byFp(fp).severity)) : ""),
      el("td", {}, el("code", {}, `${r.file}:${r.line}`))),
    ...(r.anomalies.length ? [el("tr", { class: "anomaly-note" }, el("td", { colspan: "10" }, el("ul", {}, r.anomalies.map((a) => el("li", {}, a)))))] : [])])))));
}

function renderFlows(root) {
  const groups = {};
  for (const f of data.flows) (groups[`${f.source} -> ${f.sink}`] = groups[`${f.source} -> ${f.sink}`] || []).push(f);
  root.append(el("h2", {}, `${data.flows.length} data-flow findings`),
    el("p", { class: "muted" }, "Where request data or model output reaches a model prompt, a database, a shell, HTML or a request. Traces follow variables within a function or file."));
  for (const [key, flows] of Object.entries(groups).sort()) {
    root.append(el("h3", {}, `${key} (${flows.length})`));
    for (const f of flows) {
      root.append(el("details", {},
        el("summary", {}, sev(f.severity), `${f.rule_id} ${f.title} `, el("code", {}, `${f.file}:${f.line}`)),
        f.steps.length ? el("ol", { class: "flow" }, f.steps.map((s) => el("li", { class: s.role },
          el("code", {}, `${f.file}:${s.line}  ${s.code}`), s.note ? el("div", { class: "muted" }, s.note) : "")))
          : el("p", { class: "muted" }, "No source traced: the rule matched the line itself."),
        el("button", { type: "button", onclick: () => showFinding(f.fingerprint) }, "Details")));
    }
  }
}

function renderPaths(root) {
  const paths = data.attack_paths || [];
  const assoc = data.code_associations || [];
  root.append(el("h2", {}, `${paths.length} attack paths`),
    el("p", { class: "muted" }, "Entry points linked to findings only by data-flow evidence (taint flow, call argument or return, model output, shared state). A path is a candidate until vibeaudit verify confirms every finding step."));
  for (const p of paths) {
    root.append(el("details", {},
      el("summary", {}, `${p.rank}. `, sev(p.severity), " ", el("span", { class: "badge" }, p.label || "candidate attack path"), ` ${p.title} (score ${p.score})`),
      el("ol", { class: "flow" }, p.steps.map((s) => el("li", {},
        el("b", {}, s.stage), ` ${s.rule_id || ""} ${s.title} `, el("code", {}, `${s.file}:${s.line}`),
        s.verification && s.verification !== "static" ? el("span", { class: "badge" }, s.verification) : "",
        s.evidence ? el("div", { class: "muted" }, s.evidence) : "",
        s.fingerprint ? el("button", { type: "button", onclick: () => showFinding(s.fingerprint) }, "Details") : ""))),
      el("ul", {}, (p.edges || []).map((e) => el("li", { class: "muted" },
        `${e.evidence_type} (${e.confidence} confidence, ${e.verification}): ${e.why} `,
        el("code", {}, `${e.from_location.file}:${e.from_location.line} -> ${e.to_location.file}:${e.to_location.line}`))))));
  }
  if (assoc.length) {
    root.append(el("h3", {}, `${assoc.length} code associations`),
      el("p", { class: "muted" }, "Findings in the same handler with no data flow traced between them: not an attack path."));
    for (const a of assoc) {
      root.append(el("details", {},
        el("summary", {}, `${a.route} `, el("code", {}, `${a.file}:${a.line}`), ` (${a.findings.length} findings)`),
        el("ul", {}, a.findings.map((s) => el("li", {}, sev(s.severity), ` ${s.rule_id} ${s.title} `, el("code", {}, `${s.file}:${s.line}`),
          s.fingerprint ? el("button", { type: "button", onclick: () => showFinding(s.fingerprint) }, "Details") : "")))));
    }
  }
}

function renderFindings(root) {
  root.append(el("h2", {}, `${data.findings.length} findings`));
  root.append(wrap(el("table", {}, el("thead", {}, el("tr", {}, ["Severity", "Confidence", "Verification", "Rule", "Location", "Message"].map((h) => el("th", {}, h)))),
    el("tbody", {}, data.findings.map((f) => el("tr", { class: "clickable", tabindex: "0",
      onclick: () => showFinding(f.fingerprint), onkeydown: (e) => { if (e.key === "Enter") showFinding(f.fingerprint); } },
      el("td", {}, sev(f.severity), f.gating ? "" : el("span", { class: "badge neutral" }, "preview")),
      el("td", {}, f.confidence || "high"), el("td", {}, f.verification_status || "static"),
      el("td", {}, el("code", {}, f.rule_id)), el("td", {}, el("code", {}, `${f.file}:${f.line}`)), el("td", {}, f.message)))))));
  const triaged = data.triaged || [];
  if (triaged.length) {
    root.append(el("h2", {}, `${triaged.length} triaged`),
      el("p", { class: "muted" }, "Stored in .vibeaudit/feedback.json (commit it to share with your team). False positives and accepted risks are hidden from scans; an accepted risk shows again after its expiry date."),
      wrap(el("table", {}, el("thead", {}, el("tr", {}, ["Verdict", "Rule", "Location", "Note", ""].map((h) => el("th", {}, h)))),
        el("tbody", {}, triaged.map((t) => el("tr", {},
          el("td", {}, el("span", { class: "badge neutral" }, t.verdict), t.expires ? ` until ${t.expires}` : ""),
          el("td", {}, el("code", {}, t.rule || "")), el("td", {}, el("code", {}, `${t.file || ""}:${t.line || ""}`)),
          el("td", {}, t.note || ""),
          el("td", {}, el("button", { type: "button", onclick: () => triage(t.fingerprint, "reopen") }, "Reopen"))))))));
  }
}

async function triage(fp, verdict, note, expires) {
  try {
    data = await api("/api/triage", "POST", { fingerprint: fp, verdict, note: note || "", expires: expires || null });
    document.getElementById("detail").hidden = true;
    document.querySelector("main").classList.remove("with-detail");
    summarize();
    render();
  } catch (err) { fail(err); }
}

function triageForm(fp) {
  const note = el("input", { type: "text", id: "triage-note", maxlength: "500", placeholder: "Why (optional)" });
  const expires = el("input", { type: "date", id: "triage-expires" });
  return [el("h3", {}, "Triage"),
    el("p", {}, el("label", { for: "triage-note" }, "Note "), note),
    el("p", {}, el("label", { for: "triage-expires" }, "Accept until "), expires),
    el("p", { class: "triage-actions" },
      el("button", { type: "button", onclick: () => triage(fp, "false-positive", note.value) }, "Mark false positive"), " ",
      el("button", { type: "button", onclick: () => triage(fp, "accepted", note.value, expires.value) }, "Accept risk"), " ",
      el("button", { type: "button", onclick: () => triage(fp, "confirmed", note.value) }, "Confirm"))];
}

function codeBlock(lines) {
  return el("pre", {}, lines.map((c) => el("span", { class: "code-line" + (c.current ? " current" : "") },
    `${String(c.line).padStart(5)} | ${c.code}`)));
}

function openDetail(...children) {
  const box = document.getElementById("detail");
  box.replaceChildren(el("button", { type: "button", onclick: () => { box.hidden = true; document.querySelector("main").classList.remove("with-detail"); } }, "Close"), ...children.flat().filter((c) => c !== "" && c !== null && c !== undefined));
  box.hidden = false;
  document.querySelector("main").classList.add("with-detail");
  box.focus();
}

async function showFinding(fp) {
  try {
    const e = await api("/api/explain?fingerprint=" + encodeURIComponent(fp));
    openDetail(el("h2", {}, sev(e.severity), `${e.rule_id} ${e.title}`), el("p", {}, el("code", {}, `${e.file}:${e.line}`)),
      el("p", {}, e.message),
      el("p", { class: "muted" }, `Severity ${e.severity} \u00b7 Confidence ${e.confidence || "high"} \u00b7 Verification ${e.verification_status || "static"}`),
      el("h3", {}, "Why it matters"), el("p", {}, e.why), el("h3", {}, "How to fix it"), el("p", {}, e.fix),
      (e.checklist || []).length ? [el("h3", {}, "Verification checklist"), el("ul", {}, e.checklist.map((c) => el("li", {}, c)))] : "",
      e.code.length ? [el("h3", {}, "Code"), codeBlock(e.code)] : "",
      e.flow.length ? [el("h3", {}, "Data flow"), el("ol", { class: "flow" }, e.flow.map((s) => el("li", { class: s.role },
        el("code", {}, `${e.file}:${s.line}  ${s.code}`), s.note ? el("div", { class: "muted" }, s.note) : "")))] : "",
      triageForm(e.fingerprint),
      el("p", { class: "muted" }, `Fingerprint ${e.fingerprint}`));
  } catch (err) { fail(err); }
}

async function showCode(file, line) {
  try {
    const c = await api(`/api/code?file=${encodeURIComponent(file)}&line=${line}`);
    openDetail(el("h2", {}, el("code", {}, `${c.file}:${line}`)), codeBlock(c.lines));
  } catch (err) { fail(err); }
}

function summarize() {
  const c = data.counts;
  document.getElementById("summary").textContent =
    `${data.root}: ${data.files_scanned} files, score ${data.score}/100 (${data.grade}); ` +
    `${c.critical} critical, ${c.high} high, ${c.medium} medium, ${c.low} low (vibeaudit ${data.version})`;
}

async function load(method) {
  try {
    data = await api(method === "POST" ? "/api/rescan" : "/api/scan", method);
    document.getElementById("error").hidden = true;
    summarize();
    render();
  } catch (err) { fail(err); }
}

document.querySelectorAll("nav button").forEach((b) => b.addEventListener("click", () => { view = b.dataset.view; render(); }));
document.getElementById("rescan").addEventListener("click", () => load("POST"));
document.getElementById("detail").setAttribute("tabindex", "-1");

// Keyboard: 1-4 switch views, j/k or arrow keys move between rows, Enter opens, Escape closes the detail panel.
document.addEventListener("keydown", (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey || /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) return;
  const detail = document.getElementById("detail");
  if (e.key === "Escape" && !detail.hidden) {
    detail.hidden = true;
    document.querySelector("main").classList.remove("with-detail");
    return;
  }
  const views = ["score", "routes", "flows", "paths", "findings"];
  if (/^[1-5]$/.test(e.key)) { view = views[Number(e.key) - 1]; render(); return; }
  const down = e.key === "j" || e.key === "ArrowDown", up = e.key === "k" || e.key === "ArrowUp";
  if (!down && !up) return;
  const rows = [...document.querySelectorAll("#view tr.clickable")];
  if (!rows.length) return;
  const i = rows.indexOf(document.activeElement);
  rows[Math.max(0, Math.min(rows.length - 1, i < 0 ? 0 : i + (down ? 1 : -1)))].focus();
  e.preventDefault();
});
load("GET");
