import { Hono } from "hono";
import { streamSSE } from "hono/streaming";
import type { RunsStore, RunSnapshot } from "../../db/runs-store.ts";
import type { WorkflowEngine } from "../../workflow/engine.ts";
import { WorkflowValidationError } from "../../workflow/registry.ts";

export interface WorkflowsUiRouteDeps {
  workflowEngine: WorkflowEngine;
  runsStore: RunsStore;
}

function renderWorkflowsPage(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>TaskPilot Workflows</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0e14;
      --surface: #121722;
      --surface-2: #182030;
      --surface-hover: #1c2538;
      --border: #242e42;
      --border-strong: #33425e;
      --text: #e6edf7;
      --muted: #8b9bb4;
      --blue: #4f8ff7;
      --blue-soft: rgba(79, 143, 247, 0.14);
      --green: #34d399;
      --green-soft: rgba(52, 211, 153, 0.14);
      --amber: #fbbf24;
      --amber-soft: rgba(251, 191, 36, 0.14);
      --red: #f87171;
      --red-soft: rgba(248, 113, 113, 0.14);
      --gray-soft: rgba(139, 155, 180, 0.14);
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--text);
      font-family: var(--sans);
      font-size: 14px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }
    a { color: var(--blue); text-decoration: none; }
    a:hover { text-decoration: underline; }
    .mono { font-family: var(--mono); }
    .muted { color: var(--muted); }

    .layout {
      display: grid;
      grid-template-columns: 260px minmax(0, 1fr);
      min-height: 100vh;
    }
    @media (max-width: 860px) {
      .layout { grid-template-columns: 1fr; }
      .sidebar { border-right: none !important; border-bottom: 1px solid var(--border); }
    }

    .sidebar {
      background: var(--surface);
      border-right: 1px solid var(--border);
      padding: 20px 14px;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      padding: 0 6px;
    }
    .brand-dot {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: var(--blue);
      box-shadow: 0 0 12px var(--blue);
    }
    .brand h1 {
      margin: 0;
      font-size: 17px;
      font-weight: 600;
      letter-spacing: -0.01em;
    }
    .sidebar-section-title {
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.06em;
      text-transform: uppercase;
      color: var(--muted);
      padding: 0 8px;
      margin-bottom: 6px;
    }
    .wf-list {
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .wf-item {
      width: 100%;
      text-align: left;
      background: transparent;
      border: 1px solid transparent;
      border-radius: 8px;
      padding: 9px 10px;
      color: var(--text);
      cursor: pointer;
      display: flex;
      flex-direction: column;
      gap: 2px;
      font-family: inherit;
    }
    .wf-item:hover { background: var(--surface-hover); }
    .wf-item.active {
      background: var(--surface-2);
      border-color: var(--border-strong);
    }
    .wf-item-name { font-weight: 600; font-size: 13.5px; }
    .wf-item-meta { font-size: 11.5px; color: var(--muted); font-family: var(--mono); }

    .sidebar-footer {
      margin-top: auto;
      padding-top: 12px;
      border-top: 1px solid var(--border);
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .ext-link {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 6px 10px;
      border-radius: 6px;
      font-size: 13px;
      color: var(--muted);
    }
    .ext-link:hover {
      background: var(--surface-hover);
      color: var(--text);
      text-decoration: none;
    }

    .main {
      padding: 24px 28px 64px;
      width: 100%;
      min-width: 0;
    }
    .main-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
      margin-bottom: 18px;
    }
    .main-header h2 {
      margin: 0;
      font-size: 20px;
      font-weight: 600;
    }

    .btn {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      border-radius: 8px;
      padding: 8px 14px;
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      border: 1px solid transparent;
      font-family: inherit;
    }
    .btn-primary {
      background: var(--blue);
      color: #fff;
    }
    .btn-primary:hover { filter: brightness(1.08); }
    .btn-primary:disabled { opacity: 0.55; cursor: not-allowed; }
    .btn-secondary {
      background: var(--surface-2);
      color: var(--text);
      border-color: var(--border-strong);
    }
    .btn-secondary:hover { background: var(--surface-hover); }
    .btn-danger {
      background: var(--red-soft);
      color: var(--red);
      border-color: rgba(248, 113, 113, 0.35);
      padding: 4px 10px;
      font-size: 12px;
    }
    .btn-danger:hover { background: rgba(248, 113, 113, 0.24); }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px 18px;
      margin-bottom: 18px;
    }
    .card-title {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 12px;
      font-size: 13px;
      font-weight: 600;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }

    /* Trigger form */
    .form-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 14px;
    }
    .field { display: flex; flex-direction: column; gap: 5px; }
    .field label { font-size: 12.5px; font-weight: 600; color: var(--text); }
    .field .hint { font-size: 11.5px; color: var(--muted); }
    .field input[type="text"],
    .field input[type="number"],
    .field select {
      background: var(--bg);
      color: var(--text);
      border: 1px solid var(--border-strong);
      border-radius: 7px;
      padding: 8px 10px;
      font-size: 13px;
      font-family: inherit;
    }
    .field input:focus, .field select:focus {
      outline: none;
      border-color: var(--blue);
    }
    .checkbox-row {
      display: flex;
      align-items: center;
      gap: 8px;
      padding-top: 6px;
    }
    details.advanced-box {
      margin-top: 14px;
      border-top: 1px solid var(--border);
      padding-top: 12px;
    }
    details.advanced-box summary {
      cursor: pointer;
      font-size: 12.5px;
      font-weight: 600;
      color: var(--muted);
      margin-bottom: 12px;
      user-select: none;
    }
    .form-actions {
      margin-top: 16px;
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .form-error {
      color: var(--red);
      font-size: 12.5px;
    }

    /* Dagu-style Steps DAG (serpentine flex rows, no horizontal scrollbar) */
    .steps-track {
      display: flex;
      flex-direction: column;
      width: 100%;
      max-width: 100%;
      padding: 4px 0 6px;
    }
    .steps-row {
      display: flex;
      align-items: stretch;
      justify-content: flex-start;
      width: 100%;
      max-width: 100%;
    }
    .steps-row.row-reverse {
      flex-direction: row-reverse;
    }
    .step-arrow {
      flex: 0 0 28px;
      width: 28px;
      display: flex;
      align-items: center;
      justify-content: center;
      color: #8ea6cc;
      font-size: 18px;
      font-weight: 700;
      user-select: none;
      transition: color 0.15s ease;
    }
    .step-arrow.st-completed, .steps-turn-arrow.st-completed { color: var(--green); }
    .step-arrow.st-running, .steps-turn-arrow.st-running { color: var(--blue); }
    .step-arrow.st-failed, .steps-turn-arrow.st-failed { color: var(--red); }
    .steps-turn {
      display: flex;
      width: 100%;
      height: 28px;
    }
    .steps-turn.turn-right {
      justify-content: flex-end;
    }
    .steps-turn.turn-left {
      justify-content: flex-start;
    }
    .steps-turn-arrow {
      flex: 0 0 calc((100% - (var(--cols, 4) - 1) * 28px) / var(--cols, 4));
      width: calc((100% - (var(--cols, 4) - 1) * 28px) / var(--cols, 4));
      display: flex;
      align-items: center;
      justify-content: center;
      color: #8ea6cc;
      font-size: 18px;
      font-weight: 700;
      user-select: none;
      transition: color 0.15s ease;
    }
    .step-node {
      flex: 0 0 calc((100% - (var(--cols, 4) - 1) * 28px) / var(--cols, 4));
      max-width: calc((100% - (var(--cols, 4) - 1) * 28px) / var(--cols, 4));
      min-width: 0;
      overflow: hidden;
      background: var(--surface-2);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 14px;
      cursor: pointer;
      display: flex;
      flex-direction: column;
      gap: 6px;
      transition: border-color 0.15s ease, background 0.15s ease, transform 0.15s ease;
    }
    .step-node:hover {
      border-color: var(--border-strong);
      background: var(--surface-hover);
      transform: translateY(-1px);
    }
    .step-node.selected { border-color: var(--blue); box-shadow: 0 0 0 1px var(--blue); }
    .step-node.st-running { border-color: var(--blue); box-shadow: 0 0 0 1px rgba(79, 143, 247, 0.3); }
    .step-node.st-completed { border-color: rgba(52, 211, 153, 0.45); }
    .step-node.st-failed { border-color: rgba(248, 113, 113, 0.55); }
    .step-node-top {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 8px;
      min-width: 0;
    }
    .step-node-top .badge {
      flex-shrink: 0;
    }
    .step-node-name {
      font-size: 13.5px;
      font-weight: 600;
      line-height: 1.3;
      min-width: 0;
      overflow-wrap: anywhere;
    }
    .step-node-desc {
      font-size: 12px;
      color: var(--muted);
      line-height: 1.4;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      min-width: 0;
    }
    .step-node-foot {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      font-size: 11.5px;
      color: var(--muted);
      margin-top: auto;
      padding-top: 4px;
      min-width: 0;
    }
    .step-node-idx {
      font-family: var(--mono);
      font-size: 11px;
      opacity: 0.8;
      white-space: nowrap;
    }
    .step-node-dur {
      flex-shrink: 0;
      white-space: nowrap;
    }

    .step-inspector {
      margin-top: 12px;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px 14px;
    }
    .step-inspector pre {
      margin: 8px 0 0 0;
      font-family: var(--mono);
      font-size: 12px;
      white-space: pre-wrap;
      word-break: break-word;
      max-height: 260px;
      overflow: auto;
      color: var(--text);
    }

    /* Badges */
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      text-transform: capitalize;
      white-space: nowrap;
    }
    .b-queued { background: var(--amber-soft); color: var(--amber); }
    .b-pending { background: var(--gray-soft); color: var(--muted); }
    .b-running { background: var(--blue-soft); color: var(--blue); }
    .b-completed { background: var(--green-soft); color: var(--green); }
    .b-partial_failed { background: var(--amber-soft); color: var(--amber); }
    .b-failed { background: var(--red-soft); color: var(--red); }
    .b-skipped { background: var(--gray-soft); color: var(--muted); }
    .b-cancelled { background: var(--gray-soft); color: var(--muted); }

    /* History table */
    table {
      width: 100%;
      border-collapse: collapse;
    }
    th, td {
      text-align: left;
      padding: 9px 10px;
      border-bottom: 1px solid var(--border);
      font-size: 13px;
    }
    th {
      font-size: 11.5px;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }
    tr.exec-row { cursor: pointer; }
    tr.exec-row:hover { background: var(--surface-hover); }
    tr.exec-row.selected { background: var(--surface-2); }
    .hidden { display: none !important; }
  </style>
</head>
<body>
  <div class="layout">
    <aside class="sidebar">
      <div class="brand">
        <span class="brand-dot"></span>
        <h1>Workflows</h1>
      </div>
      <div>
        <div class="sidebar-section-title">Definitions</div>
        <div id="wf-list" class="wf-list"></div>
      </div>
      <div class="sidebar-footer">
        <a class="ext-link" href="/runs"><span>Runs Dashboard</span><span>↗</span></a>
        <a class="ext-link" href="/uploads"><span>Uploaded Reports</span><span>↗</span></a>
      </div>
    </aside>

    <main class="main">
      <div class="main-header">
        <h2 id="wf-title">Loading...</h2>
        <div style="display:flex;gap:8px;align-items:center">
          <button id="toggle-trigger-btn" type="button" class="btn btn-primary">Run Workflow</button>
        </div>
      </div>

      <section id="trigger-card" class="card hidden">
        <div class="card-title">
          <span>Trigger Execution</span>
          <button id="close-trigger-btn" type="button" class="btn btn-secondary" style="padding:3px 9px;font-size:12px">Close</button>
        </div>
        <form id="trigger-form">
          <div id="primary-params" class="form-grid"></div>
          <details id="advanced-box" class="advanced-box hidden">
            <summary>Advanced Options</summary>
            <div id="advanced-params" class="form-grid"></div>
          </details>
          <div class="form-actions">
            <button id="submit-trigger-btn" type="submit" class="btn btn-primary">Start Run</button>
            <span id="trigger-error" class="form-error"></span>
          </div>
        </form>
      </section>

      <section class="card">
        <div class="card-title">
          <span id="steps-heading">Steps Pipeline</span>
          <div id="active-run-meta" style="display:flex;align-items:center;gap:10px;text-transform:none;letter-spacing:0"></div>
        </div>
        <div id="steps-track" class="steps-track"></div>
        <div id="step-inspector" class="step-inspector hidden"></div>
      </section>

      <section class="card">
        <div class="card-title">
          <span>Recent Executions</span>
          <button id="refresh-btn" type="button" class="btn btn-secondary" style="padding:3px 9px;font-size:12px">Refresh</button>
        </div>
        <div style="overflow-x:auto">
          <table>
            <thead>
              <tr>
                <th>Run ID</th>
                <th>Status</th>
                <th>Current Step</th>
                <th>Trigger</th>
                <th>Duration</th>
                <th>Started</th>
                <th style="text-align:right">Actions</th>
              </tr>
            </thead>
            <tbody id="exec-tbody"></tbody>
          </table>
        </div>
      </section>
    </main>
  </div>

  <script>
  (() => {
    const $ = (id) => document.getElementById(id);
    const qs = new URLSearchParams(window.location.search);

    let workflows = [];
    let allRuns = [];
    let uploadedFiles = [];
    let selectedWorkflowId = qs.get("workflow") || "";
    let selectedRunId = qs.get("run") || "";
    let selectedStepId = "";
    let activeSnapshot = null;
    let sseSource = null;
    let sseRunId = "";
    let snapshotFetchSeq = 0;

    function isRunActive(status) {
      return status === "running" || status === "queued";
    }

    function esc(s) {
      return String(s ?? "")
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;");
    }

    function fmtMs(ms) {
      if (ms === null || ms === undefined) return "-";
      if (ms < 1000) return ms + "ms";
      const s = ms / 1000;
      if (s < 60) return s.toFixed(1) + "s";
      return Math.floor(s / 60) + "m " + Math.round(s % 60) + "s";
    }

    function fmtDuration(start, end) {
      if (!start) return "-";
      const a = Date.parse(start);
      const b = end ? Date.parse(end) : Date.now();
      if (Number.isNaN(a) || Number.isNaN(b) || b < a) return "-";
      return fmtMs(b - a);
    }

    function fmtTime(iso) {
      if (!iso) return "-";
      return iso.replace("T", " ").slice(0, 19);
    }

    function getWorkflow() {
      return workflows.find((w) => w.id === selectedWorkflowId) || workflows[0] || null;
    }

    async function loadUploads() {
      try {
        const res = await fetch("/uploads/files");
        if (res.ok) {
          const data = await res.json();
          uploadedFiles = Array.isArray(data.files) ? data.files : [];
        }
      } catch {
        uploadedFiles = [];
      }
    }

    async function loadData(preserveSelection = true, options = {}) {
      const reconnect = options.reconnect !== false;
      const forceSnapshot = Boolean(options.forceSnapshot);
      const res = await fetch("/workflows/api/list");
      if (!res.ok) return;
      const data = await res.json();
      workflows = data.workflows || [];
      allRuns = data.runs || [];
      if (!selectedWorkflowId || !workflows.some((w) => w.id === selectedWorkflowId)) {
        selectedWorkflowId = workflows[0]?.id || "";
      }
      renderSidebar();
      renderHeader();

      const wfRuns = allRuns.filter((r) => r.workflowId === selectedWorkflowId);
      if (!preserveSelection || !selectedRunId || !wfRuns.some((r) => r.runId === selectedRunId)) {
        selectedRunId = wfRuns[0]?.runId || "";
      }
      renderExecutions(allRuns);

      if (reconnect) {
        const selectedRun = wfRuns.find((r) => r.runId === selectedRunId) || null;
        syncSelectedRun(selectedRun, { forceSnapshot });
      }
    }

    function renderSidebar() {
      const container = $("wf-list");
      container.innerHTML = workflows.map((w) => {
        const active = w.id === selectedWorkflowId ? " active" : "";
        return '<button type="button" class="wf-item' + active + '" data-wf="' + esc(w.id) + '">' +
          '<span class="wf-item-name">' + esc(w.name) + '</span>' +
          '<span class="wf-item-meta">' + esc(w.id) + ' · ' + w.steps.length + ' steps</span>' +
        '</button>';
      }).join("");
      container.querySelectorAll(".wf-item").forEach((btn) => {
        btn.addEventListener("click", () => {
          selectedWorkflowId = btn.dataset.wf;
          selectedRunId = "";
          selectedStepId = "";
          renderTriggerForm();
          loadData(false);
        });
      });
    }

    function renderHeader() {
      const wf = getWorkflow();
      if (!wf) {
        $("wf-title").textContent = "No workflows registered";
        return;
      }
      $("wf-title").textContent = wf.name;
    }

    function renderField(p) {
      const prefill = qs.get(p.name);
      const val = prefill !== null ? prefill : (p.default ?? "");
      const label = esc(p.label || p.name) + (p.required ? ' <span style="color:var(--red)">*</span>' : "");
      const hint = p.description ? '<span class="hint">' + esc(p.description) + '</span>' : "";

      if (p.type === "boolean") {
        const checked = val === true || val === "true" ? " checked" : "";
        return '<div class="field"><label class="checkbox-row"><input type="checkbox" name="' + esc(p.name) + '"' + checked + ' /><span>' + label + '</span></label>' + hint + '</div>';
      }
      if (p.type === "enum") {
        const opts = (p.options || []).map((o) =>
          '<option value="' + esc(o) + '"' + (String(val) === String(o) ? " selected" : "") + '>' + esc(o) + '</option>'
        ).join("");
        return '<div class="field"><label>' + label + '</label><select name="' + esc(p.name) + '">' + opts + '</select>' + hint + '</div>';
      }
      if (p.type === "upload-file") {
        if (uploadedFiles.length > 0) {
          const opts = ['<option value="">-- Select uploaded report --</option>'].concat(
            uploadedFiles.map((f) =>
              '<option value="' + esc(f.name) + '"' + (String(val) === String(f.name) ? " selected" : "") + '>' + esc(f.name) + '</option>'
            )
          ).join("");
          return '<div class="field"><label>' + label + '</label><select name="' + esc(p.name) + '"' + (p.required ? " required" : "") + '>' + opts + '</select>' + hint + '</div>';
        }
        return '<div class="field"><label>' + label + '</label><input type="text" name="' + esc(p.name) + '" value="' + esc(val) + '" placeholder="Upload a file in /uploads first"' + (p.required ? " required" : "") + ' />' + hint + '</div>';
      }
      const inputType = (p.type === "integer" || p.type === "number") ? "number" : "text";
      const minAttr = p.min !== undefined ? ' min="' + p.min + '"' : "";
      const maxAttr = p.max !== undefined ? ' max="' + p.max + '"' : "";
      return '<div class="field"><label>' + label + '</label><input type="' + inputType + '" name="' + esc(p.name) + '" value="' + esc(val) + '" placeholder="' + esc(p.placeholder || "") + '"' + minAttr + maxAttr + (p.required ? " required" : "") + ' />' + hint + '</div>';
    }

    function renderTriggerForm() {
      const wf = getWorkflow();
      if (!wf) return;
      const primary = wf.params.filter((p) => !p.advanced);
      const advanced = wf.params.filter((p) => p.advanced);
      $("primary-params").innerHTML = primary.map(renderField).join("");
      if (advanced.length > 0) {
        $("advanced-box").classList.remove("hidden");
        $("advanced-params").innerHTML = advanced.map(renderField).join("");
      } else {
        $("advanced-box").classList.add("hidden");
      }
      $("trigger-error").textContent = "";
    }

    function renderSteps() {
      const wf = getWorkflow();
      if (!wf) return;
      const snap = activeSnapshot;
      const stepById = new Map((snap?.steps || []).map((s) => [s.stepId, s]));

      if (snap) {
        $("steps-heading").textContent = "Steps · " + snap.run.runId;
        const canStop = snap.run.status === "running" || snap.run.status === "queued";
        $("active-run-meta").innerHTML =
          '<span class="badge b-' + esc(snap.run.status) + '">' + esc(snap.run.status) + '</span>' +
          '<span class="mono muted">' + esc(fmtDuration(snap.run.startedAt || snap.run.queuedAt, snap.run.finishedAt)) + '</span>' +
          (canStop ? '<button type="button" class="btn btn-danger" id="stop-active-btn">Stop</button>' : '') +
          '<a href="/runs/' + encodeURIComponent(snap.run.runId) + '" style="font-size:12px">Open in Runs ↗</a>';
        const stopBtn = $("stop-active-btn");
        if (stopBtn) {
          stopBtn.addEventListener("click", () => cancelRun(snap.run.runId));
        }
      } else {
        $("steps-heading").textContent = "Steps Pipeline (Definition)";
        $("active-run-meta").innerHTML = '<span class="muted" style="font-size:12px">No execution selected</span>';
      }

      const track = $("steps-track");
      const trackWidth = track.clientWidth || 960;
      const minCardWidth = 220;
      const arrowWidth = 28;
      const cols = Math.max(
        1,
        Math.min(
          wf.steps.length || 1,
          Math.floor((trackWidth + arrowWidth) / (minCardWidth + arrowWidth)),
        ),
      );
      track.style.setProperty("--cols", String(cols));
      track.dataset.cols = String(cols);

      const rows = [];
      for (let i = 0; i < wf.steps.length; i += cols) {
        rows.push(
          wf.steps.slice(i, i + cols).map((spec, offset) => ({
            spec,
            stepIndex: i + offset + 1,
          })),
        );
      }

      const statusOf = (spec) => {
        const live = stepById.get(spec.id);
        return live ? live.status : "pending";
      };

      const parts = [];
      rows.forEach((rowSteps, rowIdx) => {
        const isReverse = rowIdx % 2 === 1;
        if (rowIdx > 0) {
          const prevRow = rows[rowIdx - 1];
          const prevLastStatus = statusOf(prevRow[prevRow.length - 1].spec);
          const turnSide = isReverse ? "turn-right" : "turn-left";
          parts.push(
            '<div class="steps-turn ' + turnSide + '"><div class="steps-turn-arrow st-' + esc(prevLastStatus) + '">↓</div></div>',
          );
        }
        parts.push('<div class="steps-row' + (isReverse ? " row-reverse" : "") + '">');
        rowSteps.forEach(({ spec, stepIndex }, colIdx) => {
          if (colIdx > 0) {
            const prevStatus = statusOf(rowSteps[colIdx - 1].spec);
            parts.push('<div class="step-arrow st-' + esc(prevStatus) + '">' + (isReverse ? "←" : "→") + '</div>');
          }
          const live = stepById.get(spec.id);
          const st = live ? live.status : "pending";
          const sel = selectedStepId === spec.id ? " selected" : "";
          const desc = (spec.description || "").trim();
          const showDesc = desc && !/^(GET|POST|PUT|PATCH|DELETE)\\s+\\//i.test(desc);
          parts.push(
            '<div class="step-node st-' + esc(st) + sel + '" data-step="' + esc(spec.id) + '">' +
              '<div class="step-node-top">' +
                '<span class="step-node-name" title="' + esc(spec.name) + '">' + esc(spec.name) + '</span>' +
                '<span class="badge b-' + esc(st) + '">' + esc(st) + '</span>' +
              '</div>' +
              (showDesc ? '<div class="step-node-desc" title="' + esc(desc) + '">' + esc(desc) + '</div>' : '') +
              '<div class="step-node-foot">' +
                '<span class="step-node-idx">Step ' + stepIndex + '</span>' +
                '<span class="mono step-node-dur">' + esc(live ? fmtMs(live.durationMs) : "-") + '</span>' +
              '</div>' +
            '</div>'
          );
        });
        parts.push('</div>');
      });
      track.innerHTML = parts.join("");

      track.querySelectorAll(".step-node").forEach((node) => {
        node.addEventListener("click", () => {
          const id = node.dataset.step;
          selectedStepId = selectedStepId === id ? "" : id;
          renderSteps();
        });
      });

      const inspector = $("step-inspector");
      if (selectedStepId && snap) {
        const live = stepById.get(selectedStepId);
        if (live) {
          inspector.classList.remove("hidden");
          const payload = {
            stepId: live.stepId,
            status: live.status,
            durationMs: live.durationMs,
            error: live.error,
            output: live.output,
          };
          inspector.innerHTML =
            '<div style="display:flex;justify-content:space-between;align-items:center">' +
              '<strong class="mono">' + esc(live.name) + ' (' + esc(live.stepId) + ')</strong>' +
              '<span class="badge b-' + esc(live.status) + '">' + esc(live.status) + '</span>' +
            '</div>' +
            '<pre>' + esc(JSON.stringify(payload, null, 2)) + '</pre>';
        } else {
          inspector.classList.add("hidden");
        }
      } else {
        inspector.classList.add("hidden");
      }
    }

    function renderExecutions(allRuns) {
      const rows = allRuns.filter((r) => r.workflowId === selectedWorkflowId);
      const tbody = $("exec-tbody");
      if (rows.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="muted" style="text-align:center;padding:24px">No executions yet. Click "Run Workflow" to start one.</td></tr>';
        return;
      }
      tbody.innerHTML = rows.map((r) => {
        const sel = r.runId === selectedRunId ? " selected" : "";
        const canStop = r.status === "running" || r.status === "queued";
        return '<tr class="exec-row' + sel + '" data-run="' + esc(r.runId) + '">' +
          '<td class="mono">' + esc(r.runId) + '</td>' +
          '<td><span class="badge b-' + esc(r.status) + '">' + esc(r.status) + '</span></td>' +
          '<td class="mono muted">' + esc(r.currentStep || "-") + '</td>' +
          '<td class="mono muted">' + esc(r.triggerSource || "-") + '</td>' +
          '<td class="mono muted">' + esc(fmtDuration(r.startedAt || r.queuedAt, r.finishedAt)) + '</td>' +
          '<td class="mono muted">' + esc(fmtTime(r.startedAt || r.queuedAt)) + '</td>' +
          '<td style="text-align:right;white-space:nowrap">' +
            (canStop ? '<button type="button" class="btn btn-danger" data-stop="' + esc(r.runId) + '">Stop</button> ' : '') +
            '<a href="/runs/' + encodeURIComponent(r.runId) + '" onclick="event.stopPropagation()">Runs ↗</a>' +
          '</td>' +
        '</tr>';
      }).join("");

      tbody.querySelectorAll("tr.exec-row").forEach((tr) => {
        tr.addEventListener("click", (ev) => {
          if (ev.target && ev.target.closest("a, button")) return;
          selectedRunId = tr.dataset.run;
          selectedStepId = "";
          const run = allRuns.find((r) => r.runId === selectedRunId) || null;
          syncSelectedRun(run, { forceSnapshot: true });
          tbody.querySelectorAll("tr.exec-row").forEach((row) =>
            row.classList.toggle("selected", row.dataset.run === selectedRunId)
          );
        });
      });

      tbody.querySelectorAll("[data-stop]").forEach((btn) => {
        btn.addEventListener("click", (ev) => {
          ev.stopPropagation();
          cancelRun(btn.dataset.stop);
        });
      });
    }

    function closeStream() {
      if (sseSource) {
        sseSource.close();
        sseSource = null;
      }
      sseRunId = "";
    }

    async function fetchRunSnapshot(runId) {
      const seq = ++snapshotFetchSeq;
      try {
        const res = await fetch("/workflows/api/runs/" + encodeURIComponent(runId));
        if (seq !== snapshotFetchSeq || selectedRunId !== runId) return;
        if (!res.ok) {
          activeSnapshot = null;
          renderSteps();
          return;
        }
        const data = await res.json();
        if (seq !== snapshotFetchSeq || selectedRunId !== runId) return;
        activeSnapshot = data;
        renderSteps();
      } catch {
        // Ignore transient fetch errors
      }
    }

    function syncSelectedRun(run, options = {}) {
      const forceSnapshot = Boolean(options.forceSnapshot);
      if (!selectedRunId) {
        closeStream();
        activeSnapshot = null;
        renderSteps();
        return;
      }
      if (run && !isRunActive(run.status)) {
        closeStream();
        if (
          forceSnapshot ||
          !activeSnapshot ||
          activeSnapshot.run?.runId !== selectedRunId ||
          activeSnapshot.run?.updatedAt !== run.updatedAt
        ) {
          void fetchRunSnapshot(selectedRunId);
        }
        return;
      }
      if (!forceSnapshot && sseSource && sseRunId === selectedRunId && sseSource.readyState !== 2) {
        return;
      }
      connectRunStream(selectedRunId);
    }

    function connectRunStream(runId) {
      closeStream();
      sseRunId = runId;
      const source = new EventSource("/workflows/runs/" + encodeURIComponent(runId) + "/stream");
      sseSource = source;
      source.addEventListener("snapshot", (ev) => {
        if (sseSource !== source) return;
        try {
          activeSnapshot = JSON.parse(ev.data);
          renderSteps();
        } catch {}
      });
      source.addEventListener("done", () => {
        if (sseSource !== source) return;
        closeStream();
        void loadData(true, { reconnect: false });
      });
      source.addEventListener("not_found", () => {
        if (sseSource !== source) return;
        closeStream();
        activeSnapshot = null;
        renderSteps();
      });
    }

    window.addEventListener("beforeunload", closeStream);

    async function cancelRun(runId) {
      await fetch("/workflows/api/runs/" + encodeURIComponent(runId) + "/cancel", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ reason: "Stopped from Workflows UI" }),
      });
      loadData(true);
    }

    $("toggle-trigger-btn").addEventListener("click", async () => {
      await loadUploads();
      renderTriggerForm();
      $("trigger-card").classList.toggle("hidden");
    });

    $("close-trigger-btn").addEventListener("click", () => {
      $("trigger-card").classList.add("hidden");
    });

    $("refresh-btn").addEventListener("click", () => loadData(true, { forceSnapshot: true }));

    if (typeof ResizeObserver !== "undefined") {
      const stepsTrackEl = $("steps-track");
      if (stepsTrackEl) {
        new ResizeObserver(() => {
          const wf = getWorkflow();
          if (!wf) return;
          const width = stepsTrackEl.clientWidth || 960;
          const nextCols = Math.max(
            1,
            Math.min(wf.steps.length || 1, Math.floor((width + 28) / (220 + 28))),
          );
          if (String(nextCols) !== stepsTrackEl.dataset.cols) {
            renderSteps();
          }
        }).observe(stepsTrackEl);
      }
    }

    $("trigger-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const wf = getWorkflow();
      if (!wf) return;
      const formEl = ev.target;
      const params = {};
      for (const p of wf.params) {
        const el = formEl.elements.namedItem(p.name);
        if (!el) continue;
        if (p.type === "boolean") {
          params[p.name] = Boolean(el.checked);
        } else if (p.type === "integer" || p.type === "number") {
          if (el.value !== "") params[p.name] = Number(el.value);
        } else {
          params[p.name] = el.value;
        }
      }

      $("submit-trigger-btn").disabled = true;
      $("trigger-error").textContent = "";
      try {
        const res = await fetch("/workflows/api/" + encodeURIComponent(wf.id) + "/trigger", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ params }),
        });
        const data = await res.json();
        if (!res.ok || !data.ok) {
          $("trigger-error").textContent = data.error || ("Failed with HTTP " + res.status);
          return;
        }
        $("trigger-card").classList.add("hidden");
        selectedRunId = data.runId;
        selectedStepId = "";
        await loadData(true);
      } catch (err) {
        $("trigger-error").textContent = err instanceof Error ? err.message : String(err);
      } finally {
        $("submit-trigger-btn").disabled = false;
      }
    });

    (async () => {
      await loadUploads();
      await loadData(true);
      renderTriggerForm();
      if (qs.get("report_path")) {
        $("trigger-card").classList.remove("hidden");
      }
    })();
  })();
  </script>
</body>
</html>`;
}

/**
 * Standalone Dagu-style Workflows UI & local control routes mounted at `/workflows`.
 * Business-agnostic: reads only `WorkflowEngine` and generic `RunsStore`.
 */
export function createWorkflowsUiRoute(deps: WorkflowsUiRouteDeps): Hono {
  const route = new Hono();
  const { workflowEngine, runsStore } = deps;

  route.get("/", (c) => c.html(renderWorkflowsPage()));

  route.get("/api/list", (c) => {
    return c.json({
      ok: true,
      workflows: workflowEngine.listWorkflows(),
      runs: runsStore.listRuns(50),
      queueDepth: workflowEngine.getQueueDepth(),
      activeCount: workflowEngine.getActiveCount(),
    });
  });

  route.get("/api/runs/:runId", (c) => {
    const runId = c.req.param("runId").trim();
    const snapshot = runsStore.getRunSnapshot(runId);
    if (!snapshot) {
      return c.json({ ok: false, error: `Run '${runId}' not found.` }, 404);
    }
    return c.json({
      ok: true,
      ...snapshot,
    });
  });

  route.post("/api/:id/trigger", async (c) => {
    const id = c.req.param("id").trim();
    let body: Record<string, unknown> = {};
    try {
      const raw = await c.req.text();
      if (raw.trim()) {
        body = JSON.parse(raw) as Record<string, unknown>;
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return c.json({ ok: false, error: `Invalid JSON body: ${msg}` }, 400);
    }

    const params =
      body.params && typeof body.params === "object" && !Array.isArray(body.params)
        ? (body.params as Record<string, unknown>)
        : body;

    try {
      const result = workflowEngine.trigger({
        workflowId: id,
        params,
        triggerSource: "ui",
      });
      return c.json(
        {
          ok: true,
          runId: result.run.runId,
          workflowId: result.run.workflowId,
          status: result.run.status,
          queuePosition: result.queuePosition,
        },
        202,
      );
    } catch (err) {
      if (err instanceof WorkflowValidationError) {
        const status = err.message.includes("not found") ? 404 : 400;
        return c.json({ ok: false, error: err.message }, status);
      }
      throw err;
    }
  });

  route.post("/api/runs/:runId/cancel", async (c) => {
    const runId = c.req.param("runId").trim();
    let reason = "Stopped from Workflows UI";
    try {
      const raw = await c.req.text();
      if (raw.trim()) {
        const parsed = JSON.parse(raw) as Record<string, unknown>;
        if (typeof parsed.reason === "string" && parsed.reason.trim()) {
          reason = parsed.reason.trim();
        }
      }
    } catch {
      // Ignore optional body parse errors
    }

    const cancelled = runsStore.cancelRun(runId, { reason });
    const snapshot = runsStore.getRunSnapshot(runId);
    if (!snapshot && !cancelled) {
      return c.json({ ok: false, error: `Run '${runId}' not found.` }, 404);
    }

    return c.json({
      ok: true,
      runId,
      cancelled,
      status: snapshot?.run.status ?? "cancelled",
    });
  });

  route.get("/runs/:runId/stream", (c) => {
    const runId = c.req.param("runId").trim();
    c.header("X-Accel-Buffering", "no");
    c.header("Cache-Control", "no-cache, no-transform");

    return streamSSE(c, async (stream) => {
      let closed = false;
      let finishStream!: () => void;
      const donePromise = new Promise<void>((resolve) => {
        finishStream = resolve;
      });

      let writeQueue: Promise<void> = Promise.resolve();
      const enqueue = (fn: () => Promise<void>) => {
        writeQueue = writeQueue
          .then(async () => {
            if (closed) return;
            await fn();
          })
          .catch(() => {
            closed = true;
            finishStream();
          });
      };

      const sendSnapshot = (snapshot: RunSnapshot) => {
        enqueue(async () => {
          await stream.writeSSE({
            event: "snapshot",
            data: JSON.stringify(snapshot),
          });
          if (snapshot.run.status !== "running" && snapshot.run.status !== "queued") {
            await stream.writeSSE({
              event: "done",
              data: JSON.stringify({ status: snapshot.run.status }),
            });
            closed = true;
            finishStream();
          }
        });
      };

      const unsubscribe = runsStore.subscribe(runId, (snap) => {
        sendSnapshot(snap);
      });

      const initial = runsStore.getRunSnapshot(runId);
      if (initial) {
        sendSnapshot(initial);
      } else {
        enqueue(async () => {
          await stream.writeSSE({
            event: "not_found",
            data: JSON.stringify({ runId }),
          });
          closed = true;
          finishStream();
        });
      }

      await writeQueue;
      if (closed) {
        unsubscribe();
        return;
      }

      const heartbeat = setInterval(() => {
        if (!closed) {
          enqueue(async () => {
            await stream.writeSSE({ event: "ping", data: "" });
          });
        }
      }, 25_000);

      stream.onAbort(() => {
        closed = true;
        clearInterval(heartbeat);
        unsubscribe();
        finishStream();
      });

      await donePromise;
      clearInterval(heartbeat);
      unsubscribe();
    });
  });

  return route;
}
