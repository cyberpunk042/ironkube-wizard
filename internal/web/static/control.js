'use strict';

// Read-only control-plane dashboard card on the home screen.
// It queries only authenticated GET endpoints when requested and performs zero cluster mutations.
const CONTROL_ACTIONS = {
  control: () => run('Reading control-plane state…', loadControlPlane),
};

const CONTROL_ENDPOINTS = [
  ['lock', 'mutation-lock'],
  ['journal', 'mutation-journal'],
  ['revisions', 'revisions'],
  ['intentRevisions', 'intent-revisions'],
  ['evidence', 'evidence'],
  ['audit', 'audit-report'],
  ['reconcile', 'reconcile'],
  ['providers', 'providers'],
  ['compliance', 'compliance'],
  ['graph', 'graph'],
];

// Loads every read-only control-plane endpoint in parallel and records per-section outcomes on state.control.
async function loadControlPlane() {
  const results = await Promise.allSettled(CONTROL_ENDPOINTS.map(([, path]) => call(path, undefined, 'GET')));
  const data = {};
  CONTROL_ENDPOINTS.forEach(([key], i) => {
    const res = results[i];
    data[key] = res.status === 'fulfilled' ? { ok: true, value: res.value } : { ok: false, error: res.reason?.message || 'Unavailable' };
  });
  state.control = data;
}

// Renders a green status chip when ok is true, otherwise amber.
function controlChip(ok, good, bad) {
  return chip(ok ? 'green' : 'amber', ok ? good : bad);
}

// Truncates a SHA-256 hex digest to 12 characters for compact display.
function controlShort(d) {
  return d ? String(d).slice(0, 12) : 'none';
}

// Wraps one control-plane subsection with a heading.
function controlSection(title, body) {
  return `<div class="py-4"><h4 class="font-semibold text-slate-100 text-sm mb-2">${esc(title)}</h4>${body}</div>`;
}

// Renders the read-only mutation Lease and journal summary.
function controlLockView(lock, journal) {
  const parts = [];
  if (lock.ok) {
    const v = lock.value;
    parts.push(`<div class="flex flex-wrap items-center gap-2 text-sm">${chip(v.exists ? 'amber' : 'green', v.exists ? 'Lock held' : 'No active lock')}${v.holder ? `<span class="text-slate-300 font-mono text-xs break-all">holder=${esc(v.holder)}</span>` : ''}</div>`);
  } else {
    parts.push(`<p class="text-xs text-slate-400">Lock: ${esc(lock.error)}</p>`);
  }
  if (journal.ok) {
    const ops = journal.value?.operations || journal.value?.entries || [];
    parts.push(`<p class="text-xs text-slate-400 mt-1">Journal entries: ${esc(ops.length)}</p>`);
  } else {
    parts.push(`<p class="text-xs text-slate-400 mt-1">Journal: ${esc(journal.error)}</p>`);
  }
  return controlSection('Mutation lock & journal', parts.join(''));
}

// Renders three-way reconciliation status, plan risk, and graph-backed simulation summary.
function controlReconcileView(rec) {
  if (!rec.ok) return controlSection('Reconciliation & simulation', `<p class="text-xs text-slate-400">${esc(rec.error)}</p>`);
  const rep = rec.value?.report || {};
  const plan = rec.value?.plan || {};
  const sim = rec.value?.simulation;
  const conflicts = rec.value?.conflicts;
  const converged = rep.status === 'converged';
  const lines = [
    `<div class="flex flex-wrap items-center gap-2 text-sm">${controlChip(converged, 'Converged', rep.status || 'unknown')}${plan.overallRisk ? chip('grey', `risk: ${plan.overallRisk}`) : ''}${plan.decision ? chip('grey', plan.decision) : ''}</div>`,
    `<p class="text-xs text-slate-400 mt-1">${count((rep.items || []).length, 'policy')} checked, ${count((plan.steps || []).length, 'remediation step')} proposed.</p>`,
  ];
  if (conflicts && (conflicts.conflicts || []).length > 0) {
    lines.push(`<p class="text-xs text-amber-300 mt-1">Conflicts: ${esc(conflicts.high || 0)} high, ${esc(conflicts.medium || 0)} medium, ${esc(conflicts.info || 0)} info.</p>`);
  }
  if (sim) {
    lines.push(`<p class="text-xs text-slate-300 mt-1">Simulation: ${count(sim.totalWorkloads || 0, 'workload')} (${esc(sim.exposedWorkloads || 0)} exposed, ${esc(sim.vulnerableWorkloads || 0)} vulnerable, ${esc(sim.cloudIdentities || 0)} cloud roles, ${esc(sim.aiLethalWorkloads || 0)} AI trifecta).</p>`);
    if (sim.disclaimer) lines.push(`<p class="text-xs text-slate-400 mt-0.5">${esc(sim.disclaimer)}</p>`);
  }
  return controlSection('Reconciliation & simulation', lines.join(''));
}

// Renders standardized availability and assurance chips for each enforcement provider.
function controlProvidersView(provs) {
  if (!provs.ok) return controlSection('Providers', `<p class="text-xs text-slate-400">${esc(provs.error)}</p>`);
  const list = Array.isArray(provs.value) ? provs.value : [];
  if (!list.length) return controlSection('Providers', '<p class="text-xs text-slate-400">No providers reported.</p>');
  const items = list.map(p => `<li class="px-2 py-1 rounded-md border text-xs ${p.available ? CHIP.cyan : CHIP.grey}">${esc(p.name)}: ${p.available ? esc(p.level || 'available') : 'not installed'}</li>`).join('');
  return controlSection('Providers', `<ul class="flex flex-wrap gap-1.5">${items}</ul>`);
}

// Renders aggregate node and attack-path counts from the unified security graph.
function controlGraphView(graph) {
  if (!graph.ok) return controlSection('Security graph', `<p class="text-xs text-slate-400">${esc(graph.error)}</p>`);
  const s = graph.value?.summary || {};
  return controlSection('Security graph', `<p class="text-xs text-slate-300">${esc(s.workloads || 0)} workloads, ${esc(s.policies || 0)} policies, ${esc(s.identities || 0)} identities, ${esc(s.cloudRoles || 0)} cloud roles, ${esc(s.vulnerabilities || 0)} CVEs, ${esc(s.aiLethalTrifecta || 0)} AI trifecta, ${esc(s.attackPaths || 0)} attack paths.</p>`);
}

// Renders baseline compliance-supporting evidence counts with its non-certification disclaimer.
function controlComplianceView(comp) {
  if (!comp.ok) return controlSection('Compliance evidence', `<p class="text-xs text-slate-400">${esc(comp.error)}</p>`);
  const c = comp.value || {};
  const counts = c.counts || {};
  const body = `<p class="text-xs text-slate-300">${esc(c.pack || 'baseline')} (v${esc(c.version || '1')}): ${esc(counts['technically-verified'] || 0)} verified, ${esc(counts['partially-supported'] || 0)} partial, ${esc(counts['not-evaluated'] || 0)} not evaluated, ${esc(counts['administratively-dependent'] || 0)} admin.</p>${c.disclaimer ? `<p class="text-xs text-slate-400 mt-0.5">${esc(c.disclaimer)}</p>` : ''}`;
  return controlSection('Compliance evidence', body);
}

// Renders saved revisions, unified control revisions, evidence chain, and audit timeline counts.
function controlHistoryView(revs, intentRevs, ev, audit) {
  const rows = [];
  if (revs.ok) {
    rows.push(`<li class="text-xs text-slate-300">Saved setup revisions: ${esc((revs.value || []).length)}</li>`);
  } else {
    rows.push(`<li class="text-xs text-slate-400">Saved setup revisions: ${esc(revs.error)}</li>`);
  }
  if (intentRevs.ok) {
    const v = intentRevs.value || {};
    rows.push(`<li class="text-xs text-slate-300">Unified control revisions: ${esc(v.count || 0)} (${v.valid ? 'valid' : 'invalid'})</li>`);
  } else {
    rows.push(`<li class="text-xs text-slate-400">Unified control revisions: ${esc(intentRevs.error)}</li>`);
  }
  if (ev.ok) {
    const v = ev.value || {};
    rows.push(`<li class="text-xs text-slate-300">Evidence chain: ${v.valid ? 'valid' : 'invalid'}, ${esc(v.count || 0)} bundle(s), head <code class="font-mono text-cyan-200">${esc(controlShort(v.head))}</code></li>`);
  } else {
    rows.push(`<li class="text-xs text-slate-400">Evidence chain: ${esc(ev.error)}</li>`);
  }
  if (audit.ok) {
    const v = audit.value || {};
    rows.push(`<li class="text-xs text-slate-300">Audit timeline: ${esc((v.timeline || []).length)} event(s)${v.disclaimer ? ` — ${esc(v.disclaimer)}` : ''}</li>`);
  } else {
    rows.push(`<li class="text-xs text-slate-400">Audit timeline: ${esc(audit.error)}</li>`);
  }
  return controlSection('Revisions, evidence & audit', `<ul class="space-y-1">${rows.join('')}</ul>`);
}

// The read-only Control-Plane card on the home screen. It never queries automatically on load.
function controlCard() {
  const c = state.control;
  return `<div class="panel p-5 mt-5" id="control-plane"><div class="flex flex-wrap items-center justify-between gap-3"><div class="min-w-0 flex-1"><h3 class="font-bold text-lg">Control plane <span class="ml-1 align-middle">${chip('grey', 'Read-only')}</span></h3>
      <p class="text-sm text-slate-400 mt-1">${c ? 'Live read-only snapshot across mutation safety, reconciliation, simulation, providers, compliance, graph, revisions, and audit evidence.' : 'Inspect mutation lock, journal, reconciliation, simulation, providers, compliance evidence, security graph, revisions, and audit history. Read-only: changes nothing.'}</p></div>
      <button data-do="control" class="btn-soft">${c ? 'Refresh' : 'Inspect control plane'}</button></div>
    ${c ? `<div class="mt-4 divide-y divide-slate-800">${controlLockView(c.lock, c.journal)}${controlReconcileView(c.reconcile)}${controlProvidersView(c.providers)}${controlGraphView(c.graph)}${controlComplianceView(c.compliance)}${controlHistoryView(c.revisions, c.intentRevisions, c.evidence, c.audit)}</div>` : ''}</div>`;
}
