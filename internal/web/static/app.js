'use strict';

// The whole page, without a framework. It works like this:
//
//   state ──► render() ──► the page
//     ▲                      │
//     └──── ACTIONS ◄── a click
//
// - `state` holds everything that the page shows. Change it, and call render(): that writes the page anew.
// - Each step has one function in VIEWS. It returns HTML, and changes nothing. LOAD says what a step fetches.
// - A button names its action with data-do. One listener at the end of this file finds it in ACTIONS.
// - Whatever asks the server goes through run(). It shows what's happening, and the error if it fails.
//
// Names from a cluster can hold anything, also HTML that an attacker wrote. So every text goes through esc().
// The server also forbids scripts inside the page, in case we ever forget one.
//
// The other files each hold one part: ask.js, rights.js, links.js, learn.js and fleet.js. They share all names.


const STEPS = [
  ['Connect', 'What you have'], ['Check', 'What you need'], ['Choose', 'How strict to be'], ['Preview', 'What would change'],
  ['Apply', 'Turn it on'], ['Prove it', 'Test attacks'], ['Finish', 'Your report'],
];
const NEXT = ['Check my cluster', 'Choose settings', 'Preview the effect', 'Continue to apply', 'Prove it works', 'See the report', 'Change settings'];

const state = {
  step: 0, reached: 1, // 0 is the home screen
  diamond: null, facet: null, holes: null, asks: false, // holes: the page with every app's known vulnerabilities
  busy: '', error: '',
  overview: null, checks: null, plan: null, proof: null, runtimeProof: null, networkProof: null,
  choices: { profile: 'Production', strictness: 'Progressive', runtime: 'Off', network: 'Off', mesh: 'Off', auditNamespaces: [], images: 'Off', signedPlaces: [], signKey: '', signGitHub: '', signCert: '', signFrom: '', proofs: [], exploited: 'Off', scanFirst: 'Off', lock: 'On', outside: [], name: 'diamondkube' },
  runs: null, // jobs whose next run we wait for, see runs.js
  fixes: null, fixesAt: null, // patches for weak apps, and where they were saved
  moving: null, // a setup from another cluster, see move.js
  retired: null, // policies of Kyverno's old kind, see retired.js
  file: null, savedTo: '', zipped: '', fixesZip: '', exported: null, // the file with your setup, and your downloads
  watcher: null, alerts: { via: 'slack', slack: '', key: '', from: '', to: '', daily: '08:00', tested: '', change: false }, // who to tell. The secrets are only kept until they're sent
  signer: 'key', // how images are signed: key, github or notary
  from: 'any', // where GitHub may build them from: any, branch or tags
  branch: 'main',
  picked: 0, part: 'apps', applied: null, canUndo: false, log: [], percent: 0,
};

const FIRST_CHOICES = structuredClone(state.choices);
const token = location.hash.slice(1) || sessionStorage.getItem('diamondkube') || '';
if (token) sessionStorage.setItem('diamondkube', token);
history.replaceState(null, '', location.pathname); // keep the token out of the address bar

const STRICT = { 'Audit Only': 'Report only', Progressive: 'Step by step', Enforce: 'Block now' };

const NETWORK = { Off: 'Off', Cloud: 'Protect cloud keys', Separate: 'Separate namespaces', Deny: 'Deny by default', App: 'App by app' };

const MESH = { Off: 'Off', Encrypt: 'Require encryption', Limit: 'Only known callers', App: 'App by app' };

const IMAGES = { Off: 'Any image', Signed: 'Check signatures', Known: 'Only known places' };

const EXPLOITED = { Off: 'Only tell me', Later: 'Refuse after two weeks', Now: 'Refuse at once' };
const LOCK = { Off: 'Nothing refuses', On: 'Kubernetes refuses too' };

const $ = id => document.getElementById(id);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const count = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;

// request sends the token along. Without it, the server answers nobody.
function request(path, body, method = 'POST', signal) {
  return fetch('api/' + path, { method, headers: { 'X-DiamondKube-Token': token }, body: body && JSON.stringify(body), signal })
    .catch(() => { throw new Error('The wizard stopped answering. Is it still running in your terminal?'); });
}

// call asks the server, and returns the answer. An error becomes the words to show.
async function call(path, body, method) {
  const r = await request(path, body, method);
  const v = await r.json();
  if (!r.ok) throw new Error(v.error || 'Something went wrong');
  return v;
}

// Reads an answer that comes in as one JSON object per line. It returns the last one.
// showBad surfaces skipped malformed lines (a mangled chunk, a proxy's hiccup) instead of dying on them.
async function lines(r, each, showBad) {
  const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
  let rest = '', end = null, bad = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      const all = (rest + value).split('\n');
      rest = all.pop();
      for (const l of all) {
        let e;
        try { e = JSON.parse(l); } catch { bad++; continue; }
        if (e.done) end = e; else each(e);
      }
    }
  } finally {
    reader.cancel().catch(() => {}); // never leave the connection hanging
  }
  if (bad && showBad) each({ text: `\n[stream error: skipped ${bad} malformed chunk${bad > 1 ? 's' : ''}]` });
  return end;
}

// Shows progress while f runs, and any error after it.
async function run(message, f) {
  if (state.busy) return;
  state.busy = message; state.error = '';
  render();
  try { await f(); } catch (e) { state.error = e.message; }
  state.busy = '';
  render();
}

const CHIP = {
  cyan: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  green: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30', amber: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  red: 'bg-rose-500/15 text-rose-300 border-rose-500/30', grey: 'bg-slate-800 text-slate-300 border-slate-700',
};
const chip = (color, text) => `<span class="chip ${CHIP[color]}">${esc(text)}</span>`;
// chip, heading and tile escape their words, which can come from a cluster. So give them plain text: escaped twice,
// "A&B" would show as "A&amp;B". Only `side` and the colours are markup.
const heading = (title, text, side = '') => `<div class="flex flex-wrap items-start justify-between gap-4 mb-6">
  <div class="max-w-2xl"><h2 class="text-2xl font-bold tracking-tight">${esc(title)}</h2><p class="text-sm text-slate-400 mt-1">${esc(text)}</p></div>${side}</div>`;
const tile = (label, value, note, color = 'text-white') => `<div class="panel p-4 min-w-0"><div class="text-xs text-slate-400">${esc(label)}</div>
  <div class="text-xl font-bold mt-1 truncate ${color}" title="${esc(value)}">${esc(value)}</div><div class="text-xs text-slate-400 mt-1">${esc(note)}</div></div>`;
const guard = id => state.plan.guards.find(g => g.id === id);
const rule = id => state.plan.rules.find(r => r.id === id);

// Step 1: what we found.
function connect() {
  const o = state.overview;
  if (!o) return '';
  const tool = (name, t) => tile(name, t.installed ? (t.ready ? t.version || 'Running' : 'Not running') : 'Not installed',
    t.installed ? count(t.policies, 'policy', 'policies') : 'Nothing found', t.ready ? 'text-emerald-400' : 'text-amber-400');
  return heading(`We found ${count(o.workloads, 'app')} in ${count(o.namespaces.length, 'namespace')}`, 'This only read your cluster. Nothing was changed.', chip('green', 'Connected'))
    + `<div class="grid grid-cols-2 md:grid-cols-4 gap-3 mb-6">${tile('Kubernetes', o.version, count(o.nodes, 'node'))}
      ${tile('Apps', o.workloads, 'Outside system namespaces')}${tool('Kyverno', o.kyverno)}${tool(o.keeper.installed ? o.keeperName : 'KubeArmor or Tetragon', o.keeper)}</div>
    ${state.file?.answers ? `<p class="mb-6 p-4 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-sm text-cyan-100 break-words">Step 3 starts with your answers from <span class="font-mono">${esc(state.file.path)}</span>.${state.file.left ? ` ${count(state.file.left, 'answer', 'answers')} stayed behind.` : ''}</p>` : ''}
    ${state.file?.problem ? `<p class="mb-6 p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 text-sm text-amber-200 break-words">Your saved answers weren’t used: ${esc(state.file.problem)}</p>` : ''}
    <p class="-mt-2 mb-6 text-sm text-slate-400">Did you do this before? <label class="text-cyan-300 hover:underline cursor-pointer rounded has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-cyan-300">Open your diamondkube.yaml<input type="file" name="setup" accept=".yaml,.yml" class="sr-only"></label> to start from its answers. It can also be from another cluster.</p>
    ${moveView()}
    <div class="panel divide-y divide-slate-800"><h3 class="label px-4 py-3">Namespaces</h3>
      ${o.namespaces.map(n => `<div class="px-4 py-3 flex flex-wrap items-center justify-between gap-2">
        <div><span class="font-mono text-cyan-300">${esc(n.name)}</span> <span class="text-xs text-slate-400 ml-2">${count(n.workloads, 'app')}</span></div>
        <div class="flex flex-wrap items-center gap-3"><span class="text-xs text-slate-400">${n.topRule ? 'Rule broken: ' + esc(n.topRule) : ''}</span>
        ${n.affected ? chip('amber', `${n.affected} of ${n.workloads} need work`) : chip('green', 'Meets every rule')}</div></div>`).join('') || '<p class="px-4 py-3 text-sm text-slate-400">No apps found.</p>'}
    </div><p class="text-xs text-slate-400 mt-3">Skipped system namespaces: ${o.skipped.map(esc).join(', ')}.</p>
    ${o.pieces.length ? `<div class="panel mt-4 divide-y divide-slate-800"><h3 class="label px-4 py-3">Infrastructure</h3>${Object.entries(Object.groupBy(o.pieces, x => x.kind)).map(([k, l]) => `<div class="px-4 py-3 text-sm"><span class="text-slate-100">${esc(k)}</span> <span class="text-slate-400 break-words">${esc([...new Set(l.map(x => x.product))].join(', '))}</span></div>`).join('')}
      <p class="px-4 py-3 text-xs text-slate-400">With network limits, step 4 shows who uses each piece, also those outside the cluster, and lets you say who may.</p></div>` : ''}
    ${o.managed ? `<div class="panel p-4 mt-4 flex flex-wrap items-center justify-between gap-3"><p class="text-sm">This wizard already manages ${count(o.managed, 'policy', 'policies')} here.</p>
      <button data-do="remove" class="btn-risk !py-2">Remove them</button></div>` : ''}`;
}

// Step 2: what each tool needs before anything can change.
function check() {
  if (!state.checks) return '';
  const look = { pass: ['green', 'Ready'], warn: ['amber', 'Take note'], fail: ['red', 'Needs action'], unknown: ['grey', 'Can’t tell'] };
  return heading('Is your cluster ready?', 'We checked what each tool needs before changing anything.', '<button data-do="recheck" class="btn-soft !py-2">Check again</button>')
    + `<div class="space-y-3">${state.checks.map(c => `<div class="panel p-4"><div class="flex flex-wrap items-center justify-between gap-2">
      <h3 class="font-semibold text-sm">${esc(c.title)}</h3>${chip(...look[c.status])}</div><p class="text-sm text-slate-400 mt-1">${esc(c.detail)}</p>
      ${c.help ? `<pre class="mt-3 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap [overflow-wrap:anywhere]">${esc(c.help)}</pre>` : ''}</div>`).join('')}</div>${retiredView()}`;
}

// Step 3: your answers. What this cluster can't do is shown, but can't be picked.
function choose() {
  const armor = state.overview.keeper.ready, keeper = state.overview.keeperName, mesh = state.overview.mesh;
  const group = (key, legend, items, off = false, now = state.choices[key]) => `<fieldset class="mb-7 disabled:opacity-50" ${off ? 'disabled' : ''}><legend class="text-base font-semibold mb-3">${legend}</legend><div class="grid sm:grid-cols-3 gap-3">
    ${items.map(([value, title, text]) => { const on = now === value; return `<label class="p-4 rounded-xl border cursor-pointer transition has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-cyan-400 ${on ? 'bg-cyan-500/10 border-cyan-500/60' : 'bg-obsidian-950/60 border-slate-800 hover:border-slate-600'}">
      <span class="flex items-center justify-between"><span class="font-semibold text-sm">${title}</span><input type="radio" name="${key}" value="${value}" ${on ? 'checked' : ''} class="accent-cyan-400 w-4 h-4 !outline-none"></span>
      <span class="block text-xs text-slate-400 mt-1">${text}</span></label>`; }).join('')}</div></fieldset>`;
  return heading('How should we protect it?', `Answer ${count(8 + !!mesh + (sandboxQuestion(group) !== ''), 'question').replace(/^\d+/, n => ({ 8: 'eight', 9: 'nine', 10: 'ten' })[n])}. We turn them into policies.`)
    + group('profile', 'What is this cluster for?', [
      ['Dev', 'Development', '3 rules that protect the nodes. Apps still start if Kyverno is down.'],
      ['Staging', 'Staging', '6 rules. Adds no root, no extra privileges and fixed image versions.'],
      ['Production', 'Production', 'All 7 rules. Adds read-only app files.']])
    + group('strictness', 'What about apps with problems?', [
      ['Audit Only', 'Report only', 'Lists problems. Blocks nothing.'],
      ['Progressive', 'Step by step', 'For each rule, blocks where nothing breaks it today and reports elsewhere.'],
      ['Enforce', 'Block now', 'Blocks every problem, in every app namespace.']])
    + group('lock', 'What if someone switches Kyverno off?', [
      ['Off', LOCK.Off, 'New apps then start unchecked, until Kyverno is back.'],
      ['On', LOCK.On, 'Writes each rule a second time, for Kubernetes itself. Checks of signatures and vulnerabilities still need Kyverno.']], !state.overview.lock && state.choices.lock === 'Off')
    + (state.overview.lock ? '' : '<p class="text-sm text-slate-400 -mt-4 mb-7">Only Kubernetes 1.30 or later can follow the rules by itself.</p>')
    + group('runtime', 'Protect apps while they run?', [
      ['Off', 'Off', 'Only checks apps when they start.'],
      ['Watch', 'Watch first', `${keeper} records risky actions, such as opening a shell. Blocks nothing.`],
      ['Block', 'Block', `${keeper} blocks them, except where we see signs that the app needs them.`]], !armor && state.choices.runtime === 'Off')
    + (armor ? '' : '<p class="text-sm text-slate-400 -mt-4 mb-7">This needs KubeArmor or Tetragon, and neither is running here. Step 2 shows how to install it.</p>')
    + group('network', 'Who may apps talk to?', [
      ['Off', 'Off', 'Adds no limits.'],
      ['Cloud', NETWORK.Cloud, 'Apps can’t ask your cloud provider for the node’s credentials.'],
      ['Separate', NETWORK.Separate, 'Also refuses connections from other namespaces, except where we see that an app needs them.'],
      ['Deny', NETWORK.Deny, 'Refuses every connection, in and out, and opens only what your apps need. Every app namespace at once, and new ones too.'],
      ['App', NETWORK.App, 'Also gives each app its own rule, so apps in one namespace can’t reach each other unless they need to. The strictest choice.']])
    + (mesh || state.choices.mesh !== 'Off' ? group('mesh', 'Must services prove who they are?', [
      ['Off', 'Off', 'An app trusts any caller that can reach it.'],
      ['Encrypt', MESH.Encrypt, `${mesh || 'The mesh'} refuses calls that aren’t encrypted, except where something outside the mesh needs in.`],
      ['Limit', MESH.Limit, 'Also refuses callers from other namespaces, unless we see that they need an app, and then only on its port.'],
      ['App', MESH.App, 'Also between apps of one namespace. Each app proves who it is with its own account. The strictest choice.']]) : '')
    + (!mesh && state.choices.mesh !== 'Off' ? '<p class="text-sm text-amber-200 -mt-4 mb-7">This needs Istio or Linkerd, which we can’t find here. Choose “Off”.</p>' : '')
    + group('images', 'Which images may run?', [
      ['Off', IMAGES.Off, 'Doesn’t check who made an image.'],
      ['Signed', IMAGES.Signed, 'Your own images must carry your signature. You pick which ones are yours.'],
      ['Known', IMAGES.Known, 'Also refuses images from places none of your apps use today.']])
    + signing()
    + group('exploited', 'What about images that attackers know how to break into?', [
      ['Off', EXPLOITED.Off, 'Shows which apps have a vulnerability that’s being exploited. Blocks nothing.'],
      ['Later', EXPLOITED.Later, 'Gives you two weeks to update each image. After that, new copies of it can’t start.'],
      ['Now', EXPLOITED.Now, 'New copies can’t start as soon as we know. An app can stop working when its pod moves to another node.']], !state.overview.scanner && state.choices.exploited === 'Off')
    + (state.overview.scanner ? '' : `<p class="text-sm ${state.choices.exploited === 'Off' ? 'text-slate-400' : 'text-amber-200'} -mt-4 mb-7">This needs a vulnerability scanner, which we can’t find here. ${state.choices.exploited === 'Off' ? 'Step 2 shows how to install one.' : 'Choose “Only tell me”, or install one as step 2 shows.'}</p>`)
    + scanQuestion(group) + sandboxQuestion(group)
    + `<fieldset class="mb-7"><legend class="text-base font-semibold mb-3">What should we call what it makes?</legend><label class="block text-sm text-slate-400">A name, and every policy and rule carries it instead of <span class="font-mono">diamondkube</span>.<input name="name" value="${esc(state.choices.name)}" maxlength="63" autocomplete="off" spellcheck="false" placeholder="diamondkube" class="mt-2 w-full max-w-xs p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm font-mono text-slate-100"></label><span class="block text-xs text-slate-500 mt-1">Letters, numbers and dashes. If it starts with a letter, it can't be all dashes.</span></fieldset>`
    + (state.overview.remediator ? '' : '<p class="text-sm text-slate-400"><span class="font-semibold text-slate-300">Coming later:</span> the Nirmata agent, which can open pull requests that fix problems. Step 2 recognises one where it runs.</p>');
}

// Explains what is missing on step 3, or returns nothing.
function missing() {
  const c = state.choices;
  if (c.mesh !== 'Off' && !state.overview.mesh) return 'We can’t find Istio or Linkerd here. Under “Must services prove who they are?”, choose “Off”.';
  if (c.exploited !== 'Off' && !state.overview.scanner) return 'We can’t find a vulnerability scanner here. Under “What about images that attackers know how to break into?”, choose “Only tell me”.';
  if (c.scanFirst === 'On' && noWait()) return `${noWait()} Under “May an image start before it was scanned?”, choose “${SCAN_FIRST.Off}”.`;
  return noSigner();
}

// What the server gets.
const answers = () => ({ ...state.choices, ...chosenSigner() });

// What protects one app while it runs, and what we left out for it, with the reason.
function running(w) {
  if (state.choices.runtime === 'Off') return '';
  const title = '<h3 class="label mt-6 pt-5 border-t border-slate-800">While it runs</h3>';
  if (!w.runtime) return title + '<p class="text-sm text-slate-400 mt-3">Nothing can protect this app while it runs, because its pods have no labels to find them by.</p>';
  return title + '<div>' + w.runtime.map(g => `<div class="py-3 border-b border-slate-800 last:border-0"><div class="flex flex-wrap items-center justify-between gap-2">
    <h4 class="font-semibold text-sm">${esc(guard(g.guard).title)}</h4>${g.mode === 'Block' ? chip('green', 'Enforced') : chip('grey', 'Watching')}</div>
    <p class="text-sm text-slate-400 mt-1">${esc(g.why || guard(g.guard).why)}</p></div>`).join('') + '</div>';
}

// What the network rules do for the namespace of one app.
function networking(w) {
  const n = state.plan.network.find(n => n.namespace === w.namespace);
  if (!n) return '';
  const line = (title, on, text) => `<div class="py-3 border-b border-slate-800 last:border-0"><div class="flex flex-wrap items-center justify-between gap-2">
    <h4 class="font-semibold text-sm">${title}</h4>${on ? chip('green', 'Enforced') : chip('grey', 'Off here')}</div><p class="text-sm text-slate-400 mt-1">${text}</p></div>`;
  const open = n.open.map(o => `<span class="block mt-1"><span class="font-mono text-cyan-300">${esc(o.service)}</span> stays open to ${o.from.length ? esc(o.from.join(', ')) : 'everyone'}. ${esc(o.why)}</span>`).join('');
  if (n.onNode?.includes(w.name)) return '<h3 class="label mt-6 pt-5 border-t border-slate-800">Network</h3><p class="text-sm text-amber-200 mt-3">This app uses its node’s network, so no network rule can limit it. Remove <span class="font-mono">hostNetwork</span> first.</p>';
  return `<h3 class="label mt-6 pt-5 border-t border-slate-800">Network, for all of ${esc(n.namespace)}</h3>`
    + '<div>' + ((state.choices.network === 'Separate' || denies()) ? line('Other namespaces can’t connect', n.separate, n.separate ? open || (n.apps?.length ? 'Except where an app needs one of these. “Each app” under the tab “Connections” lists them.' : 'We found nothing outside it that connects.') : esc(n.separateWhy)) : '')
    + (state.choices.network === 'App' ? line('Apps next to each other can’t connect', !!n.apps?.length, n.apps?.length ? 'Except where one needs another. See “Each app” in the tab “Connections”.' : esc(n.appsWhy || '')) : '')
    + (denies() ? line('Apps can’t connect out', n.deny, n.deny ? 'Except to what’s listed in the tab “Connections”.' : esc(n.denyWhy)) : '')
    + line('Nobody asks for the cloud’s credentials', n.cloud, n.cloud ? 'Whoever has them can often reach far beyond this cluster.' : esc(n.cloudWhy)) + '</div>';
}

// Deny by default: what stays open for each namespace, and whether it may leave the cluster.
// With Calico, network rules can be tried out before they refuse anything.
function trial() {
  const p = state.plan, on = state.choices.trial;
  if (state.choices.network === 'Off' || !(p.canTry || on)) return '';
  return `<div class="panel p-5 mb-5"><div class="flex flex-wrap items-start justify-between gap-3"><div class="max-w-xl"><h3 class="font-semibold">${on ? 'The network limits will only be tried out' : 'Try the network limits out first?'}</h3>
    <p class="text-sm text-slate-400 mt-1">${on ? 'They refuse nothing. Let your apps work for a while, also through a night if they have jobs then. Calico notes what the limits would have refused, and its own page shows it:' : 'This cluster has Calico, which can show what the limits would refuse, without refusing anything.'}</p>
    ${on && !p.whisker ? '<p class="text-sm text-amber-200 mt-3">That page, called Whisker, is off here. Calico’s documentation says how to turn it on.</p>' : on ? `<pre class="mt-3 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap">${esc(p.whisker)}</pre><p class="text-sm text-slate-400 mt-2">Then open <span class="font-mono">${esc(p.whiskerAt)}</span> and look at the pending policies of each connection.${p.whiskerAt.startsWith('https') ? ' Your browser will warn you, because Calico made the certificate itself.' : ''} When you’re happy, remove the trial with Undo or in step 1, and turn the limits on.</p>` : ''}</div>
    <button data-do="trial" class="btn-soft">${on ? 'Turn them on for real instead' : 'Only try them out'}</button></div></div>`;
}

// Websites that the settings mention, and that aren't allowed by name yet.
const unnamed = n => (n.sites || []).filter(s => !n.byName?.includes(s));

// Single websites and addresses for a whole namespace. Names need Cilium, or Istio in ambient mode. Where each app has its own
// rule, new ones are allowed there instead.
function websites(n) {
  const p = state.plan, left = unnamed(n), some = left.slice(0, 5), more = left.length > 5 ? ` and ${left.length - 5} more` : '', each = n.apps?.length;
  if (n.outside) return '';
  const lost = (state.choices.sites?.[n.namespace] || []).filter(s => !n.byName?.includes(s));
  const mentions = left.length ? `<p class="text-sm text-amber-200 mt-2 break-words">Its settings mention ${esc(some.join(', '))}${more}. If an app really connects there, allow it${each ? ' for that app above' : ''}.</p>` : '';
  return `<h4 class="label mt-4">Places outside the cluster${each ? ', for all apps here' : ''}</h4>
    ${lost.length ? `<p class="text-sm text-amber-200 mt-2 break-words">You allowed ${esc(lost.join(', '))} by name, but that doesn’t work here now, so it’s refused. ${esc(p.byName ? lostWhy(n.namespace, lost[0]) : '')}</p>` : ''}${mentions}
    ${!p.byName && (left.length || lost.length) ? `<p class="text-sm text-slate-400 mt-2">${esc(p.byNameWhy || '')} Until then, allow an address or a range.</p>` : ''}
    <div class="flex flex-wrap gap-2 mt-2">${(n.byName || []).map(s => siteButton(n.namespace, s, true)).join('')}${p.byName && !each ? some.map(s => siteButton(n.namespace, s, false)).join('') : ''}</div>
    ${each ? (n.byName?.length ? '' : '<p class="text-sm text-slate-300 mt-1">None. Allow them for a single app above.</p>') : siteBox(n.namespace)}`;
}

// Who may still connect, namespace by namespace, and why.
function connections() {
  const p = state.plan;
  if (!denies()) return '';
  const closed = p.network.filter(n => n.deny && n.separate && !n.onNode);
  return `<div class="panel p-5 mb-5 scroll-mt-6" id="connections"><h3 class="font-semibold">Connections: ${closed.length} of ${count(p.network.length, 'app namespace')} would refuse everything by default</h3>
    <p class="text-sm text-slate-400 mt-1">Below is what stays open. Tools such as cert-manager and Vault are closed too, with what they need left open. The cluster’s own namespaces, such as kube-system, get no rules unless you choose that below. ${state.choices.trial ? 'All of this is only tried out.' : (p.future ? 'Namespaces you create later close by themselves within seconds.' : esc(p.futureWhy || '')) + ' ' + (p.global ? `${esc(p.global)} also holds one rule for the whole cluster, so an app namespace stays closed even if someone deletes its own rules.` : esc(p.globalWhy || ''))}</p>
    <div class="mt-3 divide-y divide-slate-800">${p.network.map(n => `<details class="py-3" ${n.namespace === state.space ? 'open' : ''}><summary class="flex flex-wrap items-center justify-between gap-2 cursor-pointer"><span class="font-mono text-sm text-cyan-300">${esc(n.namespace)}</span>
        <span class="flex flex-wrap gap-2">${(n.tools || []).map(t => chip('grey', t)).join('')}${unnamed(n).length && !n.outside && n.deny ? chip('amber', 'May need the internet') : ''}${n.blind && !n.outside && n.deny ? chip('amber', 'Unknown name server') : ''}${n.byName?.length ? chip('grey', count(n.byName.length, 'website')) : ''}${n.outside ? chip('amber', 'Open to the outside') : ''}${n.deny && n.separate && !n.onNode ? chip('green', n.apps?.length ? 'A rule for each app' : 'Denies by default') : n.deny || n.separate ? chip('amber', 'Partly open') : chip('grey', 'Left open')}</span></summary>
      ${n.onNode ? `<p class="text-sm text-amber-200 mt-3">These use their node’s network, so no rule can limit them: ${esc(n.onNode.join(', '))}.</p>` : ''}
      ${n.deny ? `<h4 class="label mt-4">${n.apps?.length ? 'Every app here may connect to' : 'May connect to'}</h4><ul class="mt-1 text-sm text-slate-300 list-disc pl-5">${n.exits.map(x => `<li><span class="text-slate-100">${esc(x.to)}.</span> <span class="text-slate-400">${esc(x.why)}</span></li>`).join('')}</ul>` : `<p class="text-sm text-slate-300 mt-3">Outgoing stays open. ${esc(n.denyWhy)}</p>`}
      ${n.separate ? `<h4 class="label mt-4">Accepts connections to</h4><ul class="mt-1 text-sm text-slate-300 list-disc pl-5">${n.open.map(o => `<li><span class="text-slate-100">${esc(o.service)}, from ${o.from.length ? esc(o.from.join(', ')) : 'everyone'}.</span> <span class="text-slate-400">${esc(o.why)}</span></li>`).join('') || '<li>Nothing from other namespaces</li>'}</ul>` : `<p class="text-sm text-slate-300 mt-3">Incoming stays open. ${esc(n.separateWhy)}</p>`}
      ${eachApp(n)}
      ${n.deny ? `${n.blind && !n.outside ? `<p class="text-sm text-amber-200 mt-4">These look up names at their node’s own name servers, and Kubernetes doesn’t show which those are: ${esc(n.blind.join(', '))}. Allow that server ${n.apps?.length ? 'for each app above' : 'below'}, such as 10.0.0.2:53. Or remove <span class="font-mono">dnsPolicy: Default</span>, so that they use the cluster’s own.</p>` : ''}${websites(n)}
      ${n.ask ? `<p class="text-sm text-amber-200 mt-4">${esc(n.ask)} In that case, leave this namespace open: choose “Only report” for its apps below.</p>` : ''}
      ${n.outside || !n.exits.some(x => x.to === 'Everything outside the cluster') ? `<button data-do="outside" data-ns="${esc(n.namespace)}" class="btn-soft mt-3">${n.outside ? 'Don’t allow connections outside the cluster' : 'Allow connections outside the cluster'}</button>` : ''}` : ''}</details>`).join('')}</div>${mayMove()}</div>` + system();
}

// Ordinary network rules name Kubernetes by its address, and that can change.
function mayMove() {
  const at = state.plan.kubernetes || [], ranges = state.choices.kubernetesRanges || [];
  if (!at.length) return '';
  return `<div class="pt-4 mt-1 border-t border-slate-800"><h4 class="label">Where Kubernetes answers</h4>
    <p class="text-sm text-slate-400 mt-1">Apps that use Kubernetes may connect to ${esc(at.filter(a => !ranges.includes(a)).map(a => a.replace(/\/(32|128)$/, '')).join(', '))}. Some clouds change this in an upgrade. Name the range that your provider uses, and they won’t be cut off then.</p>
    <div class="flex flex-wrap gap-2 mt-2">${ranges.map(r => `<button data-do="dropRange" data-i="${esc(r)}" class="btn-soft">${esc(r)} <span aria-hidden="true">×</span><span class="sr-only">Remove this range</span></button>`).join('')}</div>
    <div class="flex flex-wrap items-end gap-2 mt-2"><label class="flex-1 min-w-48 text-xs text-slate-400">A range, such as 10.0.4.0/24
      <input name="range" maxlength="60" autocomplete="off" spellcheck="false" class="mt-1 w-full p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm font-mono text-slate-100"></label><button data-do="addRange" class="btn-soft">Add it</button></div></div>`;
}

// Changes the addresses of Kubernetes itself. Addresses that the server refuses aren't kept.
function setRanges(l) {
  const before = state.choices.kubernetesRanges, keep = state.picked;
  state.choices.kubernetesRanges = l;
  run('Updating the preview…', async () => {
    try { await loadPlan(); } catch (e) { state.choices.kubernetesRanges = before; throw e; }
    state.picked = keep;
  });
}

// The cluster's own namespaces stay open until you close them, one at a time.
function system() {
  const l = state.plan.system;
  if (!l.length) return '';
  const on = l.filter(s => s.on).length;
  return `<div class="panel p-5 mb-5"><h3 class="font-semibold">The cluster’s own namespaces: ${on} of ${l.length} would refuse everything by default</h3>
    <p class="text-sm text-slate-400 mt-1">Only zero trust asks for this. A mistake here can stop every app, so nothing is chosen for you, and you can only close a namespace if we know every part in it. Add one, apply it, and see that all is well before you add the next. After applying, we try a new pod and a name lookup, and put everything back if one fails.</p>
    <div class="mt-3 divide-y divide-slate-800">${l.map(s => `<details class="py-3" ${s.namespace === state.space ? 'open' : ''}><summary class="flex flex-wrap items-center justify-between gap-2 cursor-pointer"><span class="font-mono text-sm text-cyan-300">${esc(s.namespace)}</span>${s.on ? chip('green', 'Denies by default') : s.why ? chip('grey', 'Can’t be closed') : chip('amber', 'Open')}</summary>
      ${s.why ? `<p class="text-sm text-slate-300 mt-3">${esc(s.why)}</p>` : ''}
      ${s.onNode ? `<p class="text-sm text-slate-300 mt-3">These use their node’s network, so no rule can limit them: ${esc(s.onNode.join(', '))}.</p>` : ''}
      ${s.parts.length ? `<h4 class="label mt-4">May connect to</h4><ul class="mt-1 text-sm text-slate-300 list-disc pl-5">${s.parts.map(p => `<li><span class="text-slate-100">${esc(p.name)}:</span> <span class="text-slate-400">${esc(['name lookups', 'its own namespace', ...p.needs].join('; '))}</span></li>`).join('')}</ul>` : ''}
      ${s.why ? '' : `<h4 class="label mt-4">Accepts connections to</h4><ul class="mt-1 text-sm text-slate-300 list-disc pl-5">${s.open.map(o => `<li><span class="text-slate-100">${esc(o.service)}, from ${o.from.length ? esc(o.from.join(', ')) : 'everyone'}.</span> <span class="text-slate-400">${esc(o.why)}</span></li>`).join('') || '<li>Nothing from other namespaces</li>'}</ul>
      <button data-do="system" data-ns="${esc(s.namespace)}" class="btn-soft mt-3">${s.on ? 'Leave it open' : 'Close this namespace too'}</button>`}</details>`).join('')}</div></div>`;
}

// The mesh's rules: what must be encrypted, and who may call what.
function identity() {
  const name = state.overview.mesh, linkerd = name === 'Linkerd', p = state.plan, apps = state.choices.mesh === 'App', limit = apps || state.choices.mesh === 'Limit';
  if (state.choices.mesh === 'Off') return '';
  const good = p.mesh.filter(n => limit ? n.limit : n.encrypt), who = o => o.from.length ? 'from ' + esc(o.from.join(', ')) : 'from everyone';
  const list = l => `<ul class="mt-1 text-sm text-slate-300 list-disc pl-5">${l.map(o => `<li><span class="text-slate-100">${esc(o.service)}, ${who(o)}.</span> <span class="text-slate-400">${esc(o.why)}</span></li>`).join('')}</ul>`;
  return `<div class="panel p-5 mb-5"><h3 class="font-semibold">Service identity: ${good.length} of ${count(p.mesh.length, 'app namespace')} would ${limit ? 'accept only known callers' : 'require encryption'}</h3>
    <p class="text-sm text-slate-400 mt-1">${name} checks this for every call, also for apps that are already running. ${limit && !apps ? 'Apps of one namespace may always call each other. ' : ''}${linkerd ? 'Where you chose “Only report”, Linkerd lets every call in and writes down which ones it would refuse. ' : 'Istio’s rules can’t only report, so where you chose “Only report” they stay off. '}A namespace you create later doesn’t get them by itself: run the wizard again.${linkerd ? ' One thing always stays open: the exact address that an app’s health check asks. Linkerd answers that to anyone.' : ''}</p>
    <div class="mt-3 divide-y divide-slate-800">${p.mesh.map(n => `<details class="py-3"><summary class="flex flex-wrap items-center justify-between gap-2 cursor-pointer"><span class="font-mono text-sm text-cyan-300">${esc(n.namespace)}</span>
        <span class="flex flex-wrap gap-2">${n.plain.length ? chip('amber', count(n.plain.length, 'exception')) : ''}${n.encrypt ? n.report ? chip('grey', 'Only reports') : chip('green', 'Encrypted') : chip('grey', 'Left alone')}${limit && n.encrypt ? n.limit ? chip('green', n.apps ? 'App by app' : 'Known callers') : chip('amber', 'Any caller') : ''}</span></summary>
      ${n.encrypt ? '' : `<p class="text-sm text-slate-300 mt-3">Encryption isn’t required. ${esc(n.encryptWhy)}</p>`}
      ${n.join ? `<p class="text-sm text-slate-400 mt-3">To add it to the mesh${linkerd ? '. This restarts its apps' : ', without restarting its apps'}:</p><pre class="mt-2 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap">${esc(n.join)}</pre>` : ''}
      ${n.already ? '<p class="text-sm text-slate-300 mt-3">Someone already requires encryption here, so we leave that as it is.</p>' : ''}
      ${n.plain.length ? `<h4 class="label mt-4">Still accepts calls without encryption</h4>${list(n.plain)}<p class="text-sm text-slate-400 mt-2">Only on the ports of that service. ${linkerd ? 'A gateway that’s in the mesh too' : 'A gateway of Istio'} in front of it would close this.</p>` : ''}
      ${n.rest ? `<h4 class="label mt-4">What these rules can’t cover</h4><p class="text-sm text-slate-300 mt-1">${esc(n.rest)} To close that too. The apps restart:</p><pre class="mt-2 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap">${esc(n.restFix)}</pre>` : ''}
      ${n.limit ? `<h4 class="label mt-4">Who may call</h4>${n.open.length ? list(n.open) : `<p class="text-sm text-slate-300 mt-1">${n.apps ? 'Nobody. We found no app that needs another one here.' : 'Only its own apps.'}</p>`}
        ${apps && !n.apps ? `<p class="text-sm text-slate-300 mt-3">Its own apps may call each other. ${esc(n.appsWhy)}</p>` : ''}${n.shared.map(sharedAccount).join('')}` : limit && n.encrypt ? `<p class="text-sm text-slate-300 mt-3">Every app in the mesh may still call it. ${esc(n.limitWhy)}</p>` : ''}</details>`).join('')}</div></div>`;
}

// Apps that the mesh can't tell apart, and what would change that.
function sharedAccount(x) {
  return `<p class="text-sm text-amber-200 mt-4">${x.apps.length > 1 ? `${state.overview.mesh} can’t tell ${esc(x.apps.join(', '))} apart, because they all use the account ${esc(x.account)}. What one of them may call, they all may.` : `${esc(x.apps[0])} uses the account that every new app here gets too.`}</p>
    ${x.fix ? `<p class="text-sm text-slate-400 mt-2">Give each its own, and then run the wizard again. The apps restart. One that has permissions in Kubernetes needs them on its new account too.</p><pre class="mt-2 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap break-words">${esc(x.fix)}</pre>` : ''}`;
}

// Who may break a rule, which one, and why.
const IMAGE_RULES = ['signed-images', 'known-images'];

// Every exception: which rules, for whom, and who decided it.
function exceptions() {
  const p = state.plan, refused = state.choices.refused || [];
  if (!p.exceptions.length && !refused.length && !p.expired) return '';
  const names = x => x.rules.map(id => esc(rule(id)?.title.toLowerCase() || id)).join(', ');
  return `<div class="panel p-5 mb-5"><h3 class="font-semibold">Exceptions: ${p.exceptions.length}</h3>
    <p class="text-sm text-slate-400 mt-1">Some tools can’t work without rights that others must not have. Each exception covers one service account, and only with the images listed. Any other pod there still follows the rules.</p>
    <div class="mt-3 divide-y divide-slate-800">${p.exceptions.map((x, i) => `<details class="py-3"><summary class="flex flex-wrap items-center justify-between gap-2 cursor-pointer"><span class="min-w-0"><span class="font-semibold text-sm">${esc(x.tool || 'Your own')}</span> <span class="font-mono text-xs text-cyan-300 break-all">${esc(x.namespace)}/${esc(x.account)}</span></span>
        <span class="flex flex-wrap gap-2">${x.mirror ? chip('amber', 'Unusual registry') : ''}${chip(x.tool || x.until ? 'grey' : 'amber', x.until ? 'Until ' + x.until : x.tool ? 'Known tool' : 'No end date')}</span></summary>
      <p class="text-sm text-slate-200 mt-3 break-words">${esc(x.why)}</p>
      <p class="text-sm text-slate-400 mt-2"><span class="text-slate-200">May break:</span> ${names(x)}.</p>
      <p class="text-sm text-slate-400 mt-2 break-words"><span class="text-slate-200">Only with these images:</span> <span class="font-mono text-xs">${x.images.map(i => esc(i) + (/[/-]$/.test(i) ? '…' : '')).join(', ')}</span></p>
      ${x.mirror ? `<p class="text-sm text-amber-200 mt-2 break-words">These images come from ${esc(x.mirror)}, not from where ${esc(x.tool)} is published. Is that your own copy? If not, refuse this.</p>` : ''}
      <button data-do="${x.tool ? 'refuse' : 'unexcept'}" data-i="${i}" class="btn-soft mt-3">${x.tool ? 'Refuse this exception' : 'Remove this exception'}</button></details>`).join('')}
    ${refused.map(r => `<div class="py-3 flex flex-wrap items-center justify-between gap-2"><p class="text-sm text-amber-200">You refused the exception for ${esc(r.split('/')[1])} in ${esc(r.split('/')[0])}. Its pods may not be able to restart.</p><button data-do="unrefuse" data-ns="${esc(r)}" class="btn-soft !py-1.5">Allow it</button></div>`).join('')}
    ${(p.expired || []).map(x => `<p class="py-3 text-sm text-amber-200 break-words">The exception for ${esc(x.account)} in ${esc(x.namespace)} ended on ${esc(x.until)}, so it no longer counts.</p>`).join('')}</div></div>`;
}

// A short form under one problem, for allowing it with a reason.
function askException(w, f) {
  if (IMAGE_RULES.includes(f.rule)) return '';
  const key = `${w.namespace}/${w.kind}/${w.name}/${f.rule}`;
  if (state.asking?.key !== key) return `<button data-do="ask" data-ns="${esc(key)}" class="text-sm text-cyan-300 hover:underline mt-3">Make an exception…</button>`;
  return `<div class="mt-3 p-3 rounded-lg bg-obsidian-900 border border-slate-800"><label class="block text-xs text-slate-400">Why does it need this? Whoever reads this next year should understand it.
      <input name="exceptionWhy" value="${esc(state.asking.why)}" maxlength="500" class="mt-1 w-full p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-slate-100"></label>
    ${state.asking.problem ? `<p role="alert" class="text-sm text-rose-200 mt-2">${esc(state.asking.problem)}</p>` : ''}
    <label class="block text-xs text-slate-400 mt-3">How long?
      <select name="exceptionDays" class="mt-1 block p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm text-slate-100">${[['30', '30 days'], ['90', '90 days'], ['365', 'One year'], ['', 'No end date']].map(([v, t]) => `<option value="${v}" ${v === state.asking.days ? 'selected' : ''}>${t}</option>`).join('')}</select></label>
    <div class="flex gap-2 mt-3"><button data-do="except" class="btn-main !py-2">Allow it</button><button data-do="unask" class="btn-soft !py-2">Cancel</button></div></div>`;
}

// What an exception allows this one app.
function allowed(w) {
  if (!w.allowed?.length) return '';
  return `<h4 class="label mt-5">Allowed by an exception</h4><ul class="mt-2 space-y-2 text-sm">${w.allowed.map(a => `<li><span class="text-slate-200">${esc(rule(a.rule).title)}.</span> <span class="text-slate-400 break-words">${esc(a.why)}${a.until ? ` Until ${esc(a.until)}.` : ''}</span></li>`).join('')}</ul>`;
}

// Loads the preview again after a changed answer, and keeps the same app open.
function replan() {
  const w = state.plan.results[state.picked];
  return run('Updating the preview…', async () => {
    await loadPlan();
    const i = state.plan.results.findIndex(r => w && r.namespace === w.namespace && r.kind === w.kind && r.name === w.name);
    if (i >= 0) state.picked = i;
  });
}

const fixFor = w => state.fixes?.find(f => f.namespace === w.namespace && f.kind === w.kind && f.name === w.name);
const FIX = { ready: ['green', 'Ready'], check: ['amber', 'Check first'], yours: ['grey', 'Left for you'] };
const fixLine = c => `<div class="flex items-start gap-2 mt-2.5"><span class="shrink-0">${chip(...FIX[c.level])}</span><p class="text-sm text-slate-200 min-w-0 break-words">${esc(c.text)}</p></div>`;

// Over the list of apps: write all the fixes at once, and save them.
function fixBar() {
  const weak = state.plan.results.filter(r => r.findings.length).length;
  if (!weak) return '';
  const box = (title, text, button, more = '') => `<div class="panel p-5 mb-5"><div class="flex flex-wrap items-start justify-between gap-4"><div class="max-w-xl"><h3 class="font-semibold">${esc(title)}</h3><p class="text-sm text-slate-400 mt-1">${esc(text)}</p></div>${button}</div>${more}</div>`;
  if (!state.fixes) return box('Let the wizard write the fixes', `It looks inside one running pod of each weak app, to see who the app runs as and which files it writes. It only reads, and your apps stay as they are.`, '<button data-do="fixes" class="btn-main">Write the fixes</button>');
  const some = state.fixes.filter(f => f.patch), solved = state.fixes.filter(f => f.patch && !f.left.length).length, at = state.fixesAt;
  return box(`The fixes would solve ${solved} of ${count(weak, 'weak app')}`, solved === weak ? 'Read what to check for each app below.' : 'The others need a decision from you. Each app below says which.',
    some.length ? `<div class="flex flex-wrap gap-2"><button data-do="fixesZip" class="btn-soft">Download</button><button data-do="saveFixes" class="btn-main">${at ? 'Save again' : `Save ${count(some.length, 'fix', 'fixes')}`}</button></div>` : '',
    (at ? `<p role="status" class="text-sm text-emerald-300 mt-4 break-words">Saved to <span class="font-mono">${esc(at.path)}</span>. If you use Kustomize, list the files under <span class="font-mono">patches</span>. To try them directly:</p>
      <pre id="fix-commands" class="mt-2 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap break-all">${esc(some.filter(f => !['Job', 'Pod'].includes(f.kind)).map(f => `kubectl patch ${f.kind.toLowerCase()} -n ${f.namespace} ${f.name} --patch-file ${at.path.replace(/.*[\\/]/, '')}/${at.files[f.file]}`).join('\n'))}</pre>
      <button data-do="retest" class="btn-soft mt-3">Test my apps again</button>` : state.fixesZip ? `<p role="status" class="text-sm text-emerald-300 mt-4">Downloaded ${esc(state.fixesZip)}. Its README has the commands.</p>` : '') + (some.length ? proposeIt('fixes') : '')) + runsPanel();
}

// One fix as a patch, and whether the cluster accepted it when we tried.
function patchView(f) {
  if (!f.patch) return '';
  const tried = { yes: ['green', 'Your cluster accepts it'], no: ['red', 'Your cluster refuses it'], unknown: ['grey', 'Not tried'] }[f.accepted];
  return `<div class="mt-6 pt-5 border-t border-slate-800"><div class="flex flex-wrap items-center justify-between gap-2"><h3 class="label">The fix</h3>${chip(...tried)}</div>
    ${f.note ? `<p class="text-sm text-amber-200 mt-3">${esc(f.note)}</p>` : ''}${f.problem ? `<p class="text-sm text-rose-200 mt-3 break-words">${esc(f.problem)}</p>` : ''}
    <pre tabindex="0" class="mt-3 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 overflow-x-auto">${esc(f.patch)}</pre></div>`;
}

const shortDay = d => new Date(d).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', timeZone: 'UTC' });
// An app whose only problem still has time is no emergency.
const waits = r => r.blocked && r.findings.filter(f => f.blocked).every(f => f.from);
const blockedNow = () => state.plan.results.filter(r => r.blocked && !waits(r) && !onlyScan(r)).length;
const blockedLater = () => state.plan.results.filter(r => waits(r)).length;
const status = r => onlyScan(r) ? ['amber', 'Would wait for its scan'] : waits(r) ? ['amber', `Would be blocked from ${shortDay(r.findings.filter(f => f.blocked).map(f => f.from).sort()[0])}`] : r.blocked ? ['red', 'Would be blocked'] : r.findings.length ? ['amber', 'Report only'] : ['green', 'No problems'];

// Step 4: what would happen to each app.
function preview() {
  const p = state.plan;
  if (!p) return '';
  const w = p.results[state.picked];
  const fix = w && fixFor(w);
  const listed = w && state.choices.auditNamespaces.includes(w.namespace);
  const now = blockedNow(), side = now ? chip('red', `${count(now, 'app')} would be blocked`) : blockedLater() ? chip('amber', `${count(blockedLater(), 'app')} would be blocked later`) : waitCount() ? chip('amber', waitText()) : chip('green', 'Nothing would be blocked');
  const apps = fixBar()
    + (now ? '<p class="mb-5 p-4 rounded-xl bg-rose-500/10 border border-rose-500/30 text-sm text-rose-200">Blocked apps that are already running keep running. They would be refused the next time they are updated or a pod restarts.</p>' : '')
    + (w ? `<div class="grid md:grid-cols-12 gap-4 mb-5" id="apps"><div class="md:col-span-5 space-y-2.5">
      ${p.results.map((r, i) => `<button data-do="pick" data-i="${i}" aria-pressed="${i === state.picked}" class="w-full p-3.5 rounded-xl border text-left transition ${i === state.picked ? 'bg-slate-800/80 border-cyan-500/50' : 'bg-obsidian-950/60 border-slate-800 hover:border-slate-600'}">
        <span class="flex flex-wrap items-center justify-between gap-2"><span class="font-mono font-semibold text-sm break-all">${esc(r.name)}</span>${chip(...status(r))}</span>
        <span class="block text-xs text-slate-400 mt-1">${esc(r.namespace)} · ${esc(r.kind)}</span></button>`).join('')}</div>
    <div class="md:col-span-7 panel p-5"><h3 class="font-mono font-bold break-all">${esc(w.name)}</h3>
      <div>${w.findings.map(f => { const r = rule(f.rule); return `<div class="py-4 border-b border-slate-800 last:border-0"><div class="flex flex-wrap items-center justify-between gap-2">
        <h4 class="font-semibold text-sm">${esc(r.title)}</h4>${f.blocked && f.rule === 'scanned-images' ? chip('amber', 'Waits') : f.blocked ? f.from ? chip('amber', `Blocks from ${shortDay(f.from)}`) : chip('red', 'Blocks') : chip('amber', 'Reports')}</div>
        <p class="text-sm text-slate-400 mt-1">${esc(r.why)}</p>${f.detail ? `<p class="text-sm text-slate-200 mt-2 break-words">${esc(f.detail)}</p>` : ''}<p class="text-sm text-emerald-300 mt-2 break-words ${fix ? 'hidden' : ''}"><span class="font-semibold">Fix:</span> ${esc(r.fix)}</p>${fix ? fix.changes.filter(c => c.rule === f.rule).map(fixLine).join('') : ''}${askException(w, f)}</div>`; }).join('') || `<p class="text-sm text-slate-400 mt-3">${w.allowed?.length ? 'This app meets every other rule you chose.' : 'This app meets every rule you chose.'}</p>`}</div>${allowed(w)}
      ${fix ? patchView(fix) : ''}${running(w)}${networking(w)}
      ${(state.choices.strictness !== 'Audit Only' || state.choices.runtime === 'Block' || state.choices.network !== 'Off') && (listed || w.blocked || state.choices.network !== 'Off' || w.runtime?.some(g => g.mode === 'Block')) ? `<button data-do="audit" data-ns="${esc(w.namespace)}" class="btn-soft mt-4">${listed ? `Follow the normal rules in ${esc(w.namespace)}` : `Only report in ${esc(w.namespace)} for now`}</button>` : ''}
    </div></div>` : '<p class="text-sm text-slate-400 mb-5">There are no apps to test. The rules will apply to new ones.</p>')
    + exceptions() + imageFacts();
  const parts = { apps, links: trial() + links() + (state.choices.network === 'Off' ? '' : connections()) + identity(), infra: infrastructure() };
  const some = Object.keys(parts).filter(k => parts[k]), all = state.part === 'all' && some.length > 1, on = parts[state.part] ? state.part : 'apps';
  const tab = (k, here) => `<button data-do="part" data-i="${k}" ${here ? 'aria-current="true"' : ''} class="px-4 py-2 rounded-xl border text-sm ${here ? 'bg-cyan-500/10 border-cyan-500/40 text-cyan-100' : 'border-slate-800 text-slate-300 hover:bg-slate-800/60'}">${PARTS[k]}</button>`;
  return heading('What would change?', 'We tested every app against the exact rules Kyverno will use. Nothing has changed yet.', side)
    + (some.length > 1 ? `<nav aria-label="Parts of the preview" class="flex flex-wrap gap-2 mb-6">${some.map(k => tab(k, !all && k === on)).join('')}${tab('all', all)}</nav>` : '')
    + (all ? some.map(k => parts[k]).join('') + notices() : parts[on]);
}

const PARTS = { apps: 'Your apps', links: 'Connections', infra: 'Your infrastructure', all: 'Everything' };

// What nobody can know from the settings, and what changes at once. It's next to the button that turns the rules on.
function notices() {
  const p = state.plan, c = state.choices, one = p.unlocked?.length === 1, l = [];
  if (c.runtime === 'Block') l.push('Nobody can tell everything an app does from its settings. For important apps, choose “Watch first”, let them work for a while, then come back and choose “Block”.');
  if (p.unlocked?.length) l.push(`Kyverno has an exception for ${count(p.unlocked.length, 'of these rules', 'of these rules')}: ${esc(p.unlocked.map(id => p.rules.find(r => r.id === id)?.title || id).join(', '))}. Kubernetes doesn’t know Kyverno’s exceptions and would refuse those pods, so only Kyverno follows ${one ? 'that rule' : 'those'}. To lock ${one ? 'it' : 'them'} too, delete the exception and make one in step 4.`);
  if (c.network !== 'Off' && !c.trial) l.push(`Network limits also apply to apps that are already running, as soon as you turn them on. We can’t see connections whose address is kept in a Secret or inside an image. ${denies() ? 'Databases and services outside the cluster are cut off too, unless you allow them in step 4. After turning it on, we watch your apps for 40 seconds, and put everything back if one breaks. If something stops working later' : 'If something stops working'}, use Undo.`);
  if (c.signedPlaces.length && c.images !== 'Off' && c.strictness !== 'Audit Only') l.push('Kyverno reads each signature from your registry. While it can’t reach the registry, those apps can’t start or restart.');
  if (c.exploited !== 'Off') l.push(`An image is refused ${c.exploited === 'Now' ? 'as soon as' : 'two weeks after'} your scanner finds a vulnerability in it that’s being exploited, also at a restart. The watcher from step 7 keeps that list up to date. Without it, the list stays as it is today.`);
  if (scanNotice()) l.push(scanNotice());
  if (c.mesh !== 'Off') l.push(`${state.overview.mesh}’s rules work at once, also on running apps. We can’t see calls whose address is kept in a Secret or inside an image. We watch your apps for 40 seconds afterwards, and put everything back if one breaks.${c.trial ? ' The trial is only for the network limits, so these would be real.' : ''}`);
  return l.length ? `<div class="mb-5 p-5 rounded-xl bg-amber-500/10 border border-amber-500/30" id="notices"><h3 class="font-semibold text-amber-100">Before you turn it on</h3>
    <ul class="mt-2 space-y-2 list-disc pl-5 text-sm text-amber-200">${l.map(x => `<li class="break-words">${x}</li>`).join('')}</ul></div>` : '';
}

// Step 5: turn it on. While that runs, it shows every step.
function apply() {
  const p = state.plan;
  if (!p) return '';
  const done = state.applied === p.digest;
  const color = { ok: 'text-emerald-400', error: 'text-rose-300', info: 'text-slate-300' };
  return heading(done ? 'Your rules are on' : 'Ready to turn it on?', done ? 'Kyverno now checks every new or changed pod outside system namespaces.' + (state.choices.runtime === 'Off' ? '' : ` ${state.overview.keeperName} starts within seconds.`) + (state.choices.network === 'Off' ? '' : ' The network limits are on too.') + (state.choices.mesh === 'Off' ? '' : ' So are Istio’s rules.')
      : blockedNow() ? `${count(blockedNow(), 'app')} would be blocked the next time a pod starts.` : blockedLater() ? `${count(blockedLater(), 'app')} would be blocked later. The preview shows from which day.` : waitCount() ? `${waitText()} the next time a pod starts.` : 'No current app would be blocked.', done ? chip('green', 'On') : '')
    + (done || state.percent ? '' : notices()) + `<div class="flex flex-wrap gap-3 mb-5">${done ? '' : '<button data-do="apply" class="btn-main">Turn on these rules</button>'}
      ${state.canUndo ? '<button data-do="undo" class="btn-risk">Undo</button>' : ''}<button data-do="yaml" class="btn-soft">View YAML</button></div>
    <div role="progressbar" aria-label="Progress" aria-valuenow="${state.percent}" class="w-full h-2 bg-slate-800 rounded-full overflow-hidden mb-4"><div class="h-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all" style="width:${state.percent}%"></div></div>
    <div class="panel p-4 font-mono text-xs min-h-[220px] space-y-1.5">${state.log.map(l => `<div class="${color[l.level]}">${esc(l.message)}</div>`).join('') || '<span class="text-slate-400">Progress will appear here.</span>'}</div>
    <p class="text-xs text-slate-400 mt-3">If a step fails, everything is put back. Undo also restores any rules this wizard set before.</p>`;
}

const OUTCOME = {
  blocked: ['green', 'Blocked'], 'blocked-by-other': ['green', 'Blocked by something else'], reported: ['amber', 'Reported, not blocked'],
  allowed: ['red', 'Not stopped'], absent: ['grey', 'Not possible here'], invalid: ['grey', 'Test not valid'], 'not-tested': ['grey', 'Not tested'],
};

// Step 6: attack it. This is for apps that start.
function prove() {
  return heading('Would it stop an unsafe app?', 'We ask your cluster to start harmless test pods that break one rule each. Every check runs, but no pod is created.',
    `<button data-do="prove" class="btn-main">${state.proof ? 'Run again' : 'Run test attacks'}</button>`)
    + (state.proof ? `<div class="space-y-3">${state.proof.map(p => `<div class="panel p-4"><div class="flex flex-wrap items-center justify-between gap-2">
      <h3 class="font-semibold text-sm">${esc(p.name)}</h3>${chip(...OUTCOME[p.outcome])}</div><p class="text-sm text-slate-400 mt-1 break-words">${esc(p.detail)}${p.namespace ? ` Tested in <span class="font-mono">${esc(p.namespace)}</span>.` : ''}</p></div>`).join('')}</div>`
      : '<div class="panel p-8 text-center text-sm text-slate-400">For each namespace we test, a harmless pod must be accepted first. Otherwise a refusal would prove nothing.</div>')
    + proveRuntime() + proveNetwork();
}

// Step 6, for programs inside running apps.
function proveRuntime() {
  const top = '<div class="mt-10 pt-8 border-t border-slate-800">', mode = state.choices.runtime;
  if (mode !== 'Block') return top + heading('What about someone inside a running app?', mode === 'Off' ? 'Not tested. Protection for running apps is off. You can change that in step 3.'
    : 'Not tested. The limits only watch, so nothing would be blocked. Come back to step 4 later to see what it recorded.') + '</div>';
  return top + heading('Would it stop someone inside a running app?', 'This runs a few harmless commands inside one pod of each protected app, such as opening a shell and copying a small tool to /tmp. The copy is deleted afterwards.',
    `<button data-do="proveRuntime" class="btn-main">${state.runtimeProof ? 'Run again' : 'Test my running apps'}</button>`)
    + byApp(state.runtimeProof, 'No app has a blocking limit, so there was nothing to test.') + '</div>';
}

// Step 6, for connections between apps.
function proveNetwork() {
  const top = '<div class="mt-10 pt-8 border-t border-slate-800">';
  const mesh = state.choices.mesh !== 'Off';
  if (state.choices.trial && !mesh) return top + heading('What about connections between apps?', 'Not tested. The limits are only being tried out, so they refuse nothing. Step 4 shows how to see what they would refuse.') + '</div>';
  if (state.choices.network === 'Off' && !mesh) return top + heading('What about connections between apps?', 'Not tested. Network protection is off. You can change that in step 3.') + '</div>';
  return top + heading('Would it stop connections that don’t belong?', 'This starts one small pod in each protected namespace and one outside them. They try to connect to your apps, but send nothing.' + (mesh ? ' For the mesh, they call a test pod instead of your apps, once without encryption and once as another app in the mesh.' : '') + ' All of them are deleted afterwards.',
    `<button data-do="proveNetwork" class="btn-main">${state.networkProof ? 'Run again' : 'Test the network'}</button>`)
    + byApp(state.networkProof, 'No namespace has a network limit, so there was nothing to test.') + '</div>';
}

// Results of tests, grouped by app.
function byApp(proofs, none) {
  if (!proofs) return '';
  if (!proofs.length) return `<p class="text-sm text-slate-400">${none}</p>`;
  const apps = Object.entries(Object.groupBy(proofs, p => p.namespace + (p.app ? '/' + p.app : '')));
  return `<div class="space-y-3">${apps.map(([app, ps]) => `<div class="panel p-4"><h3 class="font-mono text-sm text-cyan-300 break-all">${esc(app)}</h3>
      ${ps.map(p => `<div class="mt-3"><div class="flex flex-wrap items-center justify-between gap-2"><h4 class="font-semibold text-sm">${esc(p.name)}</h4>${chip(...OUTCOME[p.outcome])}</div>
        <p class="text-sm text-slate-400 mt-1 break-words">${esc(p.detail)}</p></div>`).join('')}</div>`).join('')}</div>`;
}

// Counts the results of all tests. What couldn't be tested never counts as stopped.
function tally() {
  const all = [...state.proof || [], ...state.runtimeProof || [], ...state.networkProof || []];
  const n = o => all.filter(p => o.includes(p.outcome)).length;
  return { stopped: n(['blocked', 'blocked-by-other']), tested: n(['blocked', 'blocked-by-other', 'reported', 'allowed']), run: all.length > 0, open: n(['reported', 'allowed']), untested: n(['not-tested', 'invalid']) };
}

// Step 7: the report, what to fix next, and how it stays true.
function finish() {
  const p = state.plan, t = tally(), on = p && state.applied === p.digest;
  if (!on) return heading('Nothing is turned on yet', 'Go back to step 5 to turn on your rules. Then this page shows your report.');
  const todo = p.results.filter(r => r.findings.some(f => f.rule !== 'scanned-images'));
  return heading('Your security report', `${state.overview.context}, ${new Date().toLocaleString()}`, '<button data-do="report" class="btn-soft">Download report</button>')
    + `<div class="grid grid-cols-2 md:grid-cols-4 gap-3 mb-6">
      ${tile('Test attacks stopped', t.run ? `${t.stopped} of ${t.tested}` : 'Not run', t.run ? `${t.untested} couldn’t be tested` : 'Go back to step 6', !t.run || t.open ? 'text-amber-400' : 'text-emerald-400')}
      ${tile('Apps with no problems', `${p.clean} of ${p.results.length}`, 'For the rules you chose')}
      ${tile('Apps to fix', todo.length, blockedNow() + blockedLater() ? `${blockedNow() + blockedLater()} would be blocked${blockedLater() ? ', now or later' : ''}` : waitCount() ? `${waitCount()} would wait for a scan` : 'None blocked', todo.length ? 'text-amber-400' : 'text-emerald-400')}
      ${tile('Rules on', p.rules.length, `${STRICT[state.choices.strictness]}. Running apps: ${state.choices.runtime.toLowerCase()}. Network: ${NETWORK[state.choices.network].toLowerCase()}. Service identity: ${MESH[state.choices.mesh].toLowerCase()}. Images: ${IMAGES[state.choices.images].toLowerCase()}. Exploited: ${EXPLOITED[state.choices.exploited].toLowerCase()}. New images: ${SCAN_FIRST[state.choices.scanFirst].toLowerCase()}`)}</div>
    ${keepIt()}
    <div class="panel divide-y divide-slate-800"><h3 class="label px-4 py-3">What to fix next</h3>
      ${todo.length ? '<div class="px-4 py-3 flex flex-wrap items-center justify-between gap-3"><p class="text-sm text-slate-300">The wizard can write most of this for you.</p><button data-do="step" data-i="4" class="btn-soft !py-1.5">Go to the fixes</button></div>' : ''}
      ${todo.map(r => `<div class="px-4 py-3"><div class="font-mono text-sm text-cyan-300">${esc(r.namespace)}/${esc(r.name)}</div>
        <ul class="mt-1 text-sm text-slate-400 list-disc pl-5">${r.findings.map(f => `<li>${esc(rule(f.rule).fix)}</li>`).join('')}</ul></div>`).join('') || '<p class="px-4 py-3 text-sm text-slate-400">Nothing. Every app meets the rules you chose.</p>'}</div>
    <p class="text-sm text-slate-400 mt-4">Not covered: ${uncovered().join(', ')}.</p>`;
}

// Take the setup along, so that a check can compare it with the cluster later.
function keepIt() {
  const name = state.savedTo.split(/[\\/]/).pop();
  return `<div class="panel p-5 mb-6"><div class="flex flex-wrap items-start justify-between gap-4"><div class="max-w-xl"><h3 class="font-semibold">Will this still be true in a month?</h3>
    <p class="text-sm text-slate-400 mt-1">Download it all, and keep it in Git: the policies, the tools’ versions, your fixes and your answers. Then one command tells you if a rule was removed or weakened, or if a new app isn’t covered.</p></div>
    <div class="flex flex-wrap gap-2"><button data-do="keep" class="btn-soft">${state.savedTo ? 'Save again' : 'Save on this computer'}</button><button data-do="exportZip" class="btn-main">Download everything</button></div></div>
    ${state.zipped ? `<p role="status" class="text-sm text-emerald-300 mt-4">Downloaded ${esc(state.zipped)}. Unpack it into your infrastructure repository, and commit it. Its README says how to apply it with kubectl, Argo CD or Flux. From that folder, run:</p>${command('diamondkube check')}` : ''}
    ${state.savedTo ? `<p role="status" class="text-sm text-emerald-300 mt-4 break-words">Saved to <span class="font-mono">${esc(state.savedTo)}</span>. From that folder, run:</p>${command('diamondkube check' + (name === 'diamondkube.yaml' ? '' : ' -file ' + name))}` : ''}
    <p class="text-xs text-slate-400 mt-3">There are no secrets in it, but it does show your apps’ names and what protects them.</p>
    ${proposeIt('setup')}
    ${watchIt()}
    ${state.savedTo ? exportIt() : ''}</div>`;
}
const command = text => `<pre class="mt-2 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap">${esc(text)}</pre>`;

// The watcher: how it's doing, or the form to start it.
function watchIt() {
  const w = state.watcher, a = state.alerts;
  if (!w) return '';
  const p = w.prometheus, box = html => `<div class="mt-5 pt-5 border-t border-slate-800"><h3 class="font-semibold">Hear about it when something changes</h3>${html}</div>`;
  if (w.installed && !a.change) {
    const fine = w.running && !w.failing && !w.waiting;
    const through = [...w.through, ...p.loaded && p.routed ? ['Prometheus'] : []];
    const say = !w.problem && (!w.checked || !w.told) ? ['text-slate-300', 'The watcher is starting. Its first message is on its way.']
      : !w.running ? ['text-rose-300', `The watcher isn’t working. ${w.problem || ''}`] : w.failing ? ['text-rose-300', 'The watcher runs, but its checks don’t work.']
      : w.waiting ? ['text-rose-300', `The watcher can’t send its messages. ${w.waiting === 1 ? '1 is' : w.waiting + ' are'} waiting.`]
      : !through.length ? ['text-amber-200', p.loaded ? 'The watcher runs, and Prometheus has its alerts. But your Alertmanager sends them to nobody.' : 'The watcher runs. Prometheus hasn’t loaded its alerts yet.']
      : ['text-emerald-300', `The watcher checks every minute, and tells you through ${through.join(' and ')}.`];
    return box(`<p role="status" class="text-sm ${say[0]} mt-2 break-words">${esc(say[1])}</p>
      ${w.running ? `<p class="text-xs text-slate-400 mt-1">Last check: ${esc(new Date(w.checked).toLocaleTimeString())}. ${w.broken ? count(w.broken, 'protection isn’t', 'protections aren’t') + ' working.' : 'All your rules are in place.'} ${p.loaded && p.routed ? 'If it stops, Prometheus tells you.' : 'If it stops, its daily summary doesn’t come.'}</p>` : ''}
      ${w.running ? `<p class="text-xs text-slate-400 mt-1">${w.ears.length ? `It hears of refused connections from ${esc(w.ears.join(' and '))}.` : `It doesn’t hear of refused connections. ${esc(w.deaf)}`}</p>` : ''}
      ${fine ? '' : '<pre class="mt-2 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap">kubectl logs -n diamondkube deployment/diamondkube-watcher</pre>'}
      <div class="flex flex-wrap gap-3 mt-3"><button data-do="watchLook" class="btn-soft !py-1.5">Look again</button><button data-do="watchChange" class="btn-soft !py-1.5">Change it</button><button data-do="watchStop" class="btn-soft !py-1.5">Remove it</button></div>`);
  }
  const field = (name, label, more = '') => `<label class="block text-xs text-slate-400">${label}<input name="alert-${name}" value="${esc(a[name])}" autocomplete="off" spellcheck="false" ${more} class="mt-1 w-full p-2 rounded-lg bg-obsidian-950 border border-slate-700 text-sm font-mono text-slate-100"></label>`;
  const way = (value, title) => `<label class="flex items-center gap-2 text-sm cursor-pointer"><input type="radio" name="alert-via" value="${value}" ${a.via === value ? 'checked' : ''} class="accent-cyan-400 w-4 h-4">${title}</label>`;
  return box(`<p class="text-sm text-slate-400 mt-1 max-w-xl">A small program in your cluster runs the check every minute. It tells you at once when protection stops working, an attack is blocked or a new pod is refused, and sends one summary a day. It can read, but it can’t change your apps or rules.</p>
    <div class="flex flex-wrap gap-x-6 gap-y-2 mt-4">${way('slack', 'Slack')}${way('email', 'Email, with Resend')}${p.found ? way('prometheus', 'Only Prometheus') : ''}</div>
    <div class="grid md:grid-cols-2 gap-3 mt-3">
      ${a.via === 'slack' ? `<div class="md:col-span-2">${field('slack', 'Webhook address. In Slack, make an app with an incoming webhook for one channel.', 'type="password" placeholder="https://hooks.slack.com/services/…"')}</div>` : ''}
      ${a.via === 'email' ? `<div class="md:col-span-2">${field('key', 'API key from Resend. One that can only send is enough.', 'type="password" placeholder="re_…"')}</div>${field('from', 'From an address on a domain that you verified with Resend', 'placeholder="diamondkube@example.com"')}${field('to', 'To, with commas between addresses', 'placeholder="you@example.com"')}` : ''}
      ${field('daily', 'Daily summary at', 'type="time" required')}</div>
    ${a.via === 'prometheus' ? `<p class="text-sm mt-3 ${p.routed ? 'text-slate-300' : 'text-amber-200'}">${p.routed ? `Your Alertmanager sends alerts to “${esc(p.route)}”.` : 'Your Alertmanager sends these alerts to nobody. Until you add a receiver, and a route that leads to it, you won’t hear anything.'}</p>`
      : p.found ? `<p class="text-sm text-slate-300 mt-3">We found Prometheus (${esc(p.name)}). It also gets an alert for when the watcher itself stops, and Grafana gets a dashboard.</p>`
      : p.why ? `<p class="text-sm text-slate-400 mt-3">We found Prometheus (${esc(p.name)}), but ${esc(p.why)}.</p>` : ''}
    <div class="flex flex-wrap items-center gap-3 mt-4">${a.via === 'prometheus' ? '' : '<button data-do="watchTest" class="btn-soft">Send a test message</button>'}<button data-do="watch" class="btn-main">${w.installed ? 'Update the watcher' : 'Start the watcher'}</button>${a.change ? '<button data-do="watchKeep" class="btn-soft">Cancel</button>' : ''}</div>
    ${a.tested ? `<p role="status" class="text-sm text-emerald-300 mt-3">Sent through ${esc(a.tested)}. Did it arrive?</p>` : ''}
    <p class="text-xs text-slate-400 mt-3">${w.installed ? 'Leave the address or key empty to keep the one that’s there. ' : ''}The address and key are kept in a Kubernetes Secret, and never in your saved setup or the export.</p>`);
}

// What the form about alerts asks for. It only sends the fields of the way that you picked.
const wish = () => {
  const a = state.alerts, zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return { slack: a.via === 'slack' ? a.slack : '', key: a.via === 'email' ? a.key : '', from: a.via === 'email' && a.key ? a.from : '', to: a.via === 'email' && a.key ? a.to : '', daily: a.daily, zone };
};
const loadWatcher = async () => { state.watcher = await call('watcher', null, 'GET'); };

// Everything as files, for an infrastructure repository.
function exportIt() {
  const x = state.exported, by = s => x.files.filter(f => f.state === s), edited = x ? by('edited') : [];
  const todo = x ? x.files.filter(f => f.state !== 'same') : [];
  const LABEL = { new: ['green', 'New'], changed: ['amber', 'Changed'], gone: ['red', 'Removed'], edited: ['red', 'Edited by someone'] };
  return `<div class="mt-5 pt-5 border-t border-slate-800"><div class="flex flex-wrap items-start justify-between gap-4"><div class="max-w-xl"><h3 class="font-semibold">Write it into your infrastructure repository</h3>
    <p class="text-sm text-slate-400 mt-1">The same files, in a folder on this computer. You see first what would change, and it never overwrites your edits.</p></div>
    <button data-do="export" class="btn-soft">${x ? 'Look again' : 'See the files'}</button></div>
    ${!x ? '' : x.written ? `<p role="status" class="text-sm text-emerald-300 mt-4 break-words">Written to <span class="font-mono">${esc(x.path)}</span>. Look at the changes, then commit them. For another folder: <span class="font-mono">diamondkube export FOLDER</span></p>`
      : !todo.length ? `<p role="status" class="text-sm text-emerald-300 mt-4 break-words">Nothing changed since your last export to <span class="font-mono">${esc(x.path)}</span>.</p>`
      : `<ul class="mt-4 max-h-64 overflow-y-auto rounded-lg border border-slate-800 divide-y divide-slate-800" tabindex="0" aria-label="Files">${todo.map(f => `<li class="flex items-center justify-between gap-3 px-3 py-2"><span class="font-mono text-xs text-slate-300 min-w-0 break-all">${esc(f.path)}</span>${chip(...LABEL[f.state])}</li>`).join('')}</ul>
        ${edited.length ? `<p class="text-sm text-amber-200 mt-3">Someone else wrote or changed ${count(edited.length, 'file', 'files')}. DiamondKube won’t overwrite that. Move ${edited.length === 1 ? 'it' : 'them'} away, then look again.</p>`
          : `<button data-do="exportNow" class="btn-main mt-4">Write ${count(todo.length, 'file', 'files')}</button><p class="text-xs text-slate-400 mt-2 break-words">To ${esc(x.path)}</p>`}`}</div>`;
}

const uncovered = () => [...state.choices.runtime === 'Off' ? ['what happens inside running apps'] : state.choices.runtime === 'Watch' ? ['blocking anything inside running apps'] : ['attacks inside running apps that aren’t on our list'], ...state.choices.network === 'Off' ? ['connections between apps'] : state.choices.network === 'Cloud' ? ['connections between apps, other than to the cloud’s credentials'] : state.choices.network === 'App' ? [...state.plan.network.some(n => !n.apps?.length) ? ['connections inside some namespaces'] : [], 'connections of the cluster’s own namespaces', 'data hidden in name lookups'] : state.choices.network === 'Deny' ? ['connections inside a namespace', 'connections of the cluster’s own namespaces', 'data hidden in name lookups'] : ['connections inside a namespace, or out to the internet'], ...state.choices.mesh === 'Off' ? ['who a caller really is'] : state.choices.mesh === 'Encrypt' ? ['which service may call which'] : ['calls between apps of one namespace'], ...state.choices.images === 'Off' ? ['who made your images'] : [state.choices.signedPlaces.length ? 'signatures of images you didn’t mark as yours' : 'image signatures'], ...state.overview?.scanner ? ['vulnerabilities that your scanner doesn’t know, or in images it can’t open'] : ['known vulnerabilities in your images'], ...state.choices.exploited === 'Off' || state.choices.scanFirst === 'On' ? [] : ['a new image, until your scanner has looked at it']];

// The report of step 7 as a file.
function reportText() {
  const p = state.plan, t = tally();
  return `# Security report: ${state.overview.context}\n\n${new Date().toISOString()}\n\n- Profile: ${state.choices.profile}\n- Strictness: ${STRICT[state.choices.strictness]}\n- Rules on: ${p.rules.length}\n- Running apps: ${state.choices.runtime}\n- Network: ${NETWORK[state.choices.network]}\n- Service identity: ${MESH[state.choices.mesh]}\n- Images: ${IMAGES[state.choices.images]}${mustSign() && state.choices.proofs.length && state.signer !== 'notary' ? `, with proof of ${state.choices.proofs.map(k => PROOFS[k][0].toLowerCase()).join(' and ')}` : ''}\n- Exploited vulnerabilities: ${EXPLOITED[state.choices.exploited]}\n- New images: ${SCAN_FIRST[state.choices.scanFirst]}\n`
    + `- Test attacks stopped: ${t.run ? `${t.stopped} of ${t.tested} (${t.untested} couldn’t be tested)` : 'not run'}\n\n## Test attacks\n\n${(state.proof || []).map(a => `- ${a.name}: ${OUTCOME[a.outcome][1]}`).join('\n') || 'Not run.'}\n`
    + (state.networkProof?.length ? `\n## Test connections\n\n${state.networkProof.map(a => `- ${a.namespace}${a.app ? '/' + a.app : ''}, ${a.name}: ${OUTCOME[a.outcome][1]}`).join('\n')}\n` : '')
    + (state.runtimeProof?.length ? `\n## Test attacks inside running apps\n\n${state.runtimeProof.map(a => `- ${a.namespace}/${a.app}, ${a.name}: ${OUTCOME[a.outcome][1]}`).join('\n')}\n` : '')
    + `\n## Apps to fix\n\n${p.results.filter(r => r.findings.length).map(r => `- ${r.namespace}/${r.name} (${r.kind})\n${r.findings.map(f => `  - ${rule(f.rule).title}. ${f.detail ? f.detail + ' ' : ''}${rule(f.rule).fix}`).join('\n')}`).join('\n') || 'None.'}\n`
    + `\n## Not covered\n\n${uncovered().map(u => `- ${u}`).join('\n')}\n`;
}

// Gives you a text, or a whole file, as a download.
function save(name, text) {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text]));
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

const VIEWS = [connect, check, choose, preview, apply, prove, finish];
const LOAD = {
  0: ['Looking at every side of your cluster…', async () => { [state.diamond, state.contexts] = await Promise.all([call('diamond', null, 'GET'), call('contexts', null, 'GET').catch(() => null)]); state.facet = state.diamond.first || state.diamond.facets[0].id; }],
  1: ['Reading your cluster…', async () => { state.overview = await call('overview', null, 'GET'); if (!state.overview.lock) state.choices.lock = 'Off'; if (!state.file) await useSaved(); }],
  2: ['Checking…', async () => { [state.checks] = await Promise.all([call('check', null, 'GET'), loadRetired()]); }],
  4: ['Testing every app against the rules…', () => Promise.all([loadPlan(), loadLearned()])],
  7: ['Looking for the watcher…', loadWatcher],
};

// Starts from the answers of an earlier save, if there is one for this cluster.
async function useSaved() {
  state.file = await call('saved', null, 'GET');
  if (state.file.answers) useAnswers();
  if (state.file.moved) startMove(state.file.path, state.file.moved);
}

// Takes over the answers in state.file.
function useAnswers() {
  state.plan = null;
  state.reached = Math.min(state.reached, 3);
  state.choices = Object.assign(structuredClone(FIRST_CHOICES), state.file.answers);
  state.choices.mesh ||= 'Off';
  state.choices.exploited ||= 'Off';
  state.choices.scanFirst ||= 'Off';
  state.choices.lock ||= 'Off';
  openSigner();
}

// Starts from the answers in a file that you picked. It can be any earlier download.
const openSetup = file => file && run('Reading your setup…', async () => {
  const r = await fetch('api/open', { method: 'POST', headers: { 'X-DiamondKube-Token': token }, body: file }), v = await r.json();
  if (!r.ok) throw new Error(v.error);
  if (v.moved) return startMove(file.name, v.moved);
  state.moving = null;
  state.file = { path: file.name, answers: v.answers };
  useAnswers();
});

// Asks for a .zip, and gives it to you as a download.
async function getZip(path, name) {
  const r = await request(path, {});
  if (!r.ok) throw new Error((await r.json()).error);
  save(name + '.zip', await r.blob());
  return name + '.zip';
}

// Computes the preview. Results of tests are dropped if it differs from what was applied.
async function loadPlan() {
  state.plan = await call('plan', answers());
  state.fixes = state.fixesAt = proposal.fixes = proposal.setup = null;
  // Show the worst app first.
  const worst = state.plan.results.findIndex(r => r.blocked);
  if (worst >= 0) state.picked = worst;
  else if (!state.plan.results[state.picked]?.findings.length) state.picked = Math.max(0, state.plan.results.findIndex(r => r.findings.length));
  if (state.applied !== state.plan.digest) { state.proof = state.runtimeProof = state.networkProof = null; state.percent = 0; state.log = []; }
}

// Opens a step. You can go back anywhere, but only one step further than you've been.
function go(step) {
  if (state.busy || step > state.reached + 1) return;
  const gap = state.step === 3 && step > 3 && missing();
  if (gap) {
    state.error = gap; render(); scrollTo(0, 0);
    return;
  }
  state.step = step; state.reached = Math.max(state.reached, step); state.error = '';
  if (LOAD[step]) run(...LOAD[step]); else render();
  scrollTo(0, 0);
  $('content').focus({ preventScroll: true });
}

// Applies exactly the plan on the screen: the server compares its digest.
async function applyPlan() {
  state.log = []; state.percent = 0;
  const r = await request('apply', { choices: answers(), digest: state.plan.digest });
  if (!r.ok) throw new Error((await r.json()).error);
  forget();
  const end = await lines(r, e => { state.log.push(e); state.percent = e.percent; render(); });
  if (!end) throw new Error('The connection was lost. Open step 1 to see what is on now.');
  if (end.error) { state.percent = 0; throw new Error(end.error); }
  state.applied = state.plan.digest; state.canUndo = true; state.savedTo = state.zipped = ''; state.exported = null; state.proof = state.runtimeProof = state.networkProof = null;
}

// What Ask worked out under other rules is no longer true.
const forget = () => { ask.reach = ask.paths = ask.refused = ask.ai = ask.cloud = null; };

const ACTIONS = {
  ...ASK_ACTIONS,
  ...LINK_ACTIONS,
  ...LEARN_ACTIONS,
  ...PROPOSE_ACTIONS,
  ...RIGHTS_ACTIONS,
  ...FLEET_ACTIONS,
  ...CONTROL_ACTIONS,
  ...MOVE_ACTIONS, ...RETIRED_ACTIONS,
  ...RUN_ACTIONS,
  home: () => { state.holes = null; state.asks = false; go(0); },
  holes: () => { scrollTo(0, 0); run('Reading what your scanner found…', async () => { state.holes = await call('vulnerabilities', null, 'GET'); }); },
  leave: () => { state.holes = null; render(); scrollTo(0, 0); },
  facet: d => { state.facet = d.i; render(); },
  back: () => go(state.step - 1),
  next: () => go(state.step === 7 ? 3 : state.step + 1),
  step: d => { state.holes = null; state.asks = false; go(+d.i); },
  recheck: () => run(...LOAD[2]),
  retry: () => state.asks && !state.step ? openAsk(ask.tab, true) : run(...LOAD[state.step]),
  pick: d => { state.picked = +d.i; render(); },
  audit: d => {
    const a = state.choices.auditNamespaces;
    state.choices.auditNamespaces = a.includes(d.ns) ? a.filter(n => n !== d.ns) : [...a, d.ns];
    const keep = state.picked;
    run('Updating the preview…', async () => { await loadPlan(); state.picked = keep; });
  },
  ask: d => { state.asking = { key: d.ns, why: '', days: '90' }; render(); document.querySelector('[name=exceptionWhy]')?.focus(); },
  unask: () => { state.asking = null; render(); },
  except: () => {
    const a = state.asking, w = state.plan.results[state.picked];
    if (a.why.trim().length < 10) { a.problem = 'Write a reason of at least 10 characters.'; render(); return document.querySelector('[name=exceptionWhy]').focus(); }
    const x = { namespace: w.namespace, account: w.account, images: w.images, rules: [a.key.split('/').pop()], why: a.why.trim() };
    if (a.days) x.until = new Date(Date.now() + a.days * 864e5).toISOString().slice(0, 10);
    state.choices.exceptions = [...(state.choices.exceptions || []), x];
    state.asking = null;
    replan();
  },
  unexcept: d => {
    const x = JSON.stringify(state.plan.exceptions[d.i]);
    state.choices.exceptions = state.plan.choices.exceptions.filter(y => JSON.stringify(y) !== x);
    replan();
  },
  refuse: d => { const x = state.plan.exceptions[d.i]; state.choices.refused = [...new Set([...(state.choices.refused || []), `${x.namespace}/${x.tool}`])]; replan(); },
  unrefuse: d => { state.choices.refused = state.choices.refused.filter(r => r !== d.ns); replan(); },
  trial: () => { state.choices.trial = !state.choices.trial; replan(); },
  outside: d => {
    const a = state.choices.outside || [];
    state.space = d.ns; // stays open while the preview changes
    state.choices.outside = a.includes(d.ns) ? a.filter(n => n !== d.ns) : [...a, d.ns];
    const keep = state.picked;
    run('Updating the preview…', async () => { await loadPlan(); state.picked = keep; });
  },
  system: d => {
    const a = state.choices.system || [];
    state.space = d.ns;
    state.choices.system = a.includes(d.ns) ? a.filter(n => n !== d.ns) : [...a, d.ns];
    const keep = state.picked;
    run('Updating the preview…', async () => { await loadPlan(); state.picked = keep; });
  },
  site: d => {
    const a = sitesAt(d.ns);
    nameSites(d.ns, a.includes(d.site) ? a.filter(s => s !== d.site) : [...a, d.site]);
  },
  addSite: d => {
    const box = [...document.querySelectorAll('input[name=site]')].find(i => i.dataset.ns === d.ns);
    const s = cleanSite(box.value);
    if (!s) return box.focus();
    nameSites(d.ns, [...sitesAt(d.ns), s]);
  },
  auditReport: () => run('Trying dangerous pods…', async () => { state.report = await call('report', null, 'GET'); }),
  saveReport: d => {
    const html = d.kind === 'html', a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([html ? state.report.page : JSON.stringify(state.report.report, null, 2) + '\n'], { type: html ? 'text/html' : 'application/json' }));
    a.download = `diamondkube-report.${d.kind}`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 60000);
  },
  addRange: () => {
    const box = document.querySelector('input[name=range]'), r = box.value.trim();
    if (!r) return box.focus();
    setRanges([...new Set([...(state.choices.kubernetesRanges || []), r])]);
  },
  dropRange: d => setRanges(state.choices.kubernetesRanges.filter(r => r !== d.i)),
  apply: () => run('Turning on your rules…', applyPlan),
  undo: () => run('Undoing…', async () => {
    const { warning } = await call('undo', {});
    forget();
    const log = [{ level: 'ok', message: 'Undone. Your cluster has the rules it had before.' }];
    if (warning) log.push({ level: 'error', message: warning });
    if (state.savedTo) log.push({ level: 'info', message: `${state.savedTo} still describes the rules you undid. Restore the earlier version from Git.` });
    Object.assign(state, { applied: null, canUndo: false, savedTo: '', zipped: '', exported: null, proof: null, runtimeProof: null, networkProof: null, percent: 0, log });
  }),
  remove: () => confirm('Remove every policy this wizard made in this cluster? This also removes the watcher and the learner. What it learned stays.') && run('Removing…', async () => {
    const { warning } = await call('remove', {});
    forget();
    Object.assign(state, { applied: null, canUndo: false, proof: null, runtimeProof: null, networkProof: null, percent: 0, log: [] });
    await LOAD[1][1]();
    if (warning) alert(warning);
  }),
  exportZip: () => run('Packing your setup…', async () => { state.zipped = await getZip('export-zip', 'diamondkube-infra'); }),
  keep: () => run('Saving…', async () => { state.savedTo = (await call('save', {})).path; state.exported = null; }),
  watchLook: () => run(...LOAD[7]),
  watchChange: () => { state.alerts.change = true; render(); },
  watchKeep: () => { state.alerts.change = false; render(); },
  watchTest: () => run('Sending…', async () => { state.alerts.tested = ''; state.alerts.tested = (await call('watcher-test', wish())).sent.join(' and '); }),
  watch: () => run('Starting the watcher…', async () => {
    state.watcher = await call('watcher', wish());
    Object.assign(state.alerts, { slack: '', key: '', tested: '', change: false });
    state.exported = null;
    // Its first message comes after its first full check.
    for (let i = 0; i < 30 && !state.watcher.told && !state.watcher.problem; i++) { await new Promise(r => setTimeout(r, 2000)); await loadWatcher(); }
  }),
  watchStop: () => confirm('Remove the watcher? Nothing will check your cluster by itself any more.') && run('Removing…', async () => { state.watcher = await call('watcher-remove', {}); state.exported = null; }),
  export: () => run('Comparing…', async () => { state.exported = await call('export', { write: false }); }),
  exportNow: () => run('Writing…', async () => { state.exported = await call('export', { write: true }); }),
  fixes: () => run('Looking inside your weak apps…', async () => { state.fixes = await call('fixes', answers()); proposal.fixes = null; state.fixesAt = null; state.fixesZip = ''; }),
  fixesZip: () => run('Packing…', async () => { state.fixesZip = await getZip('fixes-zip', 'diamondkube-fixes'); }),
  saveFixes: () => run('Saving…', async () => { state.fixesAt = await call('save-fixes', {}); }),
  retest: () => run(...LOAD[4]),
  prove: () => run('Running test attacks…', async () => { state.proof = await call('prove', {}); }),
  proveRuntime: () => run('Testing your running apps…', async () => { state.runtimeProof = await call('prove-runtime', {}); }),
  proveNetwork: () => run('Trying connections… This can take a minute.', async () => { state.networkProof = await call('prove-network', {}); }),
  copy: (_, button) => copy(button),
  part: ({ i }) => { state.part = i; render(); },
  yaml: () => { $('yaml-text').textContent = state.plan.yaml; $('yaml').showModal(); },
  download: () => save('diamondkube-policies.yaml', state.plan.yaml),
  report: () => save('diamondkube-report.md', reportText()),
};

// What someone typed or pasted, as a name or an address.
function cleanSite(text) {
  const typed = text.trim().toLowerCase(), s = /^[[\d]/.test(typed) ? typed : typed.replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/:443$/, '');
  return typed.startsWith('http://') && !s.includes(':') ? s + ':80' : s;
}

// Changes the websites of one namespace. A name that the server refuses isn't kept.
function nameSites(ns, sites) {
  const before = state.choices.sites, keep = state.picked;
  state.space = ns.split('/')[0];
  state.choices.sites = { ...before, [ns]: sites };
  run('Updating the preview…', async () => {
    try { await loadPlan(); } catch (e) { state.choices.sites = before; throw e; }
    state.picked = keep;
  });
}

document.addEventListener('keydown', e => {
  if (e.key === 'Enter' && e.target.name === 'range') ACTIONS.addRange();
  if (e.key === 'Enter' && e.target.name === 'site') ACTIONS.addSite(e.target.dataset);
  if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && e.target.name === 'ask-draft') { e.preventDefault(); ask.draft = e.target.value; sendQuestion(); }
});
document.addEventListener('click', e => {
  const b = e.target.closest('[data-do]');
  if (b && !b.disabled) ACTIONS[b.dataset.do](b.dataset, b);
});
document.addEventListener('change', e => {
  const { name, value, type, checked } = e.target;
  if (!name || name === 'site' || name === 'range' || e.target.form?.id === 'propose') return;
  if (name === 'rights-log') return readLog(e.target.files);
  if (name === 'cloud-export') return readExport(e.target.files);
  if (name.startsWith('move-')) return moveChanged(e.target);
  if (name === 'retired-pick') return retiredChanged(e.target.dataset.key, checked);
  if (name === 'setup') return openSetup(e.target.files[0]);
  if (name.startsWith('link-')) {
    live[name.slice(5)] = value.trim();
    if (name === 'link-to' || name === 'link-from') { live.problem = ''; render(); document.querySelector(`[name=${name}]`).focus({ preventScroll: true }); } // its ports, or a place outside
    return;
  }
  if (name.startsWith('ask-')) return askChanged(name, value, checked);
  if (name.startsWith('alert-')) { state.alerts[name.slice(6)] = value; state.alerts.tested = ''; if (type === 'radio') { render(); document.querySelector('[name=alert-via]:checked').focus({ preventScroll: true }); } return; }
  if (state.asking && name.startsWith('exception')) return void (state.asking[name === 'exceptionWhy' ? 'why' : 'days'] = value);
  const text = type !== 'radio' && type !== 'checkbox', c = state.choices;
  if (type === 'checkbox') c[name] = checked ? [...c[name], value] : c[name].filter(v => v !== value);
  else if (name === 'signer' || name === 'from' || name === 'branch') state[name] = value;
  else if (name === 'sandboxes') c.sandboxes = value === 'On' ? state.overview.sandboxes : [];
  else c[name] = value;
  if (name === 'network' && value === 'Off') c.trial = false;
  state.plan = null; state.error = '';
  state.reached = 3; // the old preview no longer applies
  if (text) return void ($('steps').innerHTML = steps()); // redrawing all would swallow a click on Next
  render();
  [...document.querySelectorAll(`input[name="${name}"]`)].find(i => i.value === value).focus({ preventScroll: true });
});

const LEVELS = ['Not there yet', 'Baseline', 'Intermediary', 'Zero trust'];
const LEVEL_COLOR = ['red', 'amber', 'cyan', 'green'];
const SHINE = { red: '#fb7185', amber: '#fbbf24', cyan: '#22d3ee', green: '#34d399', grey: '#64748b' };
const color = f => f.unknown ? 'grey' : LEVEL_COLOR[f.level];
const levelChip = f => chip(color(f), f.unknown ? 'Unknown' : LEVELS[f.level]);

// A diamond seen from above: one facet for each side of the protection, filled up to its level.
function gem(d) {
  const n = d.facets.length, at = (i, r) => { const a = (i / n) * 2 * Math.PI - Math.PI / 2 - Math.PI / n; return [150 + r * Math.cos(a), 150 + r * Math.sin(a)].map(v => v.toFixed(1)).join(','); };
  return `<svg viewBox="0 0 300 300" class="w-full max-w-[320px] mx-auto" role="img" aria-label="${esc(d.facets.map(f => `${f.title}: ${f.unknown ? 'unknown' : LEVELS[f.level]}`).join('. '))}">
    ${d.facets.map((f, i) => {
      const c = SHINE[color(f)], on = f.id === state.facet, ring = k => 52 + k * 31;
      const band = (from, to) => `${at(i, from)} ${at(i, to)} ${at(i + 1, to)} ${at(i + 1, from)}`;
      return `<g data-do="facet" data-i="${f.id}" class="cursor-pointer">${[0, 1, 2].map(k =>
        `<polygon points="${band(ring(k), ring(k + 1))}" fill="${c}" fill-opacity="${f.level > k ? .3 + k * .2 : .06}" stroke="#0a0f1c" stroke-width="1.5"/>`).join('')}
        <polygon points="${band(ring(0), ring(3))}" fill="none" stroke="${c}" stroke-opacity="${on ? 1 : .45}" stroke-width="${on ? 3 : 1}" stroke-linejoin="round"/></g>`;
    }).join('')}
    <polygon points="${d.facets.map((_, i) => at(i, 48)).join(' ')}" fill="#0a0f1c" stroke="${SHINE[LEVEL_COLOR[d.level]]}" stroke-width="2"/>
    <text x="150" y="146" text-anchor="middle" fill="#f1f5f9" font-size="22" font-weight="700">${d.facets.filter(f => f.level > 0).length}/${d.facets.length}</text>
    <text x="150" y="162" text-anchor="middle" fill="#94a3b8" font-size="10">reached</text><text x="150" y="174" text-anchor="middle" fill="#94a3b8" font-size="10">Baseline</text></svg>`;
}

const MARK = { good: ['text-emerald-400', '✓', 'Good'], gap: ['text-rose-400', '✕', 'Gap'], info: ['text-slate-400', 'i', 'Note'] };

// The page with every app's known vulnerabilities.
function vulnerabilities() {
  const v = state.holes, hot = v.apps.filter(a => a.exploited), blind = v.apps.filter(a => !a.scanned);
  const day = d => new Date(d).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
  const side = '<div class="flex gap-2"><button data-do="holes" class="btn-soft">Look again</button><button data-do="leave" class="btn-soft">Back to the diamond</button></div>';
  if (!v.scanner) return heading('Nothing scans your apps yet', 'Install a scanner first. The facet Vulnerabilities shows how.', side);
  const hole = h => `<li class="py-2.5"><div class="flex flex-wrap items-center gap-2"><span class="font-mono text-sm text-rose-200">${esc(h.id)}</span>${h.ransom ? chip('red', 'Used for ransomware') : ''}</div>
    <p class="text-sm text-slate-200 mt-0.5 break-words">${esc(h.name)}</p><p class="text-xs text-slate-400 mt-0.5 break-words">Known to be exploited since ${day(h.added)}. In ${esc(h.package)} ${esc(h.installed)}. ${h.fixed ? `Fixed in ${esc(h.fixed)}.` : 'No fixed version is known yet.'}</p></li>`;
  const image = i => i.holes.length ? `<div class="mt-4"><p class="font-mono text-xs text-cyan-300 break-all">${esc(i.image)}</p><ul class="mt-1 divide-y divide-slate-800">${i.holes.map(hole).join('')}</ul>
    ${i.newer ? `<div class="mt-2 p-3 rounded-lg bg-obsidian-900 border border-slate-800">${i.newer.image ? `<p class="text-xs text-slate-400">Try this one. Your scanner looks at it once it runs.</p><p class="font-mono text-sm text-emerald-300 break-all mt-1">${esc(i.newer.image)}</p>` : ''}<p class="text-sm text-slate-300 ${i.newer.image ? 'mt-1' : ''} break-words">${esc(i.newer.why)}</p></div>` : ''}</div>` : '';
  const urgent = a => `<div class="panel p-5"><div class="flex flex-wrap items-start justify-between gap-2"><div class="min-w-0"><h4 class="font-mono font-bold break-all">${esc(a.name)}</h4><p class="text-xs text-slate-400 mt-0.5">${esc(a.namespace)} · ${esc(a.kind)}</p></div>
      ${a.outside ? chip('red', 'Reachable from outside') : chip('grey', 'We see no way in from outside')}</div>
    ${a.images.map(image).join('')}
    <div class="mt-4 pt-4 border-t border-slate-800"><h5 class="label">If someone gets in</h5>${a.stops.length ? `<ul class="mt-2 text-sm text-slate-300 list-disc pl-5">${a.stops.map(s => `<li>${esc(s)}</li>`).join('')}</ul>` : '<p class="text-sm text-amber-200 mt-2">None of DiamondKube’s protections would hold them back in this app.</p>'}</div>
    ${a.managed ? `<p class="text-sm text-slate-400 mt-3">${esc(a.managed)}</p>` : ''}</div>`;
  return heading(hot.length ? `${count(hot.length, 'app has', 'apps have')} a vulnerability that attackers use` : blind.length === v.apps.length ? 'No app is scanned yet' : 'Nothing here is known to be exploited', `${v.scanner} scanned your images. We put first what’s on the US government’s list of ${v.listed} exploited vulnerabilities, from ${day(v.list)}. Then what has a fix, and what people outside can reach.`, side)
    + (v.old ? `<p class="mb-5 p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 text-sm text-amber-200 break-words">${esc(v.old)}</p>` : '')
    + (blind.length ? `<p class="mb-5 p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 text-sm text-amber-200 break-words">We know nothing about ${count(blind.length, 'app')}, because not every image is scanned: ${esc(blind.map(a => a.name).join(', '))}.</p>` : '')
    + (hot.length ? `<h3 class="label mb-3">Update these first</h3><div class="space-y-4 mb-7">${hot.map(urgent).join('')}</div>` : '')
    + `<h3 class="label mb-3">Every app</h3><div class="panel divide-y divide-slate-800">${v.apps.map(a => `<div class="px-4 py-3 flex flex-wrap items-center justify-between gap-2"><div class="min-w-0"><span class="font-mono text-sm break-all">${esc(a.name)}</span> <span class="text-xs text-slate-400 ml-1">${esc(a.namespace)}</span></div>
      <div class="flex flex-wrap items-center gap-2">${a.outside ? chip('grey', 'Reachable from outside') : ''}${a.exploited ? chip('red', `${a.exploited} exploited`) : ''}${a.serious ? chip('amber', `${a.serious} serious, with a fix`) : ''}${!a.scanned ? chip('grey', 'Not scanned') : a.exploited || a.serious ? '' : chip('green', 'Nothing urgent')}</div></div>`).join('') || '<p class="px-4 py-3 text-sm text-slate-400">No apps found.</p>'}</div>
    <p class="text-xs text-slate-400 mt-3">“Serious” means critical or high. Reachable from outside only counts what we can see: services and web routes.</p>`;
}

// The home screen: the diamond, and the facet that you clicked.
function home() {
  if (state.asks) return askView();
  if (state.holes) return vulnerabilities();
  const d = state.diamond;
  if (!d) return heading('Your cluster, from every side', 'DiamondKube only reads here. Nothing changes.');
  const f = d.facets.find(x => x.id === state.facet), first = d.facets.find(x => x.id === d.first);
  const headline = d.level ? `Your cluster is at ${LEVELS[d.level]}` : 'Your cluster isn’t at Baseline yet';
  const command = c => `<pre tabindex="0" class="mt-3 p-3 rounded-lg bg-obsidian-900 border border-slate-800 text-xs font-mono text-cyan-200 whitespace-pre-wrap [overflow-wrap:anywhere]">${esc(c)}</pre>`;
  const step = s => `<p class="text-sm text-slate-200">${esc(s.text)}</p>${s.risk ? `<p class="text-sm text-amber-200 mt-2"><span class="font-semibold">Careful:</span> ${esc(s.risk)}</p>` : ''}
    ${s.command ? command(s.command) : ''}${s.wizard ? '<button data-do="step" data-i="1" class="btn-main mt-4">Open the wizard</button>' : ''}${s.page ? `<button data-do="asks" data-i="${esc(s.page)}" class="btn-main mt-4">Open “${TABS[s.page]}”</button>` : ''}`;
  return heading(headline, 'A diamond is only as good as its worst facet, so your cluster has the level of its weakest one. This only read your cluster.',
    '<div class="flex flex-wrap gap-2"><button data-do="retry" class="btn-soft">Look again</button><button data-do="asks" class="btn-soft">Ask</button><button data-do="step" data-i="1" class="btn-main">Open the wizard</button></div>')
    + (first ? `<button data-do="facet" data-i="${first.id}" class="block w-full text-left panel p-4 mb-5 hover:border-cyan-500/50"><span class="label">Do this first</span>
      <span class="block font-semibold mt-1">${esc(first.title)}: ${esc(first.next.text)}</span></button>` : '')
    + `<div class="grid grid-cols-1 md:grid-cols-5 gap-5"><div class="md:col-span-2 min-w-0">${gem(d)}
      <ul class="mt-4 space-y-1.5">${d.facets.map(x => `<li><button data-do="facet" data-i="${x.id}" ${x.id === state.facet ? 'aria-current="true"' : ''}
        class="w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg border text-sm text-left ${x.id === state.facet ? 'bg-slate-800/70 border-cyan-500/50' : 'border-transparent hover:bg-slate-800/50'}"><span class="min-w-0">${esc(x.title)}</span>${levelChip(x)}</button></li>`).join('')}</ul></div>
      <div class="md:col-span-3 panel p-5 min-w-0 self-start"><div class="flex flex-wrap items-center justify-between gap-2"><h3 class="font-bold text-lg">${esc(f.title)}</h3>${levelChip(f)}</div>
        <p class="text-sm text-slate-400 mt-1">${esc(f.why)}</p>
        ${f.unknown ? `<p class="text-sm text-slate-200 mt-4 break-words">${esc(f.unknown)} It doesn’t count as protected.</p>` : ''}
        ${f.facts.length ? `<h4 class="label mt-5">What we saw</h4><ul class="mt-2 space-y-2">${f.facts.map(x => `<li class="flex gap-2.5 text-sm text-slate-200"><span class="font-bold w-3 shrink-0 text-center ${MARK[x.kind][0]}" role="img" aria-label="${MARK[x.kind][2]}">${MARK[x.kind][1]}</span><span class="min-w-0 break-words">${esc(x.text)}</span></li>`).join('')}</ul>` : ''}
        ${f.id === 'vulnerabilities' && f.facts.some(x => x.kind === 'good') ? '<button data-do="holes" class="btn-soft mt-4">See every app</button>' : ''}
        ${f.next ? `<div class="mt-5 pt-5 border-t border-slate-800"><h4 class="label mb-2">Next step</h4>${step(f.next)}</div>` : ''}
        <div class="mt-5 pt-5 border-t border-slate-800"><h4 class="label">The levels</h4><ol class="mt-2 space-y-2">${f.goals.map((g, i) => `<li class="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-sm ${f.level > i ? 'text-slate-200' : 'text-slate-400'}">${chip(f.level > i ? LEVEL_COLOR[i + 1] : 'grey', LEVELS[i + 1])}<span class="min-w-0">${esc(g)}</span>${i >= f.limit ? '<span class="text-xs text-slate-400">(DiamondKube can’t judge this yet)</span>' : ''}</li>`).join('')}</ol></div>
      </div></div>${overTime(d)}${production(d, step)}${auditors()}${fleetCard()}${controlCard()}`;
}

// How the levels changed: a bar for each side, and every change in words.
function overTime(d) {
  const l = d.history, day = t => new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' }), clock = t => new Date(t).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
  const card = inner => `<div class="panel p-5 mt-5" id="history"><h3 class="font-bold text-lg">Over time</h3>${inner}
    ${d.unkept ? `<p class="text-sm text-amber-200 mt-3 break-words">${esc(d.unkept)}</p>` : ''}</div>`;
  if (!l.length || !d.kept && !d.unkept && !l.some(c => c.from >= 0)) return card('<p class="text-sm text-slate-400 mt-1">Once you save your setup in the last step, DiamondKube notes here how each side gets better or worse. The watcher also does it while you’re away.</p>');
  const start = new Date(l[0].at).getTime(), now = Math.max(new Date(d.at).getTime(), start + 1000), at = t => (new Date(t).getTime() - start) / (now - start) * 100;
  const when = now - start < 2 * 864e5 ? t => `${day(t)}, ${clock(t)}` : day, word = n => n < 0 ? 'not known' : LEVELS[n];
  const bar = f => {
    const own = l.filter(c => c.facet === f.id);
    const parts = own.map((c, i) => ({ from: at(c.at), to: i + 1 < own.length ? at(own[i + 1].at) : 100, level: c.to, since: c.at, until: own[i + 1]?.at }));
    return `<div class="contents"><span class="col-span-2 sm:col-span-1 text-sm text-slate-300 sm:text-right">${esc(f.title)}</span><div class="relative h-6 rounded bg-slate-800/40 overflow-hidden">${parts.map(p =>
      `<span class="absolute inset-y-0 border-l-2 border-obsidian-950 flex items-center" title="${esc(`${f.title}: ${word(p.level)}, from ${when(p.since)} ${p.until ? 'to ' + when(p.until) : 'until now'}`)}" style="left:${p.from.toFixed(2)}%;width:${(p.to - p.from).toFixed(2)}%;background:${SHINE[LEVEL_COLOR[p.level]]}">${
        p.to - p.from > 18 ? `<span class="hidden sm:inline px-2 text-xs font-semibold text-obsidian-950 truncate">${word(p.level)}</span>` : ''}</span>`).join('')}</div><span class="justify-self-start">${levelChip(f)}</span></div>`;
  };
  const moves = l.filter(c => c.from >= 0).reverse(), name = id => d.facets.find(f => f.id === id)?.title || id;
  const row = c => `<li class="py-2.5 text-sm"><p class="text-slate-200"><span class="${c.to > c.from ? 'text-emerald-400' : 'text-rose-400'} font-bold" role="img" aria-label="${c.to > c.from ? 'Better' : 'Worse'}">${c.to > c.from ? '▲' : '▼'}</span>
    <span class="font-semibold">${esc(name(c.facet))}</span>: ${word(c.from)} → ${word(c.to)} <span class="text-slate-400">· ${when(c.at)}</span></p>${(c.why || []).map(w => `<p class="text-slate-400 mt-0.5 break-words">${esc(w)}</p>`).join('')}</li>`;
  return card(`<p class="text-sm text-slate-400 mt-1">${moves.length ? 'Each side, from the first look until now.' : `Nothing changed since the first look on ${when(l[0].at)}.`}</p>
    <div class="mt-4 grid grid-cols-[minmax(0,1fr)_auto] sm:grid-cols-[11rem_minmax(0,1fr)_auto] gap-x-3 gap-y-1 sm:gap-y-2 items-center" role="group" aria-label="The level of each side over time. The list below has every change.">${d.facets.map(bar).join('')}
      <span class="hidden sm:block"></span><span class="text-xs text-slate-400">${when(l[0].at)}</span><span class="text-xs text-slate-400">Now</span></div>
    ${moves.length ? `<ul class="mt-4 divide-y divide-slate-800">${moves.slice(0, 5).map(row).join('')}</ul>${moves.length > 5 ? `<details><summary class="text-sm text-cyan-300 cursor-pointer">Everything before that</summary><ul class="divide-y divide-slate-800">${moves.slice(5).map(row).join('')}</ul></details>` : ''}` : ''}
    ${d.kept ? `<p class="text-xs text-slate-400 mt-3 break-words">Kept in <span class="font-mono">${esc(d.kept)}</span>. Put it into Git with your setup, and your colleagues see it too.</p>` : d.unkept ? '' : '<p class="text-xs text-slate-400 mt-3">This is forgotten when DiamondKube stops, unless you save your setup in the last step.</p>'}`);
}

// A report to hand over. It opens in any browser, and the facts are there for programs too.
function auditors() {
  const r = state.report;
  return `<div class="panel p-5 mt-5" id="report"><div class="flex flex-wrap items-center justify-between gap-3"><div class="min-w-0 flex-1"><h3 class="font-bold text-lg">Report for an auditor</h3>
      <p class="text-sm text-slate-400 mt-1">We ask your cluster to start eleven kinds of dangerous pods in every namespace with apps, and one with an unknown image. It answers, but starts nothing. The report puts the answers next to the CIS Benchmark and two NIST standards.</p></div>
      <button data-do="auditReport" class="btn-soft">${r ? 'Measure again' : 'Make the report'}</button></div>
    ${r ? `<ul class="mt-4 divide-y divide-slate-800">${r.counts.map(x => `<li class="py-2.5 text-sm"><p class="font-semibold text-slate-100">${esc(x.name)}</p><p class="text-slate-300 mt-0.5">${esc(x.counts)}</p></li>`).join('')}</ul>
      <div class="flex flex-wrap gap-2 mt-3"><button data-do="saveReport" data-kind="html" class="btn-main">Save the report</button><button data-do="saveReport" data-kind="json" class="btn-soft">Save the facts as JSON</button></div>
      <p class="text-sm text-slate-400 mt-3">It says where your cluster is weak, so take care who gets it.</p>` : ''}</div>`;
}

// What a cluster needs before you rely on it. It doesn’t change the level.
function production(d, step) {
  const open = d.ready.filter(r => r.kind === 'gap').length;
  return `<div class="panel p-5 mt-5" id="ready"><div class="flex flex-wrap items-center justify-between gap-2"><h3 class="font-bold text-lg">Ready for production?</h3>${d.unknown ? chip('grey', 'Not known') : open ? chip('amber', `${open} to do`) : chip('green', 'Yes, as far as we can see')}</div>
    <p class="text-sm text-slate-400 mt-1">Does your protection survive a lost node or an upgrade? On a test cluster you can leave this. It doesn’t change the level.</p>
    ${d.unknown ? `<p class="text-sm text-slate-200 mt-4 break-words">${esc(d.unknown)}</p>` : ''}
    <ul class="mt-4 divide-y divide-slate-800">${d.ready.map(r => `<li class="py-3 flex gap-2.5 text-sm"><span class="font-bold w-3 shrink-0 text-center ${MARK[r.kind][0]}" role="img" aria-label="${MARK[r.kind][2]}">${MARK[r.kind][1]}</span><div class="min-w-0 flex-1"><p class="font-semibold text-slate-100">${esc(r.title)}</p><p class="text-slate-300 mt-0.5 break-words">${esc(r.text)}</p>
      ${r.next ? `<details class="mt-2"><summary class="text-cyan-300 cursor-pointer">What to do</summary><div class="mt-2">${step(r.next)}</div></details>` : ''}</div></li>`).join('')}</ul></div>`;
}

// The list of steps at the side.
function steps() {
  return STEPS.map(([title, text], i) => {
    const n = i + 1, on = n === state.step, done = n < state.step;
    return `<li class="shrink-0"><button data-do="step" data-i="${n}" ${on ? 'aria-current="step"' : ''} ${n > state.reached || state.busy ? 'disabled' : ''}
      class="w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-left border transition disabled:cursor-not-allowed ${on ? 'bg-cyan-500/10 border-cyan-500/40' : 'border-transparent enabled:hover:bg-slate-800/60 text-slate-400'}">
      <span class="w-7 h-7 rounded-lg flex items-center justify-center text-xs font-mono font-semibold shrink-0 ${on ? 'bg-cyan-500 text-obsidian-950' : done ? 'bg-emerald-500/20 text-emerald-400' : 'bg-slate-800'}">${done ? '✓' : n}</span>
      <span><span class="block text-sm font-medium">${title}</span><span class="hidden lg:block text-xs text-slate-400">${text}</span></span></button></li>`;
  }).join('');
}

const COPY = '<svg aria-hidden="true" viewBox="0 0 24 24" class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>';
const COPIED = '<svg aria-hidden="true" viewBox="0 0 24 24" class="w-4 h-4 text-emerald-300" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M5 13l4 4L19 7"/></svg>';

// Every command gets a button that copies it.
function extras() {
  for (const pre of $('content').querySelectorAll('pre')) {
    const box = document.createElement('div');
    box.className = 'relative';
    pre.replaceWith(box);
    pre.classList.add('!pr-11');
    box.append(pre);
    box.insertAdjacentHTML('beforeend', `<button data-do="copy" aria-label="Copy" title="Copy" class="absolute bottom-1.5 right-1.5 p-1.5 rounded-md text-slate-400 hover:text-white hover:bg-slate-800">${COPY}</button>`);
  }
}

// Puts the command above a button into your clipboard.
async function copy(button) {
  await navigator.clipboard.writeText(button.previousElementSibling.textContent);
  button.innerHTML = COPIED;
  $('announce').textContent = 'Copied';
  setTimeout(() => { button.innerHTML = COPY; }, 1500);
}

// Writes the page from the state. The button that you used keeps the focus, so the keyboard keeps working.
function render() {
  const active = document.activeElement?.dataset?.do && { ...document.activeElement.dataset };
  $('steps').innerHTML = steps();
  $('side').hidden = $('move').hidden = !state.step;
  $('main').className = `${state.step ? 'lg:col-span-9' : 'lg:col-span-12'} flex flex-col min-w-0`;
  const here = $('steps').querySelector('[aria-current]');
  if (here) $('steps').scrollLeft = here.offsetLeft - $('steps').offsetLeft - 16;
  const row = (k, v) => `<div class="flex justify-between gap-2"><dt class="text-slate-400">${k}</dt><dd class="text-slate-200">${esc(v)}</dd></div>`;
  $('summary').innerHTML = row('For', state.choices.profile) + row('Strictness', STRICT[state.choices.strictness])
    + row('Running apps', state.choices.runtime) + row('Network', NETWORK[state.choices.network]) + row('Identity', MESH[state.choices.mesh]) + row('Images', IMAGES[state.choices.images]) + row('Exploited', EXPLOITED[state.choices.exploited]) + row('New images', SCAN_FIRST[state.choices.scanFirst]) + row('Kyverno off', LOCK[state.choices.lock]) + (state.choices.sandboxes?.length ? row('Code from agents', 'Only in a sandbox') : '') + row('Rules', state.applied && state.applied === state.plan?.digest ? 'On' : state.applied ? 'On, with changes waiting' : 'Not applied here');
  const o = state.overview || state.diamond;
  $('cluster').textContent = o ? `${o.context} · ${o.version}` : 'Connecting…';
  const problem = state.error && `<div role="alert" class="mb-5 p-4 rounded-xl bg-rose-500/10 border border-rose-500/40 text-sm text-rose-200 flex flex-wrap items-center justify-between gap-3"><span class="break-words whitespace-pre-line min-w-0">${esc(state.error)}</span>
    ${LOAD[state.step] ? '<button data-do="retry" class="btn-soft !py-1.5">Try again</button>' : ''}</div>`;
  const working = state.busy && `<div class="mb-5 p-3 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-sm text-cyan-200">${esc(state.busy)}</div>`;
  $('content').innerHTML = (working || '') + (problem || '') + (state.step ? VIEWS[state.step - 1]() : home());
  extras();
  if ($('announce').textContent !== (state.busy || state.error)) $('announce').textContent = state.busy || state.error;

  $('yaml-button').hidden = !state.plan;
  $('back').disabled = !!state.busy;
  $('next').textContent = NEXT[state.step - 1] || '';
  $('next').disabled = !!state.busy || (state.step === 1 && (!state.overview || !!state.moving)) || (state.step === 4 && !state.plan) || (state.step === 5 && state.applied !== state.plan?.digest);
  if (state.busy) for (const b of $('content').querySelectorAll('button:not([data-do=askAbort])')) b.disabled = true;
  if (active) [...document.querySelectorAll(`[data-do="${active.do}"]`)].find(b => b.dataset.i === active.i && b.dataset.ns === active.ns)?.focus({ preventScroll: true });
}

go(0);
