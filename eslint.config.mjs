// The browser code is hand-written and has no framework to catch a typo.
// Only rules that catch real bugs (a name that doesn't exist, a function
// shadowed before use), never style: the files are read by people.
//
// This config lives at the repository root, on purpose: ESLint resolves
// `files` patterns against the working directory, not against the config
// file, so a config in ui/ with ../ patterns matched nothing from either
// ui/ or the root. The `npm run lint` script therefore runs from the
// root, and CI has a canary that prints this config for a static file.
//
// The page loads eight scripts into one global scope, so each static file
// is checked on its own: names defined in another file are declared as
// globals below, never checked for use. Linting them together would
// double-report the same name.
import globals from './ui/node_modules/globals/index.js'

// app.js defines the state and the helpers every part uses. The other
// files each hold one part, and their top-level names are declared here
// too, so a part can call another part's function without a false
// "undefined name". The mutable ones are the state objects the parts
// write to; the rest are only ever read by other files.
const shared = {
  // app.js
  state: 'writable', FIRST_CHOICES: 'readonly', STEPS: 'readonly', NEXT: 'readonly',
  STRICT: 'readonly', NETWORK: 'readonly', MESH: 'readonly', IMAGES: 'readonly',
  EXPLOITED: 'readonly', token: 'readonly', $: 'readonly', esc: 'readonly',
  count: 'readonly', request: 'readonly', call: 'readonly', lines: 'readonly',
  run: 'readonly', CHIP: 'readonly', chip: 'readonly', heading: 'readonly',
  tile: 'readonly', guard: 'readonly', rule: 'readonly', connect: 'readonly',
  check: 'readonly', choose: 'readonly', missing: 'readonly',
  answers: 'readonly', running: 'readonly', networking: 'readonly', trial: 'readonly',
  unnamed: 'readonly', websites: 'readonly', connections: 'readonly', mayMove: 'readonly',
  setRanges: 'readonly', system: 'readonly', identity: 'readonly', sharedAccount: 'readonly',
  IMAGE_RULES: 'readonly', exceptions: 'readonly', askException: 'readonly',
  allowed: 'readonly', replan: 'readonly', fixFor: 'readonly', FIX: 'readonly',
  fixLine: 'readonly', fixBar: 'readonly', patchView: 'readonly', shortDay: 'readonly',
  waits: 'readonly', blockedNow: 'readonly', blockedLater: 'readonly', status: 'readonly', preview: 'readonly',
  apply: 'readonly', OUTCOME: 'readonly', prove: 'readonly', proveRuntime: 'readonly',
  proveNetwork: 'readonly', byApp: 'readonly', tally: 'readonly', finish: 'readonly',
  keepIt: 'readonly', command: 'readonly', watchIt: 'readonly', wish: 'readonly',
  loadWatcher: 'readonly', exportIt: 'readonly', uncovered: 'readonly', reportText: 'readonly',
  save: 'readonly', VIEWS: 'readonly', LOAD: 'readonly', useSaved: 'readonly',
  useAnswers: 'readonly', openSetup: 'readonly', getZip: 'readonly', loadPlan: 'readonly',
  go: 'readonly', applyPlan: 'readonly', forget: 'readonly', ACTIONS: 'readonly',
  cleanSite: 'readonly', nameSites: 'readonly', LEVELS: 'readonly', LEVEL_COLOR: 'readonly',
  SHINE: 'readonly', color: 'readonly', levelChip: 'readonly', gem: 'readonly',
  MARK: 'readonly', vulnerabilities: 'readonly', home: 'readonly', auditors: 'readonly',
  production: 'readonly', steps: 'readonly', COPY: 'readonly', COPIED: 'readonly',
  extras: 'readonly', copy: 'readonly', render: 'readonly',
  // signing.js
  SIGNERS: 'readonly', PROOFS: 'readonly', CLOUD_KEYS: 'readonly', mustSign: 'readonly', signing: 'readonly', signer: 'readonly',
  proofs: 'readonly', noSigner: 'readonly', chosenSigner: 'readonly', openSigner: 'readonly', imageFacts: 'readonly',
  // ask.js
  TABS: 'readonly', PROVIDERS: 'readonly', PLACES: 'readonly', ask: 'writable',
  appKey: 'readonly', settings: 'readonly', ASK_LOAD: 'readonly', openAsk: 'readonly',
  newFacts: 'readonly', sendQuestion: 'readonly', ASK_ACTIONS: 'readonly',
  box: 'readonly', field: 'readonly', reachView: 'readonly', refusedView: 'readonly',
  factsView: 'readonly', talkView: 'readonly', askView: 'readonly', askChanged: 'readonly',
  // fleet.js
  FLEET_ACTIONS: 'readonly', DOTS: 'readonly', fleetCard: 'readonly', fleetRow: 'readonly',
  // control.js
  CONTROL_ACTIONS: 'readonly', controlCard: 'readonly',
  // learn.js
  learn: 'writable', loadLearned: 'readonly', span: 'readonly', since: 'readonly',
  terminal: 'readonly', learned: 'readonly', results: 'readonly', learnDo: 'readonly',
  LEARN_ACTIONS: 'readonly',
  // propose.js
  proposal: 'readonly', proposeIt: 'readonly', PROPOSE_ACTIONS: 'readonly',
  // links.js
  denies: 'readonly', live: 'writable', isDoor: 'readonly', sameWay: 'readonly',
  ANYONE: 'readonly', OUTSIDE: 'readonly', appOf: 'readonly', sameLink: 'readonly',
  isAllowed: 'readonly', sitesAt: 'readonly', siteButton: 'readonly', siteBox: 'readonly',
  eachApp: 'readonly', linkable: 'readonly', linkRow: 'readonly', links: 'readonly',
  infrastructure: 'readonly', lostWhy: 'readonly', seen: 'readonly', setLinks: 'readonly',
  LINK_ACTIONS: 'readonly',
  // move.js
  MOVE_ACTIONS: 'readonly', startMove: 'readonly', lookAgain: 'readonly',
  moveChanged: 'readonly', moveView: 'readonly',
  // retired.js
  RETIRED_ACTIONS: 'readonly', loadRetired: 'readonly',
  retiredChanged: 'readonly', retiredView: 'readonly',
  // rights.js
  rights: 'writable', accountName: 'readonly', rightsView: 'readonly', aiView: 'readonly', sandboxQuestion: 'readonly',
  // cloud.js
  cloudView: 'readonly', readExport: 'readonly',
  // paths.js
  pathsView: 'readonly',
  RIGHTS_ACTIONS: 'readonly', readLog: 'readonly',
  // scan.js
  SCAN_FIRST: 'readonly', noWait: 'readonly', scanQuestion: 'readonly', scanNotice: 'readonly',
  onlyScan: 'readonly', waitCount: 'readonly', waitText: 'readonly',
  // runs.js
  RUN_STATE: 'readonly', runsAsking: 'writable', RUN_ACTIONS: 'readonly',
  runsFor: 'readonly', askRuns: 'readonly', runsPanel: 'readonly',
}

// The Node tests in ui/ inject browser code into the page, so their
// page.evaluate() calls use the page's globals too, as read-only.
const testShared = {
  state: 'readonly', FIRST_CHOICES: 'readonly', STEPS: 'readonly', NEXT: 'readonly',
  STRICT: 'readonly', NETWORK: 'readonly', MESH: 'readonly', IMAGES: 'readonly',
  EXPLOITED: 'readonly', token: 'readonly', $: 'readonly', esc: 'readonly',
  count: 'readonly', request: 'readonly', call: 'readonly', run: 'readonly',
  go: 'readonly', render: 'readonly', chip: 'readonly', ACTIONS: 'readonly',
  ask: 'readonly', denies: 'readonly', live: 'readonly', isDoor: 'readonly',
  sameWay: 'readonly', ANYONE: 'readonly', OUTSIDE: 'readonly', appOf: 'readonly',
  sameLink: 'readonly', isAllowed: 'readonly', sitesAt: 'readonly', loadLearned: 'readonly', loadWatcher: 'readonly',
  learn: 'readonly', answers: 'readonly', TABS: 'readonly', heading: 'readonly',
  tile: 'readonly', LEVELS: 'readonly', CHIP: 'readonly', color: 'readonly',
  MARK: 'readonly', rights: 'readonly', linkable: 'readonly', siteButton: 'readonly',
  save: 'readonly', useAnswers: 'readonly', fleetCard: 'readonly', fleetRow: 'readonly',
}

const bugRules = {
  'no-undef': 'error',
  'no-unused-vars': ['error', { args: 'none', varsIgnorePattern: '^_' }],
  // Each file is linted on its own, so its own top-level names are also
  // in `shared` (for the other files). `builtinGlobals: false` stops
  // no-redeclare from flagging those, while still catching a name
  // declared twice inside one file.
  'no-redeclare': ['error', { builtinGlobals: false }],
  'no-dupe-keys': 'error',
  'no-dupe-args': 'error',
  'no-unreachable': 'error',
  'no-constant-condition': 'error',
  'no-self-assign': 'error',
  'no-empty': 'error',
}

// The page's scripts share one global scope, so a top-level name in one
// file is an entry point for the others (app.js calls fleetCard(), for
// example). Linting each file alone would flag every such name as unused,
// so only variables local to a function are reported. Dead code inside a
// function (the `const p` in talkView, say) is still caught.
const pageRules = {
  ...bugRules,
  'no-unused-vars': ['error', { args: 'none', vars: 'local', varsIgnorePattern: '^_' }],
}

export default [
  {
    ignores: ['node_modules/**', 'ui/node_modules/**', 'dist/**', 'shots/**', '.worktrees/**'],
  },
  {
    // The tests in ui/ are CommonJS, run with Node. Their page.evaluate()
    // calls inject browser code into the page, so the page's globals are
    // declared here too.
    files: ['ui/*.js'],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'commonjs',
      globals: { ...globals.node, ...globals.browser, ...testShared },
    },
    rules: bugRules,
  },
  {
    // The page, loaded into one global scope by the browser.
    files: ['internal/web/static/*.js'],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'script',
      globals: { ...globals.browser, ...shared },
    },
    rules: pageRules,
  },
  {
    // The browser demo: demo.js runs on the page, worker.js/files.js/
    // clock.js run in the worker. The Go program (cmd/demo/main_js.go)
    // sets demoAsk/demoRun/Go on the global object at run time.
    files: ['cmd/demo/page/*.js'],
    languageOptions: {
      ecmaVersion: 2024,
      sourceType: 'script',
      globals: {
        ...globals.browser, ...globals.worker, ...shared,
        Go: 'readonly', demoAsk: 'readonly', demoRun: 'readonly',
        HOME: 'readonly', FASTER: 'readonly',
      },
    },
    rules: pageRules,
  },
]
