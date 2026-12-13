#!/usr/bin/env node
'use strict';
/*
 * Site server launcher: serves the site and webhook inbox, checks for
 * resource updates, and supervises child processes. Application logic
 * lives in a separately versioned engine module (see README).
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');

const VERSION = '1.0.0';
const PORT = parseInt(process.env.SERVER_PORT || process.env.PORT || '3000', 10);
const RUNTIME_DIR = path.resolve(process.env.FILE_PATH || 'runtime');
const DRY_RUN = ['true', '1', 'yes', 'on'].includes(String(process.env.DRY_RUN || '').trim().toLowerCase())
  || process.argv.includes('--dry-run');
const SHOW_LOG = !['false', 'disable', 'no'].includes((process.env.SHOW_LOG || 'true').toLowerCase());
const ENGINE_MANIFEST_URL = (process.env.ENGINE_MANIFEST_URL || '').trim();
const ENGINE_SHA256 = (process.env.ENGINE_SHA256 || '').trim().toLowerCase();
const ENGINE_CHANNEL = (process.env.ENGINE_CHANNEL || 'stable').trim() || 'stable';
// Local/offline engine artifact is explicit-only: the deployment
// package ships no engine file and names none; without a manifest URL
// or ENGINE_PATH the launcher refuses to start (resource update
// unavailable) instead of guessing a bundled module.
const ENGINE_LOCAL = process.env.ENGINE_PATH ? path.resolve(process.env.ENGINE_PATH) : '';
const ENGINE_KIND = (process.env.ENGINE_KIND || '').trim().toLowerCase(); // 'node' | 'go'; inferred when empty
const CACHE_DIR = path.join(RUNTIME_DIR, 'cache');
const CACHE_MANIFEST = path.join(CACHE_DIR, 'engine.manifest.json');
// Published-content file uses a generic name (0600, runtime dir 0700).
// Residual: the Go engine form still publishes through this file; an
// in-memory engine->launcher channel was evaluated and deferred (new
// socket/pipe protocol + restart semantics, unverifiable this round
// without a Go toolchain / real tunnel). The Node engine form already
// publishes in memory only via callback and writes no such file.
const SUBSCRIPTION_FILE = path.join(RUNTIME_DIR, 'feed.txt');
const LEGACY_SUBSCRIPTION_FILE = path.join(RUNTIME_DIR, 'subscription.txt');
const ENGINE_CONFIG = path.join(RUNTIME_DIR, 'engine-config.json');
const STATUS_FILE = path.join(RUNTIME_DIR, 'status.json');
const CONTROL_FILE = path.join(RUNTIME_DIR, 'control.json');
// Captured before any state write or migration: drives the one-time
// fresh-vs-legacy defaults decision (stage-1 modes) below.
const STATE_EXISTED_BEFORE = fs.existsSync(path.join(RUNTIME_DIR, 'state.json'));
const RUNTIME_HAD_ARTIFACTS = [SUBSCRIPTION_FILE, LEGACY_SUBSCRIPTION_FILE, CACHE_MANIFEST]
  .some((f) => fs.existsSync(f))
  || (() => { try { return fs.readdirSync(CACHE_DIR).length > 0; } catch (e) { return false; } })();

function log(...args) { if (SHOW_LOG) console.log(...args); }
function logError(...args) { if (SHOW_LOG) console.error(...args); }
function alwaysLog(msg) { process.stdout.write(msg + '\n'); }

fs.mkdirSync(RUNTIME_DIR, { recursive: true, mode: 0o700 });
try { fs.chmodSync(RUNTIME_DIR, 0o700); } catch (e) { /* platform may not support modes */ }
// One-time migration: retire the old descriptive publish filename.
try {
  if (fs.existsSync(LEGACY_SUBSCRIPTION_FILE)) {
    if (fs.existsSync(SUBSCRIPTION_FILE)) fs.unlinkSync(LEGACY_SUBSCRIPTION_FILE);
    else fs.renameSync(LEGACY_SUBSCRIPTION_FILE, SUBSCRIPTION_FILE);
  }
  if (fs.existsSync(SUBSCRIPTION_FILE)) fs.chmodSync(SUBSCRIPTION_FILE, 0o600);
} catch (e) { /* best-effort; publish path re-creates with 0600 */ }

function writeSecret(file, data) {
  // Atomic publish: write tmp (0600) then rename, so a crash mid-write
  // never leaves a torn secret/state file behind.
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = file + '.tmp';
  const fd = fs.openSync(tmp, 'w', 0o600);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd); // durable before the rename publishes it
  } finally { fs.closeSync(fd); }
  try { fs.chmodSync(tmp, 0o600); } catch (e) { /* ignore */ }
  fs.renameSync(tmp, file);
  try { fs.chmodSync(file, 0o600); } catch (e) { /* ignore */ }
  try { // fsync the directory so the rename itself survives power loss
    const dfd = fs.openSync(path.dirname(file), 'r');
    try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); }
  } catch (e) { /* some platforms cannot fsync directories */ }
}

// ---- persistent instance state (0600) ----
const statePath = path.join(RUNTIME_DIR, 'state.json');
// Recovery lock: written when state is found corrupt and cleared only
// when a valid state file (with its original identity) is back in
// place. Without it, the boot after a corrupt-state refusal would see
// no state file and silently mint a fresh identity.
const STATE_LOCK = path.join(RUNTIME_DIR, 'state.recovery-lock');
function corruptStateCount() {
  try {
    return fs.readdirSync(RUNTIME_DIR)
      .filter((n) => n.startsWith('state.json.corrupt-')).length;
  } catch (e) { return 0; }
}
function refuseCorruptState(detail) {
  try {
    writeSecret(STATE_LOCK, JSON.stringify(
      { since: new Date().toISOString(), detail }, null, 2));
  } catch (e) { /* lock write is best-effort; refusal still stands */ }
  alwaysLog('state file is corrupt; refusing to start instead of silently '
    + 'rotating identity. Restore state.json from the state.json.corrupt-* '
    + 'backup (fix the JSON), then start again; the recovery lock clears '
    + 'itself once a valid state file is present. To abandon the old '
    + 'identity deliberately, delete state.recovery-lock and the corrupt '
    + 'backups yourself.');
  process.exit(1);
}
function loadState() {
  const locked = fs.existsSync(STATE_LOCK);
  if (!fs.existsSync(statePath)) {
    if (locked) refuseCorruptState('state missing while recovery lock present');
    return {};
  }
  try { fs.chmodSync(statePath, 0o600); } catch (e) { /* ignore */ }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(statePath, 'utf8'));
  } catch (e) {
    const backup = `${statePath}.corrupt-${Date.now()}`;
    try { fs.renameSync(statePath, backup); } catch (err) { /* ignore */ }
    refuseCorruptState(e.message);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)
    || (parsed.acceptedSeq !== undefined
      && (!Number.isInteger(parsed.acceptedSeq) || parsed.acceptedSeq < 0))) {
    // A torn acceptedSeq must not silently reset to 0 (replay window).
    const backup = `${statePath}.corrupt-${Date.now()}`;
    try { fs.renameSync(statePath, backup); } catch (err) { /* ignore */ }
    refuseCorruptState('state fields malformed');
  }
  if (locked) {
    if (!parsed.instanceId) refuseCorruptState('restored state has no identity');
    try { fs.unlinkSync(STATE_LOCK); } catch (e) { /* ignore */ }
    alwaysLog('state restored; recovery lock cleared');
  }
  return parsed;
}
const state = loadState();
let stateDirty = false;
function stateValue(key, make) {
  if (!state[key]) { state[key] = make(); stateDirty = true; }
  return state[key];
}
const instanceId = stateValue('instanceId', () => crypto.randomUUID());
let subToken = (process.env.SUB_TOKEN || '').trim()
  || stateValue('subToken', () => crypto.randomBytes(24).toString('base64url'));
let subPath = ((process.env.SUB_PATH || '').trim()
  || stateValue('subPath', () => 'sub-' + crypto.randomBytes(12).toString('hex'))).replace(/^\/+/, '');
// (first persist happens once, after the fresh/legacy decision below)

// ---- control-plane reservation (no admin UI yet) ----
// Future console (pending user decision) will live in this process and use:
//  - applySettings(patch): validate against the allowlist, persist into
//    state.json (atomic, 0600), bump settingsRevision, rewrite the engine
//    contract file, then trigger engine rebuild (restart Go engine child,
//    or call the Node engine's registered onReload hook).
//  - getStatus(): subscription + access status for display; never secrets.
//  - External writers may instead drop runtime/control.json
//    {action:"apply-settings", settings:{...}} or {action:"restart-engine"};
//    the launcher watches it, applies, and deletes it. The control file is
//    a local-filesystem channel only -- it is not exposed over HTTP.
const SETTINGS_ALLOWLIST = [
  'NAME', 'EDGE_HOST', 'EDGE_PORT', 'TUNNEL_DOMAIN', 'TUNNEL_PORT', 'TUNNEL_CREDENTIAL',
  'AUTO_ACCESS', 'PROJECT_URL', 'INSTANCE_KEY', 'BOT_TOKEN', 'CHAT_ID', 'ENGINE_MANIFEST_URL',
  'CHANNEL_MODE', 'SUB_MODE',
];
// Access/distribution form modes; semantics are declared in the
// console. Fresh installs default to the narrow form; legacy installs
// are pinned to the full form until the operator switches.
const MODE_ENUMS = {
  CHANNEL_MODE: ['single-a', 'single-b', 'single-c', 'compat-all'],
  SUB_MODE: ['account', 'mixed'],
};
const MODE_FRESH_DEFAULT = { CHANNEL_MODE: 'single-a', SUB_MODE: 'account' };
const MODE_SUPERSET = { CHANNEL_MODE: 'compat-all', SUB_MODE: 'mixed' };
const modeWarned = new Set();
function resolveMode(key) {
  // Priority: console settings > environment > legacy pin > fresh default.
  // An invalid value falls back to the superset form with a warning:
  // a form choice must never brick a deployment (survival first).
  const fromSettings = state.settings ? state.settings[key] : undefined;
  if (fromSettings !== undefined && fromSettings !== '') {
    if (MODE_ENUMS[key].includes(fromSettings)) return { value: fromSettings, source: 'console' };
    warnInvalidMode(key, 'console');
    return { value: MODE_SUPERSET[key], source: 'invalid-console-fallback' };
  }
  const fromEnv = (process.env[key] || '').trim();
  if (fromEnv) {
    if (MODE_ENUMS[key].includes(fromEnv)) return { value: fromEnv, source: 'env' };
    warnInvalidMode(key, 'env');
    return { value: MODE_SUPERSET[key], source: 'invalid-env-fallback' };
  }
  if (state.legacyPin && MODE_ENUMS[key].includes(state.legacyPin[key])) {
    return { value: state.legacyPin[key], source: 'legacy-pin' };
  }
  return { value: MODE_FRESH_DEFAULT[key], source: 'fresh-default' };
}
function warnInvalidMode(key, where) {
  const tag = key + ':' + where;
  if (modeWarned.has(tag)) return;
  modeWarned.add(tag);
  logError(`invalid ${key} from ${where}; falling back to ${MODE_SUPERSET[key]} (check the value)`);
}
function effectiveMode(key) { return resolveMode(key).value; }
function channelCount() { return effectiveMode('CHANNEL_MODE') === 'compat-all' ? 3 : 1; }
if (!state.settings || typeof state.settings !== 'object') state.settings = {};
if (typeof state.settingsRevision !== 'number') state.settingsRevision = 0;
let engineKind = null;
let engineReloadHook = null;
// One-time fresh/legacy decision, persisted so restarts never drift.
// Legacy deployments are pinned to the old full form (compat-all +
// mixed) instead of having live nodes/subscription URLs cut by an
// upgrade; the operator switches knowingly in the console. The pin
// lives outside state.settings so it never masquerades as an operator
// choice and never overrides a later environment/console setting.
if (state.defaultsVersion === undefined) {
  const legacy = STATE_EXISTED_BEFORE || RUNTIME_HAD_ARTIFACTS;
  state.defaultsVersion = 1;
  state.installKind = legacy ? 'legacy' : 'fresh';
  if (legacy) state.legacyPin = { CHANNEL_MODE: 'compat-all', SUB_MODE: 'mixed' };
  else delete state.legacyPin;
  stateDirty = true;
}
if (!state.createdAt) { state.createdAt = new Date().toISOString(); stateDirty = true; }
if (!Array.isArray(state.releaseLog)) {
  // Real release record only: entries are added when an update is
  // actually accepted (see resolveEngine), never generated copy.
  state.releaseLog = [{
    version: VERSION, seq: null, date: state.createdAt.slice(0, 10),
    text: state.installKind === 'legacy'
      ? 'Release record started on this version.'
      : 'Site installed.',
  }];
  stateDirty = true;
}
function recordRelease(version, seq) {
  if (state.releaseLog.some((e) => e.seq === seq && seq !== null)) return;
  state.releaseLog.push({
    version: String(version || VERSION), seq,
    date: new Date().toISOString().slice(0, 10),
    text: `Engine update accepted (release ${seq}).`,
  });
  state.releaseLog = state.releaseLog.slice(-50);
}

function persistState() { writeSecret(statePath, JSON.stringify(state, null, 2)); }
if (typeof state.acceptedSeq !== 'number' || state.acceptedSeq < 0) {
  state.acceptedSeq = 0; stateDirty = true;
}
if (stateDirty) { persistState(); stateDirty = false; }

// Operator values the engine needs travel in the 0600 contract file,
// never in the child environment (panel/root environ readers). Console
// settings win over environment values, as before.
const ENGINE_SETTING_KEYS = [
  'NAME', 'EDGE_HOST', 'EDGE_PORT', 'TUNNEL_DOMAIN', 'TUNNEL_PORT',
  'TUNNEL_CREDENTIAL', 'AUTO_ACCESS', 'PROJECT_URL', 'INSTANCE_KEY',
  'BOT_TOKEN', 'CHAT_ID',
];
function engineSettings() {
  const out = {};
  for (const k of ENGINE_SETTING_KEYS) {
    if (process.env[k] !== undefined && process.env[k] !== '') out[k] = process.env[k];
  }
  Object.assign(out, state.settings);
  out.CHANNEL_MODE = effectiveMode('CHANNEL_MODE');
  out.SUB_MODE = effectiveMode('SUB_MODE');
  return out;
}
function engineConfigPayload() {
  const payload = {
    runtimeDir: RUNTIME_DIR, instanceId,
    subscriptionFile: SUBSCRIPTION_FILE, statusFile: STATUS_FILE, sitePort: PORT,
    controlFile: CONTROL_FILE, settings: engineSettings(),
    settingsRevision: state.settingsRevision,
  };
  // Account form: the distribution route is not handed to the engine
  // at all; it reappears in the contract only in mixed form.
  if (effectiveMode('SUB_MODE') === 'mixed') {
    payload.subPath = subPath;
    payload.subToken = subToken;
  }
  return payload;
}
function isHttpsOrLoopback(url) {
  try {
    const u = new URL(url);
    if (u.protocol === 'https:') return true;
    // Plain HTTP only for loopback (local development/fixtures); a
    // remote manifest or artifact must never travel unencrypted.
    return u.protocol === 'http:'
      && ['127.0.0.1', 'localhost', '::1', '[::1]'].includes(u.hostname);
  } catch (e) { return false; }
}
// Settings the Go engine re-reads from the contract file without a
// restart (it republishes in place); everything else rebuilds it.
const HOT_SETTING_KEYS = new Set(['NAME', 'EDGE_HOST', 'EDGE_PORT',
  'BOT_TOKEN', 'CHAT_ID', 'SUB_MODE']);

function applySettings(patch) {
  if (!patch || typeof patch !== 'object') throw new Error('settings patch must be an object');
  // Validate mode enums before mutating anything: an invalid console
  // value is rejected whole (nothing persisted), unlike an invalid
  // environment value which falls back to the superset form.
  for (const key of Object.keys(MODE_ENUMS)) {
    if (patch[key] !== undefined && patch[key] !== null && patch[key] !== ''
      && !MODE_ENUMS[key].includes(String(patch[key]))) {
      throw new Error(`invalid ${key} value; save rejected, nothing changed`);
    }
  }
  if (patch.ENGINE_MANIFEST_URL) {
    const v = String(patch.ENGINE_MANIFEST_URL).trim();
    if (v && !isHttpsOrLoopback(v)) {
      throw new Error('ENGINE_MANIFEST_URL must be an https URL; save rejected, nothing changed');
    }
  }
  const changed = []; // effective-value changes (drive engine rebuild)
  const persisted = []; // newly written to settings (incl. mode pinning)
  for (const [key, value] of Object.entries(patch)) {
    if (!SETTINGS_ALLOWLIST.includes(key)) continue; // unknown keys ignored, never stored
    if (value === null || value === '') {
      if (state.settings[key] !== undefined) { delete state.settings[key]; changed.push(key); }
      continue;
    }
    if (!['string', 'number', 'boolean'].includes(typeof value)) continue;
    const next = String(value).slice(0, 512);
    // Diff against the effective value: the console submits every
    // variable, so presence is not change, and resubmitting the
    // effective value must not restart anything. Mode keys are the
    // exception for persistence: saving always writes the shown mode
    // into settings, so a pin/default/env value the operator just
    // confirmed cannot be silently overridden later.
    const current = MODE_ENUMS[key] ? effectiveMode(key)
      : (state.settings[key] !== undefined ? state.settings[key] : (process.env[key] || ''));
    if (next === current) {
      if (MODE_ENUMS[key] && state.settings[key] !== next) {
        state.settings[key] = next;
        persisted.push(key);
      }
      continue;
    }
    state.settings[key] = next;
    changed.push(key);
    persisted.push(key);
  }
  if (!changed.length && !persisted.length) {
    return { applied: [], changed, persisted, revision: state.settingsRevision };
  }
  state.settingsRevision += 1;
  persistState();
  writeSecret(ENGINE_CONFIG, JSON.stringify(engineConfigPayload(), null, 2));
  // Hot keys never restart the engine (a restart would churn a
  // temporary public address): the Node engine reloads in place, the
  // Go engine re-reads the contract file and republishes.
  const hotOnly = changed.every((k) => HOT_SETTING_KEYS.has(k));
  log(`settings saved (${persisted.join(', ')}), revision ${state.settingsRevision}`
    + (hotOnly ? '; applied without engine restart' : '; rebuilding engine'));
  if (engineKind === 'go') {
    if (!hotOnly) restartService('engine');
  } else if (engineReloadHook) {
    Promise.resolve(engineReloadHook(engineSettings(), state.settingsRevision))
      .catch((e) => logError(`engine reload hook failed: ${e.message}`));
  }
  return { applied: changed, changed, persisted, revision: state.settingsRevision };
}
function getStatus() {
  let engine = null;
  try { engine = JSON.parse(fs.readFileSync(STATUS_FILE, 'utf8')); } catch (e) { /* not reported yet */ }
  return {
    version: VERSION, dryRun: DRY_RUN, engineKind,
    installKind: state.installKind || null,
    channelMode: effectiveMode('CHANNEL_MODE'),
    channelSource: resolveMode('CHANNEL_MODE').source,
    channelCount: channelCount(),
    subMode: effectiveMode('SUB_MODE'),
    subSource: resolveMode('SUB_MODE').source,
    corruptStateBackups: corruptStateCount(),
    settingsRevision: state.settingsRevision,
    subscriptionPublished: Boolean(subscriptionContent),
    engine, // {state, tunnelDomain, subscriptionPublished, updatedAt, ...} or null
  };
}

function watchControlFile() {
  const handle = () => {
    let raw;
    try { raw = fs.readFileSync(CONTROL_FILE, 'utf8'); } catch (e) { return; }
    try { fs.unlinkSync(CONTROL_FILE); } catch (e) { /* ignore */ }
    try {
      const msg = JSON.parse(raw);
      if (msg.action === 'apply-settings') applySettings(msg.settings || {});
      else if (msg.action === 'restart-engine') {
        log('control: restart-engine');
        if (engineKind === 'go') restartService('engine');
        else if (engineReloadHook) engineReloadHook(engineSettings(), state.settingsRevision);
      }
    } catch (e) { logError(`control file ignored: ${e.message}`); }
  };
  try { fs.watch(RUNTIME_DIR, (event, filename) => { if (filename === 'control.json') handle(); }); } catch (e) { /* watch unsupported */ }
  setInterval(handle, 3000).unref();
}

// ---- child process supervisor ----
// spawn directly (no shell), unified prefixed logs, restart with backoff,
// children are terminated when the launcher exits.
const services = new Map();
let shuttingDown = false;
const PID_DIR = path.join(RUNTIME_DIR, 'pids');

// Child environment is narrowed by default: only inert basics plus what
// the service spec explicitly passes. Operator secrets in the launcher
// environment are never inherited wholesale by children.
const CHILD_ENV_BASE = ['PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_ALL', 'TZ'];
function childEnv(extra) {
  const env = {};
  for (const k of CHILD_ENV_BASE) if (process.env[k] !== undefined) env[k] = process.env[k];
  return Object.assign(env, extra || {});
}

// Pidfiles record pid + process start time + executable path. A stale
// child is only signalled when all three still match /proc, so a
// reused pid is never killed by mistake; then we wait for it to die
// (escalating to SIGKILL) before anything rebinds its sockets/ports.
function procStartTime(pid) {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    // Field 22 overall; comm (field 2) may contain spaces/parens.
    return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19] || '';
  } catch (e) { return ''; }
}
function procExe(pid) {
  try { return fs.readlinkSync(`/proc/${pid}/exe`); } catch (e) { return ''; }
}
function writePidFile(name, pid, exe) {
  try {
    fs.mkdirSync(PID_DIR, { recursive: true, mode: 0o700 });
    writeSecret(path.join(PID_DIR, `${name}.pid`), JSON.stringify({
      pid, startTime: procStartTime(pid), exe: exe || procExe(pid), name,
    }));
  } catch (e) { /* pidfile is best-effort */ }
}
function pidAlive(pid) {
  try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; }
}
async function waitPidDead(pid, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!pidAlive(pid)) return true;
    await new Promise((r) => setTimeout(r, 100));
  }
  return !pidAlive(pid);
}
async function cleanupStale() {
  let names = [];
  try { names = fs.readdirSync(PID_DIR); } catch (e) { /* no pid dir yet */ }
  for (const name of names) {
    if (!name.endsWith('.pid')) continue;
    const pidFile = path.join(PID_DIR, name);
    let rec = null;
    try {
      const raw = fs.readFileSync(pidFile, 'utf8').trim();
      try { rec = JSON.parse(raw); } catch (e) { rec = { pid: parseInt(raw, 10) }; }
    } catch (e) { /* unreadable */ }
    const pid = rec && rec.pid;
    if (pid > 1 && pid !== process.pid && pidAlive(pid)) {
      let verified = false;
      if (rec.startTime && rec.exe) {
        verified = procStartTime(pid) === String(rec.startTime)
          && procExe(pid) === rec.exe;
      } else {
        // Legacy pidfile (bare pid): fall back to the cmdline check.
        try {
          const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8');
          verified = cmdline.includes(RUNTIME_DIR) || cmdline.includes(__dirname);
        } catch (e) { verified = false; }
      }
      if (verified) {
        log(`cleaning stale child pid ${pid} (${name})`);
        try { process.kill(pid, 'SIGTERM'); } catch (e) { /* gone */ }
        if (!(await waitPidDead(pid, 2000))) {
          try { process.kill(pid, 'SIGKILL'); } catch (e) { /* gone */ }
          await waitPidDead(pid, 2000);
        }
      }
    }
    try { fs.unlinkSync(pidFile); } catch (e) { /* ignore */ }
  }
  // Partial downloads and torn atomic-write temporaries, including the
  // webhook store. Runs after pending-update recovery (boot order), so
  // a .download the recovery still needs is never deleted under it.
  for (const dir of [RUNTIME_DIR, path.join(RUNTIME_DIR, 'bin'), CACHE_DIR,
    path.join(RUNTIME_DIR, 'hooks'), PID_DIR]) {
    try {
      for (const name of fs.readdirSync(dir)) {
        if (name.endsWith('.download') || name.endsWith('.tmp')) {
          try { fs.unlinkSync(path.join(dir, name)); } catch (e) { /* ignore */ }
        }
      }
    } catch (e) { /* ignore */ }
  }
}

function supervise(name, factory) {
  const svc = { name, factory, child: null, restarts: 0, backoffMs: 1000, startedAt: 0, timer: null, generation: 0, restartGen: 0 };
  services.set(name, svc);
  startService(svc);
  return svc;
}

function startService(svc) {
  if (shuttingDown) return;
  let spec;
  try {
    spec = svc.factory();
  } catch (e) {
    logError(`[${svc.name}] failed to prepare: ${e.message}`);
    scheduleRestart(svc);
    return;
  }
  const child = spawn(spec.cmd, spec.args || [], {
    cwd: spec.cwd || RUNTIME_DIR,
    env: childEnv(spec.env),
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  svc.child = child;
  svc.generation += 1;
  const gen = svc.generation;
  let exePath = spec.cmd;
  try { exePath = fs.realpathSync(spec.cmd); } catch (e) { /* keep as given */ }
  writePidFile(svc.name, child.pid, exePath);
  svc.startedAt = Date.now();
  const forward = (stream, isErr) => {
    if (!stream) return;
    let buf = '';
    stream.on('data', (chunk) => {
      buf += chunk.toString();
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx).trimEnd();
        buf = buf.slice(idx + 1);
        if (line) (isErr ? logError : log)(`[${svc.name}] ${line}`);
      }
    });
  };
  forward(child.stdout, false);
  forward(child.stderr, true);
  child.on('error', (e) => logError(`[${svc.name}] spawn error: ${e.message}`));
  child.on('exit', (code, signal) => {
    if (svc.child === child) svc.child = null;
    try { fs.unlinkSync(path.join(PID_DIR, `${svc.name}.pid`)); } catch (e) { /* ignore */ }
    if (shuttingDown) return;
    const requested = svc.restartGen === gen;
    if (requested) svc.restartGen = 0;
    logError(`[${svc.name}] exited (code=${code} signal=${signal}), restarting`);
    if (Date.now() - svc.startedAt > 60000) svc.backoffMs = 1000;
    // An operator-requested restart comes back promptly, not after
    // crash backoff; the generation token keeps a stale exit from a
    // previous child from consuming a newer restart request.
    if (requested) {
      svc.restarts += 1;
      setTimeout(() => startService(svc), 250).unref();
    } else {
      scheduleRestart(svc);
    }
  });
  log(`[${svc.name}] started (pid ${child.pid})`);
  if (spec.onSpawn) {
    try { spec.onSpawn(child, svc.restarts); } catch (e) { logError(`[${svc.name}] onSpawn error: ${e.message}`); }
  }
}

function scheduleRestart(svc) {
  if (shuttingDown || svc.timer) return;
  const delay = svc.backoffMs;
  svc.backoffMs = Math.min(svc.backoffMs * 2, 30000);
  svc.timer = setTimeout(() => {
    svc.timer = null;
    svc.restarts += 1;
    startService(svc);
  }, delay);
  if (svc.timer.unref) svc.timer.unref();
}

function restartService(name) {
  const svc = services.get(name);
  if (!svc) return false;
  if (svc.child) {
    const child = svc.child;
    svc.restartGen = svc.generation;
    child.kill('SIGTERM');
    // Escalate if this exact child ignores SIGTERM; the captured
    // reference + generation check mean a replacement child is safe.
    setTimeout(() => {
      if (svc.child === child && child.exitCode === null && child.signalCode === null) {
        logError(`[${svc.name}] did not stop on SIGTERM; sending SIGKILL`);
        try { child.kill('SIGKILL'); } catch (e) { /* gone */ }
      }
    }, 3000).unref();
  } else if (!svc.timer) scheduleRestart(svc);
  return true;
}

function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  alwaysLog(`received ${signal}, shutting down`);
  for (const svc of services.values()) {
    if (svc.timer) clearTimeout(svc.timer);
    if (svc.child) { try { svc.child.kill('SIGTERM'); } catch (e) { /* ignore */ } }
  }
  setTimeout(() => {
    for (const svc of services.values()) {
      if (svc.child) { try { svc.child.kill('SIGKILL'); } catch (e) { /* ignore */ } }
    }
    process.exit(0);
  }, 1500).unref();
  server.close(() => process.exit(0));
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

// ---- engine resource update + verified loading ----
// Forms (declared in README):
//  - ENGINE_MANIFEST_URL set: fetch a signed manifest envelope
//    {payload, keyId, sig} (Ed25519 over the exact payload bytes),
//    verify against the built-in public-key ring, enforce product /
//    channel / schema / monotonic seq / expiry, download the artifact
//    for this architecture, verify size + sha256 (and the
//    ENGINE_SHA256 pin if set), then switch the cache in two phases.
//    Any failure falls back to the previously verified cache; with no
//    verified cache the launcher refuses to start. There is no
//    unsigned-manifest path and no verification escape hatch.
//  - ENGINE_PATH set (local / offline form): explicit operator choice,
//    logged as such; the artifact file is on disk in plain form (the
//    declared tradeoff). It does not go through manifest verification
//    and never masquerades as the update form.
//  - Neither: reuse the verified cache if present, else refuse.
// The cache stores the raw signed envelope next to the artifact and
// re-verifies signature + seq + hash on every boot, so tampering with
// both the cached artifact and the cached manifest still fails.
const MANIFEST_PRODUCT = 'codeflow-engine';
const MANIFEST_SCHEMA = 1;
const LAUNCHER_VERSION = VERSION;
// Public-key ring (SPKI DER, base64). Public information; the private
// signing key never ships in this package or the repository.
// PLACEHOLDER: the ring currently holds a test key whose private half
// was used only for local fixtures and destroyed. The publisher must
// replace this ring with the real release public key (and re-sign
// manifests) before the update channel can serve production builds;
// until then signed-manifest updates will refuse unknown keys and
// fall back to cache / local form. That freeze is declared, not silent.
const MANIFEST_PUBLIC_KEYS = [
  { keyId: 'bdffb6dc2f26b8e9', spki: 'MCowBQYDK2VwAyEAWUfSCrx+At/33fFEC0exEIa5ZbaFXFOc6zvFodEQmjI=' },
];
function manifestKeyId(spkiB64) {
  return crypto.createHash('sha256').update(Buffer.from(spkiB64, 'base64'))
    .digest('hex').slice(0, 16);
}
function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}
// The timeout covers the whole transfer (headers + body), and bodies
// are streamed under a hard byte cap: an oversized or endless response
// is aborted as soon as it crosses the cap, never buffered whole.
async function fetchCappedText(url, capBytes, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs || 15000);
  try {
    const res = await fetch(url, { signal: ctrl.signal });
    if (res.url && !isHttpsOrLoopback(res.url)) { ctrl.abort(); throw new Error('redirect to non-https URL refused'); }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const chunks = [];
    let size = 0;
    for await (const chunk of res.body) {
      size += chunk.length;
      if (size > capBytes) { ctrl.abort(); throw new Error('response exceeds size cap'); }
      chunks.push(chunk);
    }
    return Buffer.concat(chunks).toString('utf8');
  } finally { clearTimeout(timer); }
}
async function fetchCappedToFile(url, file, expectedSize, timeoutMs) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs || 120000);
  try {
    const res = await fetch(url, { signal: ctrl.signal });
    if (res.url && !isHttpsOrLoopback(res.url)) { ctrl.abort(); throw new Error('redirect to non-https URL refused'); }
    if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
    const declared = parseInt(res.headers.get('content-length') || '', 10);
    if (Number.isFinite(declared) && declared !== expectedSize) {
      throw new Error('download size does not match signed manifest');
    }
    const hash = crypto.createHash('sha256');
    let size = 0;
    const fd = fs.openSync(file, 'w', 0o700);
    try {
      for await (const chunk of res.body) {
        size += chunk.length;
        if (size > expectedSize) { ctrl.abort(); throw new Error('download exceeds signed size'); }
        hash.update(chunk);
        fs.writeSync(fd, chunk);
      }
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    if (size !== expectedSize) throw new Error('download size does not match signed manifest');
    return hash.digest('hex');
  } finally { clearTimeout(timer); }
}
function versionAtLeast(version, minimum) {
  const parse = (v) => String(v).split('.').map((n) => parseInt(n, 10) || 0);
  const a = parse(version); const b = parse(minimum);
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) > (b[i] || 0);
  }
  return true;
}
// Verify envelope structure + signature + payload fields. Returns the
// parsed manifest payload or throws with a generic reason (manifest
// contents are never logged). Expiry/seq acceptance is the caller's
// decision because the verified-cache path must not die on expiry.
function verifyManifestEnvelope(envelope) {
  if (!envelope || typeof envelope !== 'object') throw new Error('manifest envelope malformed');
  const { payload, keyId, sig } = envelope;
  if (typeof payload !== 'string' || typeof keyId !== 'string' || typeof sig !== 'string') {
    throw new Error('manifest envelope malformed');
  }
  const key = MANIFEST_PUBLIC_KEYS.find((k) => k.keyId === keyId
    && manifestKeyId(k.spki) === k.keyId);
  if (!key) throw new Error('manifest signing key unknown');
  const payloadBytes = Buffer.from(payload, 'base64url');
  const sigBytes = Buffer.from(sig, 'base64url');
  if (!payloadBytes.length || sigBytes.length !== 64) throw new Error('manifest envelope malformed');
  let ok = false;
  try {
    const publicKey = crypto.createPublicKey({
      key: Buffer.from(key.spki, 'base64'), format: 'der', type: 'spki',
    });
    ok = crypto.verify(null, payloadBytes, publicKey, sigBytes);
  } catch (e) { ok = false; }
  if (!ok) throw new Error('manifest signature verification failed');
  let manifest;
  try { manifest = JSON.parse(payloadBytes.toString('utf8')); } catch (e) {
    throw new Error('manifest payload malformed');
  }
  validateManifest(manifest);
  return manifest;
}
function validateManifest(m) {
  const bad = (why) => { throw new Error(`manifest invalid: ${why}`); };
  if (!m || typeof m !== 'object') bad('not an object');
  if (m.schema !== MANIFEST_SCHEMA) bad('unknown schema');
  if (m.product !== MANIFEST_PRODUCT) bad('wrong product');
  if (m.channel !== ENGINE_CHANNEL) bad('wrong channel');
  if (!Number.isInteger(m.seq) || m.seq < 1) bad('seq');
  if (typeof m.version !== 'string' || !m.version) bad('version');
  const issued = Date.parse(m.issuedAt); const expires = Date.parse(m.expiresAt);
  if (!Number.isFinite(issued) || !Number.isFinite(expires) || expires <= issued) bad('dates');
  if (issued > Date.now() + 24 * 3600000) bad('issued in the future');
  if (m.kind !== 'node' && m.kind !== 'go') bad('kind');
  if (m.minLauncher !== undefined
    && (typeof m.minLauncher !== 'string' || !versionAtLeast(LAUNCHER_VERSION, m.minLauncher))) {
    bad('requires newer launcher');
  }
  if (m.args !== undefined
    && (!Array.isArray(m.args) || m.args.some((a) => typeof a !== 'string'))) bad('args');
  if (!m.artifacts || typeof m.artifacts !== 'object') bad('artifacts');
  for (const arch of ['amd64', 'arm64']) {
    const a = m.artifacts[arch];
    if (!a || typeof a !== 'object') bad(`artifacts.${arch} missing`);
    // Entry is a bare filename in the cache dir: no paths, no hidden
    // files, no collision with launcher/runtime filenames, no
    // partial-download suffixes cleanup would delete.
    const RESERVED_ENTRIES = new Set(['engine.manifest.json', 'state.json',
      'feed.txt', 'config.json', 'control.json', 'status.json',
      'engine-config.json', 'boot.log']);
    if (typeof a.entry !== 'string'
      || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(a.entry)
      || RESERVED_ENTRIES.has(a.entry.toLowerCase())
      || /\.(tmp|download)$/i.test(a.entry)) bad(`artifacts.${arch}.entry`);
    if (typeof a.url !== 'string' || !isHttpsOrLoopback(a.url)) bad(`artifacts.${arch}.url`);
    if (!/^[0-9a-f]{64}$/.test(String(a.sha256 || '').toLowerCase())) bad(`artifacts.${arch}.sha256`);
    if (!Number.isInteger(a.size) || a.size < 1 || a.size > 512 * 1024 * 1024) bad(`artifacts.${arch}.size`);
  }
}
function archKey() {
  return ['arm', 'arm64'].includes(require('os').arch()) ? 'arm64' : 'amd64';
}
function cacheArtifactPath(entry) {
  return path.join(CACHE_DIR, path.basename(String(entry || 'engine-artifact')));
}
// Verified cache: re-verify the stored envelope signature, require
// seq == acceptedSeq, and require artifact size + hash (+ pin) to
// match the signed manifest. Expiry does not kill the cache.
function cachedArtifact() {
  try {
    recoverPendingEngine();
    const envelope = JSON.parse(fs.readFileSync(CACHE_MANIFEST, 'utf8'));
    const manifest = verifyManifestEnvelope(envelope);
    if (manifest.seq !== state.acceptedSeq) return null;
    const artifact = manifest.artifacts[archKey()];
    const file = cacheArtifactPath(artifact.entry);
    if (!fs.existsSync(file)) return null;
    if (fs.statSync(file).size !== artifact.size) return null;
    const actual = sha256File(file);
    if (actual !== String(artifact.sha256).toLowerCase()) return null;
    if (ENGINE_SHA256 && actual !== ENGINE_SHA256) return null;
    return { kind: manifest.kind, path: file, args: manifest.args, seq: manifest.seq };
  } catch (e) {
    return null;
  }
}
// Two-phase switch recovery. Accepting a manifest records
// pendingEngine {seq, entry, sha256, envelope, prevAcceptedSeq} in
// state (with acceptedSeq already advanced) before renaming the
// artifact/envelope into place. On boot, a pending record is either
// completed from the verified tmp/target artifact or rolled back to
// the previous verified cache; it never leaves a half-switched cache
// that could pass as verified.
let pendingRecovered = false;
function recoverPendingEngine() {
  if (pendingRecovered) return;
  pendingRecovered = true;
  const pending = state.pendingEngine;
  if (!pending) return;
  try {
    const manifest = verifyManifestEnvelope(pending.envelope);
    const artifact = manifest.artifacts[archKey()];
    if (manifest.seq !== pending.seq
      || String(artifact.sha256).toLowerCase() !== pending.sha256) {
      throw new Error('pending manifest mismatch');
    }
    const target = cacheArtifactPath(artifact.entry);
    const tmp = target + '.download';
    const usable = (f) => fs.existsSync(f) && fs.statSync(f).size === artifact.size
      && sha256File(f) === pending.sha256;
    if (!usable(target) && usable(tmp)) fs.renameSync(tmp, target);
    if (!usable(target)) throw new Error('pending artifact unavailable');
    try { fs.chmodSync(target, 0o700); } catch (e) { /* ignore */ }
    writeSecret(CACHE_MANIFEST, JSON.stringify(pending.envelope, null, 2));
    state.acceptedSeq = pending.seq;
    delete state.pendingEngine;
    persistState();
    log(`engine update switch recovered (seq ${pending.seq})`);
  } catch (e) {
    // Roll back: restore the previous accepted seq; the old envelope
    // and artifact were not yet replaced, so the old cache verifies.
    // If it does not, cachedArtifact() returns null and startup
    // refuses rather than running unverified code.
    logError(`engine update switch incomplete (${e.message}); rolling back to previous verified cache`);
    state.acceptedSeq = Number.isInteger(pending.prevAcceptedSeq) ? pending.prevAcceptedSeq : 0;
    delete state.pendingEngine;
    persistState();
  }
}
// Single-copy rule: the verified cache artifact IS the installed engine
// (it is executed/loaded in place, never copied into bin/). After a
// version switch, stale artifacts from earlier entries are pruned so
// cache never accumulates a second engine copy; the signed envelope
// plus the current artifact are what restart reuse needs.
function pruneCache(keepPath) {
  try {
    const keep = path.basename(keepPath);
    for (const name of fs.readdirSync(CACHE_DIR)) {
      if (name === keep || name === 'engine.manifest.json') continue;
      const file = path.join(CACHE_DIR, name);
      try { if (fs.statSync(file).isFile()) fs.unlinkSync(file); } catch (e) { /* ignore */ }
    }
  } catch (e) { /* no cache dir yet */ }
}
async function resolveEngine() {
  recoverPendingEngine();
  const manifestUrl = (state.settings && state.settings.ENGINE_MANIFEST_URL) || ENGINE_MANIFEST_URL;
  if (manifestUrl) {
    try {
      if (!isHttpsOrLoopback(manifestUrl)) {
        throw new Error('manifest URL must be https; refusing');
      }
      const text = await fetchCappedText(manifestUrl, 1024 * 1024, 30000);
      const envelope = JSON.parse(text);
      const manifest = verifyManifestEnvelope(envelope);
      const artifact = manifest.artifacts[archKey()];
      const expected = String(artifact.sha256).toLowerCase();
      // The pin is an extra constraint, never a substitute for or a
      // bypass around signature verification (checked above).
      if (ENGINE_SHA256 && expected !== ENGINE_SHA256) throw new Error('manifest hash does not match pin');
      // Anti-replay: seq is monotonic; any lower seq is refused.
      if (manifest.seq < state.acceptedSeq) throw new Error('manifest seq replay refused');
      const sameSeq = manifest.seq === state.acceptedSeq;
      if (sameSeq) {
        const cached = cachedArtifact();
        if (cached && sha256File(cached.path) === expected) {
          log(`engine up to date (version ${manifest.version}, release ${manifest.seq})`);
          return cached;
        }
        // Same seq but the cached artifact is missing/corrupt: the
        // signed manifest is the authority, so re-download the exact
        // same artifact (self-heal). A same-seq manifest naming a
        // different artifact than the cached envelope is refused.
        try {
          const cachedManifest = verifyManifestEnvelope(
            JSON.parse(fs.readFileSync(CACHE_MANIFEST, 'utf8')));
          const cachedHash = String(
            cachedManifest.artifacts[archKey()].sha256).toLowerCase();
          if (cachedManifest.seq === manifest.seq && cachedHash !== expected) {
            throw new Error('manifest seq already accepted with different artifact; refusing');
          }
        } catch (e) {
          if (/different artifact/.test(e.message)) throw e;
          // Unreadable cached envelope: fall through to self-heal.
        }
        logError('cached engine artifact missing or corrupt; re-downloading the accepted release');
      } else if (Date.parse(manifest.expiresAt) <= Date.now()) {
        throw new Error('manifest expired; refusing new manifest (verified cache unaffected)');
      }
      fs.mkdirSync(CACHE_DIR, { recursive: true, mode: 0o700 });
      const target = cacheArtifactPath(artifact.entry);
      const tmp = target + '.download';
      const actual = await fetchCappedToFile(artifact.url, tmp, artifact.size, 180000);
      if (actual !== expected) {
        try { fs.unlinkSync(tmp); } catch (e) { /* ignore */ }
        throw new Error('engine hash verification failed');
      }
      try { fs.chmodSync(tmp, 0o700); } catch (e) { /* ignore */ }
      // Phase 1: record acceptance + pending switch in state.
      state.pendingEngine = {
        seq: manifest.seq, entry: artifact.entry, sha256: expected,
        envelope, prevAcceptedSeq: state.acceptedSeq,
      };
      state.acceptedSeq = manifest.seq;
      recordRelease(manifest.version, manifest.seq);
      persistState();
      // Phase 2: rename artifact + envelope into place, clear pending.
      fs.renameSync(tmp, target);
      try { fs.chmodSync(target, 0o700); } catch (e) { /* ignore */ }
      writeSecret(CACHE_MANIFEST, JSON.stringify(envelope, null, 2));
      delete state.pendingEngine;
      persistState();
      log(`engine updated (version ${manifest.version}, release ${manifest.seq})`);
      return { kind: manifest.kind, path: target, args: manifest.args, seq: manifest.seq };
    } catch (e) {
      logError(`engine update failed: ${e.message}`);
      const cached = cachedArtifact();
      if (cached) {
        logError('using cached verified engine');
        return cached;
      }
      throw new Error('engine update failed and no verified cache available; refusing to start');
    }
  }
  // Local / offline form (explicit operator choice, declared).
  if (ENGINE_LOCAL && fs.existsSync(ENGINE_LOCAL)) {
    log('engine form: local artifact (ENGINE_PATH); manifest verification not applied to this form');
    if (ENGINE_SHA256 && sha256File(ENGINE_LOCAL) !== ENGINE_SHA256) {
      const cached = cachedArtifact();
      if (cached) {
        logError('local engine hash mismatch, using cached verified engine');
        return cached;
      }
      throw new Error('local engine hash verification failed; refusing to start');
    }
    const kind = ENGINE_KIND === 'go' ? 'go' : 'node';
    return { kind, path: ENGINE_LOCAL };
  }
  const cached = cachedArtifact();
  if (cached) return cached;
  throw new Error('no engine module found; refusing to start');
}

// ---- subscription content (registered by the engine) ----
let subscriptionContent = null;
const subHits = new Map();

function notFound(res) { notFoundPage(res); }

// Constant-time equality for tokens/passwords/CSRF: hash both sides to a
// fixed length first, so neither length nor prefix leaks through timing
// or an early length check.
function constEq(given, expected) {
  const a = crypto.createHash('sha256').update(String(given === undefined || given === null ? '' : given)).digest();
  const b = crypto.createHash('sha256').update(String(expected === undefined || expected === null ? '' : expected)).digest();
  return crypto.timingSafeEqual(a, b);
}

function tokenOk(given) {
  const ok = constEq(given, subToken);
  return Boolean(given) && ok;
}

// Client identity for rate limiting. Forwarding headers are forgeable,
// so they are ignored by default; only enable TRUST_PROXY when the
// platform itself strips and re-injects them (explicit operator opt-in).
// TRUST_PROXY: unset/false = ignore forwarding headers; true/1 = one
// trusted hop; N = N trusted hops. The client is the entry N places
// from the right of X-Forwarded-For (each trusted proxy appended the
// address it saw); entries left of that are client-forgeable.
const TRUST_PROXY_HOPS = (() => {
  const v = String(process.env.TRUST_PROXY || '').trim().toLowerCase();
  if (['true', 'yes', 'on'].includes(v)) return 1;
  const n = parseInt(v, 10);
  return Number.isInteger(n) && n > 0 ? Math.min(n, 10) : 0;
})();
function clientIp(req) {
  const direct = (req.socket && req.socket.remoteAddress) || 'unknown';
  if (!TRUST_PROXY_HOPS) return direct;
  const parts = String(req.headers['x-forwarded-for'] || '')
    .split(',').map((x) => x.trim()).filter(Boolean).slice(-20);
  const candidate = parts[parts.length - TRUST_PROXY_HOPS];
  return candidate && /^[0-9a-fA-F:.]+$/.test(candidate) ? candidate : direct;
}
function requestIsHttps(req) {
  if (req.socket && req.socket.encrypted) return true;
  // Only used to decide Secure/__Host- cookie attributes; a forged
  // header can at most make the operator's own cookie stricter.
  return String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';
}

// Path-alias normalization, applied before routing so every alias of an
// authenticated endpoint (percent-encoding, duplicate slashes, dot
// segments, trailing slash, backslashes) hits the same handler and the
// same IP-keyed rate-limit bucket. Paths stay case-sensitive: a
// differently-cased path is simply an ordinary 404.
function normalizePath(rawPathname) {
  let p;
  try { p = decodeURIComponent(rawPathname); } catch (e) { return null; }
  p = p.replace(/\\/g, '/').replace(/\/{2,}/g, '/');
  const parts = [];
  for (const seg of p.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') { parts.pop(); continue; }
    parts.push(seg);
  }
  return '/' + parts.join('/');
}

const RESERVED_PATHS = new Set(['admin', 'api', 'assets', 'features', 'pricing',
  'docs', 'about', 'hooks', 'changelog', 'login', 'save', 'logout', 'favicon.ico', 'favicon.svg', 'robots.txt']);
function validRouteSegment(v) {
  return /^[A-Za-z0-9][A-Za-z0-9._~-]{0,63}$/.test(String(v || ''))
    && !RESERVED_PATHS.has(String(v).toLowerCase());
}

function pruneRateMap(map, expired) {
  if (map.size <= 1000) return;
  for (const [k, v] of map) if (expired(v)) map.delete(k);
}


// ---- admin console ----
// Ordinary /admin: site settings only, no secrets, behind the same
// session gate as the special console (unauthenticated = ordinary 404).
// Special console: a random special path that first shows the ordinary
// 404 page; clicking the 404 title enters the password gate. Inside the gate variables are shown
// in plaintext (user decision), saving writes state (0600 atomic) and
// triggers engine rebuild/reconnect via applySettings. Default password is
// a hard-to-guess value stored masked in code, changeable in-console, no
// forced change. Login failures are rate-limited with lockout; console
// responses are no-store; forms carry CSRF tokens.
const DEFAULT_ADMIN_PASSWORD = ['QqMpg','he94F','YAgr6','jxSln'].join('');
if (!state.siteSettings || typeof state.siteSettings !== 'object') state.siteSettings = {};
// Independent site seed: never leaves state.json (0600), never logged,
// never in any API. Separate from instanceId so seeing the instance id
// does not reveal the site's seeded appearance. SITE_SEED env may pin
// the appearance for reproduction; it is visible in panel env, so it
// is unset by default (declared tradeoff).
if (!state.siteSeed) { state.siteSeed = crypto.randomBytes(32).toString('base64url'); stateDirty = true; }
if (!Array.isArray(state.hooks)) state.hooks = [];
let specialPath = ((process.env.CONSOLE_PATH || '').trim()
  || stateValue('specialPath', () => 'console-' + crypto.randomBytes(9).toString('hex'))).replace(/^\/+/, '');
if (stateDirty) persistState();
// A colliding/malformed subscription or console path (e.g. set to a
// reserved site route) would shadow or be shadowed; regenerate instead
// of serving a broken alias. Values are never logged.
if (!validRouteSegment(subPath) || subPath === specialPath) {
  subPath = 'sub-' + crypto.randomBytes(12).toString('hex');
  state.subPath = subPath;
  logError('subscription path was invalid or colliding; regenerated');
  persistState();
}
if (!validRouteSegment(specialPath)) {
  specialPath = 'console-' + crypto.randomBytes(9).toString('hex');
  state.specialPath = specialPath;
  logError('console path was invalid or colliding; regenerated');
  persistState();
}
if (subPath.length < 8 || specialPath.length < 8 || subToken.length < 16) {
  logError('warning: a configured path or token is shorter than recommended '
    + '(paths >= 8 chars, token >= 16); consider rotating it in the console');
}

const sessions = new Map(); // sha256(session token) -> {expiresAt, csrf, key}
const loginAttempts = new Map(); // ip -> {fails, lockedUntil}
// Periodic expiry sweep so rate-limit/session maps cannot grow without
// bound on a long-lived instance (subHits/hookHits are declared below;
// the sweep only runs after module load).
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of sessions) if (v.expiresAt < now) sessions.delete(k);
  for (const [k, v] of loginAttempts) {
    if (v.lockedUntil < now && !v.fails) loginAttempts.delete(k);
  }
  for (const [k, v] of subHits) if (now > v.resetAt) subHits.delete(k);
  for (const [k, v] of hookHits) if (now > v.resetAt) hookHits.delete(k);
}, 60000).unref();

function hashPassword(pw, salt) {
  return crypto.createHash('sha256').update(salt + ':' + pw).digest('hex');
}
function adminPasswordOk(given) {
  // Always run the full comparison, including for empty input and while
  // locked out, so failure timing does not distinguish the cases.
  let ok;
  if (state.adminPasswordHash && state.adminPasswordSalt) {
    ok = constEq(hashPassword(String(given || ''), state.adminPasswordSalt),
      state.adminPasswordHash);
  } else {
    ok = constEq(given, DEFAULT_ADMIN_PASSWORD);
  }
  return Boolean(given) && ok;
}
function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) {
      try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); }
      catch (e) { /* malformed cookie value: ignore */ }
    }
  }
  return out;
}
function sessionKey(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}
// Session cookie name is seeded per instance (stable across restarts,
// different between instances). Over HTTPS it carries the __Host-
// prefix + Secure; over plain HTTP (local/panel preview) the plain
// name is used so sign-in keeps working there.
let cookieBaseName = null;
function sessionCookieName(req) {
  if (!cookieBaseName) {
    const suffix = crypto.createHmac('sha256', String(state.siteSeed || instanceId))
      .update('session-cookie').digest('hex').slice(0, 8);
    cookieBaseName = seedPick('cookie-name',
      ['session', 'sid', 'auth', 'login', 'account']) + '_' + suffix;
  }
  return requestIsHttps(req) ? '__Host-' + cookieBaseName : cookieBaseName;
}
function sessionCookieHeader(req, token, maxAge) {
  const secure = requestIsHttps(req) ? '; Secure' : '';
  return `${sessionCookieName(req)}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure}`;
}
function sessionOf(req) {
  const cookies = parseCookies(req);
  const token = cookies[sessionCookieName(req)]
    || (cookieBaseName && cookies['__Host-' + cookieBaseName])
    || (cookieBaseName && cookies[cookieBaseName]);
  if (!token) return null;
  const key = sessionKey(token);
  const sess = sessions.get(key);
  if (!sess || sess.expiresAt < Date.now()) { sessions.delete(key); return null; }
  return sess;
}
function esc(v) {
  return String(v === undefined || v === null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
function noStore(res) {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
}
function securityHeaders(res, req, opts) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  if (!(opts && opts.noCsp)) {
    res.setHeader('Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'unsafe-inline'; "
      + "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
      + "frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
  }
  if (req && requestIsHttps(req)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  }
}
// One error shape for every client-facing API failure.
function clientError(res, status, message) {
  securityHeaders(res, res.req, { noCsp: true });
  const body = JSON.stringify({ error: message });
  res.writeHead(status, {
    'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body),
    Connection: 'close',
  });
  res.end(body);
  if (res.req && res.req.socket) {
    res.on('finish', () => { try { res.req.socket.destroy(); } catch (e) { /* ignore */ } });
  }
}
// One byte-identical 404 for every not-found case: ordinary misses,
// unauthorized subscription, unauthenticated /admin and console,
// wrong password, CSRF failure, and rate-limit lockout all return the
// same status, headers (no cookies, no cache directives), and body.
// The title click appends the login suffix relative to the current
// path, which preserves the hidden console entry without the response
// itself distinguishing the real console path from any other miss.
// The 404 body is seeded per instance: copy, palette, layout and the
// hidden-entry mechanism variant differ between instances while every
// miss on the same instance stays byte-identical. The mechanism always
// appends the login suffix to the current path; only its presentation
// (title link / footer dot / keyboard sequence) varies by seed.
let notFoundBodyCache = null;
function notFoundBody() {
  if (notFoundBodyCache) return notFoundBodyCache;
  const prof = siteProfile();
  const p = prof.palette;
  const titles = ['404 — page not found', '404 · Not found', 'Page not found',
    '404 — nothing here', 'Not found (404)'];
  const title = seedPick('404-title', titles);
  const copies = [
    'The page you are looking for does not exist.',
    'That page could not be found on this site.',
    'Sorry, there is nothing at this address.',
    'The link may be old, or the page may have moved.',
  ];
  const copy = seedPick('404-copy', copies);
  const homeLabel = seedPick('404-home', ['Back to home', 'Return home', 'Go to the homepage', 'Home']);
  const align = seedPick('404-align', ['center', 'left']);
  const top = seedPick('404-top', [48, 64, 80, 96]);
  const mechanism = Math.floor(seedStream('404-mechanism')() * 3);
  const go = "location.pathname+='/login';return false";
  let heading;
  let extra = '';
  if (mechanism === 0) {
    heading = `<h1><a href="#" style="color:inherit;text-decoration:none" onclick="${go}">${esc(title)}</a></h1>`;
  } else if (mechanism === 1) {
    heading = `<h1>${esc(title)}</h1>`;
    extra = `<p style="color:${p.muted}"><a href="#" style="color:inherit;text-decoration:none" onclick="${go}">.</a></p>`;
  } else {
    heading = `<h1>${esc(title)}</h1>`;
    extra = '<script>var k="";document.addEventListener("keydown",function(e){'
      + 'k=(k+e.key).slice(-5);if(k==="login"){location.pathname+="/login";}});</script>';
  }
  notFoundBodyCache = '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
    + `<title>${esc(title)}</title><link rel="icon" href="/favicon.ico"></head>`
    + `<body style="font-family:system-ui,sans-serif;text-align:${align};`
    + `margin:${top}px auto;max-width:560px;padding:0 20px;background:${p.bg};color:${p.ink}">`
    + heading
    + `<p>${esc(copy)}</p>`
    + `<p><a href="/" style="color:${p.accent}">${esc(homeLabel)}</a></p>`
    + extra + '</body></html>';
  return notFoundBodyCache;
}
function notFoundPage(res) {
  const body = notFoundBody();
  securityHeaders(res, res.req);
  res.writeHead(404, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(res.req && res.req.method === 'HEAD' ? undefined : body);
}
const FORM_BODY_MAX = 65536;
function readBody(req) {
  return new Promise((resolve) => {
    let data = '';
    let settled = false;
    const done = (params, tooLarge) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      params.tooLarge = Boolean(tooLarge);
      resolve(params);
    };
    const timer = setTimeout(() => {
      try { req.destroy(); } catch (e) { /* ignore */ }
      done(new URLSearchParams(), true);
    }, 10000);
    if (timer.unref) timer.unref();
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > FORM_BODY_MAX) {
        req.pause();
        done(new URLSearchParams(), true);
      }
    });
    req.on('end', () => done(new URLSearchParams(data), false));
    req.on('error', () => done(new URLSearchParams(), false));
    req.on('close', () => done(new URLSearchParams(data), false));
  });
}
function effectiveSetting(key) {
  if (MODE_ENUMS[key]) return effectiveMode(key);
  if (state.settings[key] !== undefined) return state.settings[key];
  return process.env[key] || '';
}
const CONSOLE_VARS = [
  ['CHANNEL_MODE', '接入通道形态', 'restart', [
    ['single-a', '单通道 A（推荐，现代客户端）'],
    ['single-b', '单通道 B（兼容类客户端）'],
    ['single-c', '单通道 C（密码式客户端）'],
    ['compat-all', '三通道兼容（完整旧形态，特征最明显，仅多客户端混用时选）'],
  ]],
  ['SUB_MODE', '订阅形态', 'hot', [
    ['account', '账号内（推荐，无公开订阅端点，控制台复制）'],
    ['mixed', '混合（订阅端点+控制台，特征更明显）'],
  ]],
  ['NAME', '节点前缀', 'hot'], ['EDGE_HOST', '优选接入地址', 'hot'], ['EDGE_PORT', '优选接入端口', 'hot'],
  ['TUNNEL_DOMAIN', '固定接入域名', 'restart'], ['TUNNEL_CREDENTIAL', '固定接入凭据', 'restart'],
  ['BOT_TOKEN', 'TG Bot Token', 'hot'], ['CHAT_ID', 'TG Chat ID', 'hot'],
  ['AUTO_ACCESS', '保活开关(true/false)', 'restart'], ['PROJECT_URL', '保活项目URL', 'restart'],
  ['ENGINE_MANIFEST_URL', '引擎更新清单URL（须 https）', 'launcher-restart'],
];
function consolePage(sess, notice) {
  const status = getStatus();
  const publicDomain = status.engine
    ? (status.engine.publicDomain || status.engine.tunnelDomain || '') : '';
  const tempDomain = status.engine && status.engine.domainKind === 'temporary'
    ? publicDomain : '';
  const rows = CONSOLE_VARS.map(([key, label, effect, options]) => {
    const ph = key === 'TUNNEL_DOMAIN' && tempDomain ? ` placeholder="临时隧道：${esc(tempDomain)}（填固定域名保存即更新）"` : '';
    const value = key === 'TUNNEL_DOMAIN' && tempDomain && !effectiveSetting(key) ? '' : effectiveSetting(key);
    const effectLabel = effect === 'hot' ? '热生效'
      : effect === 'launcher-restart' ? '启动器重启生效' : '引擎重启生效';
    let source = '';
    if (options) {
      const src = resolveMode(key).source;
      source = ' · 来源：' + ({ console: '控制台保存', env: '环境变量',
        'legacy-pin': '旧版钉住（保存即确认）', 'fresh-default': '新装默认（保存即确认）' }[src] || src);
    } else if (state.settings[key] === undefined && process.env[key]) {
      source = ' · 来源：环境变量（清空不会删除环境值）';
    }
    const head = `<label>${label} <small>${key} · ${effectLabel}${source}</small>`;
    if (options) {
      const opts = options.map(([v, text]) =>
        `<option value="${esc(v)}"${v === value ? ' selected' : ''}>${esc(text)}</option>`).join('');
      let note = '';
      if (key === 'CHANNEL_MODE') {
        note = '<small>三通道兼容保留完整旧形态，是模板识别最容易命中的组合；单通道为推荐形态'
          + '（指节点面只保留一条通道，入口层仍在）。'
          + '切换后未选通道的节点立即失效，订阅内容随之增减。'
          + (tempDomain ? '当前为临时域名（预览/试用档，重启即换址、旧址立即失效）：切换通道将重连并更换域名，客户端需重新导入；长期使用请填固定域名（生产档）。' : '')
          + '</small>';
      } else if (key === 'SUB_MODE') {
        note = '<small>切到账号内后，已分发的订阅 URL 立即失效（与普通 404 无区别），'
          + '节点本身不受影响；切回混合即恢复原路径与令牌。'
          + '关的是公开端点：节点内容仍可在本页与 TG（如已开启）取回，请勿转发。'
          + '账号内形态下下方订阅路径/令牌只读，保切回时原样恢复。</small>';
      }
      return head + `<select name="${key}">${opts}</select>${note}</label>`;
    }
    return head + `<input name="${key}" value="${esc(value)}"${ph}></label>`;
  }).join('');
  return `<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8"><title>控制台</title>`
    + `<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:32px auto;padding:0 16px;color:#16213a}`
    + `label{display:block;margin:14px 0}input,textarea,select{width:100%;padding:8px;margin-top:4px;box-sizing:border-box}`
    + `small{color:#667}.save{position:fixed;right:24px;bottom:24px;padding:12px 28px;font-size:16px;`
    + `background:#3454d1;color:#fff;border:0;border-radius:8px;cursor:pointer;box-shadow:0 4px 16px rgba(0,0,0,.25)}</style></head><body>`
    + `<h1>${esc(siteProfile().name)} 控制台</h1>${notice ? `<p>${esc(notice)}</p>` : ''}`
    + (status.corruptStateBackups
      ? `<p>提醒：runtime 中留有 ${status.corruptStateBackups} 份损坏状态备份（state.json.corrupt-*），确认身份无误后请手动删除，避免备份里残留旧秘密。</p>` : '')
    + ((status.channelSource === 'legacy-pin' || status.subSource === 'legacy-pin')
      ? `<form method="post" action="/${esc(specialPath)}/adopt">`
        + `<input type="hidden" name="csrf" value="${esc(sess.csrf)}">`
        + '<p>当前为旧版钉住形态（三通道/混合订阅，特征最明显）。一键采纳推荐形态（单通道 A + 账号内）：'
        + `将失效 ${Math.max(0, status.channelCount - 1)} 条未选通道节点`
        + (status.subMode === 'mixed' ? '，已分发的订阅 URL 将失效（节点本身不受影响）' : '')
        + (tempDomain ? '，且临时域名将更换、客户端需重新导入' : '')
        + '。</p><button type="submit">一键采纳推荐形态</button></form>'
      : '')
    + `<p>引擎：${esc(status.engineKind || 'dry-run')} · 状态：${esc(status.engine ? status.engine.state : 'unknown')}`
    + ` · 接入域名：${esc(publicDomain || '-')}`
    + ` · 通道形态：${esc(status.channelMode)}（${status.channelCount} 通道）`
    + ` · 订阅形态：${esc(status.subMode)} · 安装类型：${esc(status.installKind || '-')}`
    + ` · 设置版本：${status.settingsRevision}</p>`
    + `<label>节点订阅 (base64)<textarea id="sub" rows="4" readonly>${esc(subscriptionContent || '')}</textarea></label>`
    + `<button type="button" onclick="navigator.clipboard.writeText(document.getElementById('sub').value)">复制订阅</button>`
    + `<p><a href="/hooks/manage">Webhook 调试台（端点管理）</a> · <a href="/admin">站点设置</a></p>`
    + `<form method="post" action="/${esc(specialPath)}/save">`
    + `<input type="hidden" name="csrf" value="${esc(sess.csrf)}">`
    + rows
    + `<label>订阅路径 <small>SUB_PATH · 热生效${status.subMode === 'account' ? ' · 当前停用且只读（账号内形态），切回混合恢复可编辑' : ''}</small><input name="SUB_PATH" value="${esc(subPath)}"${status.subMode === 'account' ? ' readonly' : ''}></label>`
    + `<label>订阅令牌 <small>SUB_TOKEN · 热生效${status.subMode === 'account' ? ' · 当前停用且只读（账号内形态），切回混合恢复可编辑' : ''}</small><input name="SUB_TOKEN" value="${esc(subToken)}"${status.subMode === 'account' ? ' readonly' : ''}></label>`
    + `<label>控制台路径 <small>CONSOLE_PATH · 热生效</small><input name="CONSOLE_PATH" value="${esc(specialPath)}"></label>`
    + `<label>控制台口令 <small>留空不改 · 热生效</small><input name="ADMIN_PASSWORD" type="password" value="" autocomplete="new-password"></label>`
    + `<button class="save" type="submit">保存</button></form>`
    + `<form method="post" action="/${esc(specialPath)}/logout"><input type="hidden" name="csrf" value="${esc(sess.csrf)}"><button type="submit">退出登录</button></form>`
    + `</body></html>`;
}
function loginPage(error) {
  return `<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8"><title>登录</title></head>`
    + `<body style="font-family:system-ui,sans-serif;max-width:360px;margin:80px auto;color:#16213a">`
    + `<h1>登录</h1>${error ? `<p>${esc(error)}</p>` : ''}`
    + `<form method="post" action="/${esc(specialPath)}/login">`
    + `<label>口令<input name="password" type="password" autocomplete="current-password" style="width:100%;padding:8px"></label>`
    + `<button type="submit" style="margin-top:16px;padding:10px 24px">进入</button></form></body></html>`;
}
async function handleAdmin(req, res, urlPath) {
  // Ordinary /admin: site settings only, never secrets -- and behind the
  // same session gate as the special console. Unauthenticated requests
  // (any method, any alias) get the identical ordinary 404: no login
  // page, no cookie, no distinguishing header.
  if (urlPath === '/admin') {
    const sess = sessionOf(req);
    if (!sess) return notFoundPage(res);
    if (req.method === 'POST') {
      const body = await readBody(req);
      if (body.tooLarge) return clientError(res, 413, 'payload too large');
      if (!constEq(body.get('csrf') || '', sess.csrf)) return notFoundPage(res);
      state.siteSettings.siteName = String(body.get('siteName') || '').slice(0, 80);
      state.siteSettings.announcement = String(body.get('announcement') || '').slice(0, 500);
      persistState();
    } else if (req.method !== 'GET' && req.method !== 'HEAD') {
      return notFoundPage(res);
    }
    noStore(res);
    return send(res, 200, 'text/html; charset=utf-8',
      page('Admin', 'Site settings',
        `<form method="post" action="/admin"><input type="hidden" name="csrf" value="${esc(sess.csrf)}">`
        + `<label>Site name<input name="siteName" value="${esc(state.siteSettings.siteName || '')}" placeholder="${esc(siteProfile().name)}"></label>`
        + `<label>Announcement<input name="announcement" value="${esc(state.siteSettings.announcement || '')}"></label>`
        + `<button type="submit">Save</button></form>`
        + `<p><a href="/${esc(specialPath)}">Console</a> · <a href="/hooks/manage">Webhook endpoints</a></p>`));
  }
  // Special console.
  if (urlPath === `/${specialPath}`) {
    const sess = sessionOf(req);
    if (sess && (req.method === 'GET' || req.method === 'HEAD')) {
      noStore(res);
      return send(res, 200, 'text/html; charset=utf-8', consolePage(sess));
    }
    return notFoundPage(res);
  }
  if (urlPath === `/${specialPath}/login`) {
    if (req.method === 'GET' || req.method === 'HEAD') {
      noStore(res);
      return send(res, 200, 'text/html; charset=utf-8', loginPage());
    }
    if (req.method !== 'POST') return notFoundPage(res);
    const ip = clientIp(req);
    pruneRateMap(loginAttempts, (v) => v.lockedUntil < Date.now() && !v.fails);
    const att = loginAttempts.get(ip) || { fails: 0, lockedUntil: 0 };
    const body = await readBody(req);
    if (body.tooLarge) return notFoundPage(res); // same shape as any miss
    // Compare even while locked so lockout, wrong password, and an
    // ordinary miss stay indistinguishable in status/headers/body.
    const ok = adminPasswordOk(body.get('password'));
    if (att.lockedUntil > Date.now()) return notFoundPage(res);
    if (!ok) {
      att.fails += 1;
      if (att.fails >= 5) { att.lockedUntil = Date.now() + 15 * 60000; att.fails = 0; }
      loginAttempts.set(ip, att);
      return notFoundPage(res);
    }
    loginAttempts.delete(ip);
    const token = crypto.randomBytes(32).toString('base64url');
    const key = sessionKey(token);
    sessions.set(key, {
      key, expiresAt: Date.now() + 12 * 3600000,
      csrf: crypto.randomBytes(16).toString('hex'),
    });
    noStore(res);
    securityHeaders(res, req);
    res.writeHead(303, {
      Location: `/${specialPath}`,
      'Set-Cookie': sessionCookieHeader(req, token, 43200),
    });
    return res.end();
  }
  if (urlPath === `/${specialPath}/save` || urlPath === `/${specialPath}/logout`
    || urlPath === `/${specialPath}/adopt`) {
    const sess = sessionOf(req);
    if (!sess || req.method !== 'POST') return notFoundPage(res);
    const body = await readBody(req);
    if (body.tooLarge) return clientError(res, 413, 'payload too large');
    if (!constEq(body.get('csrf') || '', sess.csrf)) return notFoundPage(res);
    if (urlPath.endsWith('/adopt')) {
      let result;
      try {
        result = applySettings({ CHANNEL_MODE: 'single-a', SUB_MODE: 'account' });
      } catch (e) {
        noStore(res);
        return send(res, 200, 'text/html; charset=utf-8', consolePage(sess, `采纳失败：${e.message}`));
      }
      noStore(res);
      return send(res, 200, 'text/html; charset=utf-8',
        consolePage(sess, `已采纳推荐形态（设置版本 ${result.revision}）；未选通道节点与旧订阅 URL 已失效，请在本页复制新订阅分发`));
    }
    if (urlPath.endsWith('/logout')) {
      sessions.delete(sess.key);
      noStore(res);
      securityHeaders(res, req);
      res.writeHead(303, { Location: '/', 'Set-Cookie': sessionCookieHeader(req, '', 0) });
      return res.end();
    }
    // Mode enums are validated before any rotation/persist so an
    // invalid submission is rejected whole, with a visible notice.
    for (const key of Object.keys(MODE_ENUMS)) {
      const v = body.get(key);
      if (v !== null && v !== '' && !MODE_ENUMS[key].includes(v)) {
        noStore(res);
        return send(res, 200, 'text/html; charset=utf-8',
          consolePage(sess, `保存被拒绝：${key} 取值无效，未做任何更改`));
      }
    }
    // Subscription / console rotation (hot). Invalid or reserved values
    // are ignored rather than creating a colliding alias.
    const warnings = [];
    // Account form: subscription route is read-only so switching back
    // to mixed restores the original URL exactly.
    const subEditable = effectiveMode('SUB_MODE') === 'mixed'
      || body.get('SUB_MODE') === 'mixed';
    const newSubPath = String(body.get('SUB_PATH') || '').trim().replace(/^\/+/, '');
    if (subEditable && newSubPath && newSubPath !== subPath && validRouteSegment(newSubPath)
      && newSubPath !== specialPath) { subPath = newSubPath; state.subPath = subPath; }
    if (newSubPath && newSubPath.length < 8) warnings.push('订阅路径过短（建议至少 8 字符）');
    const newSubToken = String(body.get('SUB_TOKEN') || '').trim();
    if (subEditable && newSubToken && newSubToken !== subToken) { subToken = newSubToken; state.subToken = subToken; }
    if (newSubToken && newSubToken.length < 16) warnings.push('订阅令牌过短（建议至少 16 字符）');
    const newConsolePath = String(body.get('CONSOLE_PATH') || '').trim().replace(/^\/+/, '');
    if (newConsolePath && newConsolePath.length < 8) warnings.push('控制台路径过短（建议至少 8 字符）');
    const newPassword = String(body.get('ADMIN_PASSWORD') || '');
    if (newPassword) {
      if (newPassword.length < 10) warnings.push('控制台口令过短（建议至少 10 字符）');
      state.adminPasswordSalt = crypto.randomBytes(12).toString('hex');
      state.adminPasswordHash = hashPassword(newPassword, state.adminPasswordSalt);
      // Password change kicks every other session.
      for (const key of [...sessions.keys()]) {
        if (key !== sess.key) sessions.delete(key);
      }
      warnings.push('口令已更新，其他登录会话已被踢下线');
    }
    persistState();
    const patch = {};
    for (const [key] of CONSOLE_VARS) {
      if (body.has(key)) patch[key] = body.get(key);
    }
    let result;
    try { result = applySettings(patch); } catch (e) {
      noStore(res);
      return send(res, 200, 'text/html; charset=utf-8', consolePage(sess, `保存被拒绝：${e.message}`));
    }
    if (newConsolePath && newConsolePath !== specialPath
      && validRouteSegment(newConsolePath) && newConsolePath !== subPath) {
      specialPath = newConsolePath;
      state.specialPath = specialPath;
      persistState();
    }
    noStore(res);
    const savedNote = result.changed && result.changed.length
      ? `已保存（设置版本 ${result.revision}，变更：${result.changed.join(', ')}）`
      : (result.persisted && result.persisted.length
        ? `已保存（设置版本 ${result.revision}，形态选择已确认落盘，未重启引擎）`
        : '已保存（无变更，未重启引擎）');
    return send(res, 200, 'text/html; charset=utf-8',
      consolePage(sess, warnings.length ? `${savedNote}；${warnings.join('；')}` : savedNote));
  }
  return null; // not an admin route
}

// ---- seeded site ----
// The default site is generated from a per-instance seed: brand name,
// tagline, feature copy, palette, layout variant, pricing tiers,
// changelog and docs wording all differ between instances in the ways
// real sites differ, and stay stable across restarts (state-persisted
// seed). No hidden fingerprinting (no zero-width chars, whitespace or
// meta encoding, no meaningless asset-hash jitter): every difference
// is visible content a real operator could have chosen. Operator
// settings (site name / announcement in /admin) override seeded
// values; a custom homepage file overrides the seeded homepage whole.
const startedAt = Date.now();
function seedStream(label) {
  const seed = (process.env.SITE_SEED || '').trim() || state.siteSeed;
  const digest = crypto.createHmac('sha256', String(seed)).update('site-' + label).digest();
  let a = digest.readUInt32LE(0) || 1;
  // mulberry32: small deterministic PRNG, seeded per label so adding
  // a new seeded field never reshuffles the existing ones.
  return function next() {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function seedPick(label, arr) {
  const rnd = seedStream(label);
  return arr[Math.floor(rnd() * arr.length)];
}
function seedShuffle(label, arr) {
  const rnd = seedStream(label);
  const out = arr.slice();
  for (let i = out.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rnd() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}
const NAME_A = ['North', 'Bright', 'Swift', 'Clear', 'Prime', 'Nova', 'Vertex', 'Harbor',
  'Summit', 'Pixel', 'Orbit', 'Atlas', 'Beacon', 'Cinder', 'Drift', 'Ember'];
const NAME_B = ['flow', 'stack', 'forge', 'lane', 'works', 'base', 'port', 'grid',
  'loop', 'nest', 'path', 'yard', 'dock', 'field', 'wave', 'line'];
const NAME_C = ['', '', ' Labs', ' Studio', ' Cloud', ' HQ', ' Systems', ' App'];
const TAGLINES = [
  'A personal webhook inbox for inspecting incoming requests.',
  'Receive, inspect and replay webhooks from one small workspace.',
  'Point a provider at your endpoint and read every delivery.',
  'A single-operator tool for debugging webhook deliveries.',
  'Capture webhook payloads with headers and signature checks.',
  'Your own receiving address for provider callbacks.',
  'See exactly what services send you, as they send it.',
  'A quiet place to debug integrations.',
];
const FEATURE_POOL = [
  { name: 'Delivery history', summary: 'Deliveries are kept for 7 days, up to 200 per endpoint.' },
  { name: 'Signature checks', summary: 'Optional HMAC-SHA256 verification per endpoint.' },
  { name: 'Replay', summary: 'Send a stored delivery to the same endpoint again.' },
  { name: 'Copy as curl', summary: 'Turn any delivery into a curl command.' },
  { name: 'Masked credentials', summary: 'Authorization and cookie headers are masked in storage.' },
  { name: 'Token rotation', summary: 'Rotate an endpoint address without recreating it.' },
  { name: 'Rate limits', summary: 'Per-endpoint and per-address limits keep the inbox usable.' },
  { name: 'Self-hosted', summary: 'One instance, one operator, your own data directory.' },
];
// The webhook debugger is the real, working module of this site (see
// /hooks); it always appears in the feature list, wording seeded.
const HOOK_FEATURES = [
  { name: 'Webhook debugger', summary: 'Give any service a public receiving address and inspect every request it sends.' },
  { name: 'Webhook inbox', summary: 'Create an endpoint, point a provider at it, and read payloads as they arrive.' },
  { name: 'Request inspector', summary: 'Capture webhook deliveries with headers, body and signature checks.' },
];
const PALETTES = [
  { bg: '#ffffff', ink: '#16213a', accent: '#3454d1', muted: '#667085', border: '#e5e9f2' },
  { bg: '#fbfaf7', ink: '#2b2118', accent: '#b45309', muted: '#7a6a5c', border: '#ece2d4' },
  { bg: '#f7fbf9', ink: '#12312a', accent: '#0f766e', muted: '#5f7a72', border: '#dcebe4' },
  { bg: '#fdf7fa', ink: '#38182b', accent: '#be185d', muted: '#8a6478', border: '#f3dbe6' },
  { bg: '#f8f9fc', ink: '#1e2433', accent: '#6d28d9', muted: '#6b7280', border: '#e3e6f0' },
  { bg: '#101827', ink: '#e8edf7', accent: '#7aa2ff', muted: '#9aa7bd', border: '#26324a' },
  { bg: '#fffdf5', ink: '#33301c', accent: '#a16207', muted: '#7d7757', border: '#efe8c8' },
  { bg: '#f5f8fb', ink: '#173042', accent: '#0369a1', muted: '#5d7c8f', border: '#d9e7f0' },
  { bg: '#fbf7f3', ink: '#33231d', accent: '#c2410c', muted: '#8a7163', border: '#f0e0d3' },
  { bg: '#f6f7f4', ink: '#232b1e', accent: '#4d7c0f', muted: '#6d7a63', border: '#e2e8d8' },
];
function siteProfile() {
  const seededName = seedPick('name-a', NAME_A) + seedPick('name-b', NAME_B)
    + seedPick('name-c', NAME_C);
  const name = (state.siteSettings.siteName || '').trim() || seededName;
  const featureCount = 3 + Math.floor(seedStream('feature-count')() * 3); // 3-5 + webhook
  const features = seedShuffle('features', FEATURE_POOL).slice(0, featureCount);
  features.splice(Math.floor(seedStream('hook-feature-pos')() * (features.length + 1)),
    0, seedPick('hook-feature', HOOK_FEATURES));
  // Single-tenant tool: no pricing tiers. The /pricing route explains
  // the deployment forms instead (preview vs production address).
  const tiers = [
    { name: seedPick('tier-1', ['Preview address', 'Temporary address', 'Try-it address']),
      price: 'No setup', blurb: 'A temporary public address for trying things out. It changes on restart and the old address stops working immediately.' },
    { name: seedPick('tier-2', ['Fixed address', 'Production address', 'Your own domain']),
      price: 'Your domain', blurb: 'Bind your own domain for a stable address that survives restarts. Recommended for anything long-lived.' },
    { name: seedPick('tier-3', ['Self-hosted', 'Single instance', 'One operator']),
      price: 'Included', blurb: 'This is a single-operator tool: one instance, one admin, data stored locally.' },
  ];
  // Changelog is the real release record (install + accepted engine
  // updates with their actual dates), newest first.
  const changelog = (state.releaseLog || []).slice().reverse()
    .map((e) => ({ version: e.version, date: e.date, text: e.text }));
  return {
    name,
    announcement: (state.siteSettings.announcement || '').trim(),
    tagline: seedPick('tagline', TAGLINES),
    features,
    palette: seedPick('palette', PALETTES),
    heroAlign: seedPick('hero-align', ['left', 'center']),
    columns: seedPick('columns', [2, 3]),
    sectionOrder: seedShuffle('section-order', ['features', 'pricing', 'changelog']),
    footerLinks: seedShuffle('footer-links',
      [['Features', '/features'], ['Pricing', '/pricing'], ['Docs', '/docs'],
       ['Webhooks', '/hooks'], ['Changelog', '/changelog'], ['About', '/about']])
      .slice(0, 3 + Math.floor(seedStream('footer-count')() * 3)),
    tiers,
    changelog,
    docsVariant: Math.floor(seedStream('docs')() * 3),
  };
}
function siteCss() {
  const p = siteProfile().palette;
  return `body{font-family:system-ui,sans-serif;margin:0;background:${p.bg};color:${p.ink}}`
    + `header{display:flex;justify-content:space-between;padding:16px 24px;border-bottom:1px solid ${p.border}}`
    + `nav a{margin-left:16px;color:${p.accent};text-decoration:none}.brand{font-weight:700;color:${p.ink};text-decoration:none}`
    + `main{max-width:880px;margin:40px auto;padding:0 20px}footer{padding:24px;color:${p.muted};text-align:center}`
    + `.hero-center{text-align:center}.grid{display:grid;gap:16px}.cols-2{grid-template-columns:repeat(2,1fr)}`
    + `.cols-3{grid-template-columns:repeat(3,1fr)}@media(max-width:640px){.grid{grid-template-columns:1fr}}`
    + `code,pre{background:${p.border};padding:2px 6px;border-radius:4px}pre{padding:12px;overflow:auto}`
    + `.announce{border:1px solid ${p.border};border-radius:8px;padding:12px 16px;margin:16px 0}`;
}
function siteJs() {
  const variant = Math.floor(seedStream('app-js')() * 4);
  const year = 'new Date().getFullYear()';
  if (variant === 0) {
    return 'document.addEventListener("DOMContentLoaded",function(){'
      + `var f=document.querySelector("footer");if(f){f.textContent+=" (c) "+${year};}});`;
  }
  if (variant === 1) {
    return `(function(){var f=document.getElementsByTagName("footer")[0];`
      + `if(f){var s=document.createElement("span");s.textContent=" \u00a9 "+${year};f.appendChild(s);}})();`;
  }
  if (variant === 2) {
    return 'document.addEventListener("DOMContentLoaded",function(){'
      + 'var p=location.pathname;document.querySelectorAll("nav a").forEach(function(a){'
      + 'if(a.getAttribute("href")===p){a.style.fontWeight="700";}});'
      + `var f=document.querySelector("footer");if(f){f.innerHTML+=" &copy; "+${year};}});`;
  }
  return 'window.addEventListener("load",function(){'
    + 'document.querySelectorAll("a[href^=\"http\"]").forEach(function(a){'
    + 'a.rel="noopener noreferrer";});'
    + `var f=document.querySelector("footer");if(f){f.textContent+=" \u2014 "+${year};}});`;
}
function healthBody() {
  return seedPick('health', [
    { status: 'ok' }, { ok: true }, { status: 'up' }, { health: 'ok' },
  ]);
}
function faviconSvg() {
  const prof = siteProfile();
  const letter = esc((prof.name || 'S').trim().charAt(0).toUpperCase() || 'S');
  const shape = seedPick('favicon-shape', ['rect', 'circle']);
  const bg = shape === 'circle'
    ? `<circle cx="32" cy="32" r="30" fill="${prof.palette.accent}"/>`
    : `<rect width="64" height="64" rx="12" fill="${prof.palette.accent}"/>`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">${bg}`
    + `<text x="32" y="42" font-family="system-ui,sans-serif" font-size="32" `
    + `font-weight="700" text-anchor="middle" fill="#ffffff">${letter}</text></svg>`;
}
function robotsTxt() {
  const lines = ['User-agent: *'];
  const variant = Math.floor(seedStream('robots')() * 3);
  if (variant === 0) lines.push('Allow: /');
  if (variant === 1) lines.push('Disallow: /hooks/manage', 'Disallow: /admin');
  if (variant === 2) lines.push('Allow: /', 'Disallow: /api/');
  return lines.join('\n') + '\n';
}

function page(title, heading, bodyHtml) {
  const prof = siteProfile();
  return `<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">\n`
    + `<meta name="viewport" content="width=device-width, initial-scale=1">\n`
    + `<meta name="description" content="${esc(prof.tagline)}">`
    + `<meta property="og:title" content="${esc(title)} | ${esc(prof.name)}">`
    + `<meta property="og:description" content="${esc(prof.tagline)}">`
    + `<meta property="og:type" content="${seedPick('og-type', ['website', 'website', 'article'])}">`
    + `<link rel="icon" href="/favicon.ico" type="image/svg+xml">\n`
    + `<title>${esc(title)} | ${esc(prof.name)}</title><link rel="stylesheet" href="/assets/app.css"></head>\n`
    + `<body><header><a class="brand" href="/">${esc(prof.name)}</a>\n`
    + `<nav><a href="/features">Features</a><a href="/pricing">Pricing</a><a href="/hooks">Webhooks</a>`
    + `<a href="/docs">Docs</a><a href="/about">About</a></nav></header>\n`
    + `<main><h1>${esc(heading)}</h1>${bodyHtml}</main>\n`
    + `<footer>${esc(prof.name)} - ${esc(prof.tagline)}<br>`
    + prof.footerLinks.map(([label, href]) => `<a href="${href}">${label}</a>`).join(' · ')
    + `</footer>\n<script src="/assets/app.js"></script></body></html>`;
}
function featuresHtml(prof) {
  return `<div class="grid cols-${prof.columns}">`
    + prof.features.map((f) => `<section><h2>${esc(f.name)}</h2><p>${esc(f.summary)}</p></section>`).join('')
    + '</div>';
}
function pricingHtml(prof) {
  return prof.tiers.map((t) =>
    `<section><h2>${esc(t.name)}</h2><p><strong>${esc(t.price)}</strong></p><p>${esc(t.blurb)}</p></section>`).join('');
}
function changelogHtml(prof) {
  return prof.changelog.map((e) =>
    `<section><h2>${esc(e.version)} <small>${esc(e.date)}</small></h2><p>${esc(e.text)}</p></section>`).join('');
}
function homePage() {
  const prof = siteProfile();
  const sections = {
    features: `<h2>Features</h2>${featuresHtml(prof)}`,
    pricing: `<h2>Pricing</h2>${pricingHtml(prof)}`,
    changelog: `<h2>Latest updates</h2>${changelogHtml({ ...prof, changelog: prof.changelog.slice(0, 2) })}`
      + '<p><a href="/changelog">Full changelog</a></p>',
  };
  return page('Home', prof.tagline,
    `<div class="hero-${prof.heroAlign}"><p>${esc(prof.name)} is a self-hosted, single-operator `
    + `<a href="/hooks">webhook debugger</a>: create a receiving endpoint, point a provider at it, `
    + `and inspect every delivery with its headers, body and signature status.</p></div>`
    + (prof.announcement ? `<div class="announce">${esc(prof.announcement)}</div>` : '')
    + prof.sectionOrder.map((k) => sections[k]).join(''));
}
const PAGES = {
  '/features': () => page('Features', 'What it does', featuresHtml(siteProfile())),
  '/pricing': () => page('Deployment', 'Deployment forms', pricingHtml(siteProfile())
    + '<p>There are no plans or seats: this instance serves one operator. '
    + 'A temporary address suits previews and trials; bind a fixed domain for production use.</p>'),
  '/changelog': () => page('Changelog', 'Changelog', changelogHtml(siteProfile())),
  '/docs': () => {
    const prof = siteProfile();
    const intros = [
      'Create an endpoint, send it a test request, then read the delivery.',
      'This page covers receiving, signature checks and retention.',
      'Everything below describes this instance as it actually behaves.',
    ];
    return page('Docs', 'Documentation',
      `<p>${esc(intros[prof.docsVariant])}</p>`
      + '<p>Addresses: a temporary preview address changes on restart and the old one '
      + 'stops working immediately; a fixed domain stays put and is the production form. '
      + 'Point providers at whichever address this instance currently shows in its console.</p>'
      + '<h2>Webhook debugger</h2>'
      + '<p>Sign in, open <a href="/hooks/manage">your webhook endpoints</a>, and create an endpoint. '
      + 'Providers send requests to <code>POST /hooks/&lt;endpoint-token&gt;</code>; '
      + 'a successful delivery returns <code>200 {"received":true,"id":"..."}</code>. '
      + 'PUT and PATCH are accepted too. Deliveries are kept for 7 days, up to 200 per endpoint; '
      + 'request bodies may be up to 256 KiB.</p>'
      + '<p>To verify signatures, set a signing secret on the endpoint. Send '
      + '<code>X-Signature: sha256=&lt;hex HMAC-SHA256 of the raw body&gt;</code> '
      + '(a bare hex value also works); each delivery is then marked valid or invalid. '
      + 'Credential headers such as Authorization and Cookie are masked in stored deliveries.</p>'
      + '<p>Health is available at <a href="/api/health">/api/health</a>.</p>');
  },
  '/about': () => {
    const prof = siteProfile();
    return page('About', `About ${prof.name}`,
      `<p>${esc(prof.name)} is a self-hosted webhook inbox run by one operator. `
      + 'It receives provider callbacks, stores them briefly, and lets the operator '
      + 'inspect, verify and replay them. There are no public sign-ups.</p>');
  },
  '/hooks': () => {
    const prof = siteProfile();
    const hookFeature = prof.features.find((f) => /webhook|request inspector/i.test(f.name));
    return page('Webhooks', 'Webhook debugger',
      `<p>${esc(hookFeature ? hookFeature.summary : HOOK_FEATURES[0].summary)}</p>`
      + '<p>Create a receiving endpoint, point any provider at '
      + '<code>POST /hooks/&lt;endpoint-token&gt;</code>, and inspect method, headers, body and '
      + 'signature status for every delivery. Successful deliveries return '
      + '<code>200 {"received":true,"id":"..."}</code>.</p>'
      + '<ul><li>HMAC-SHA256 signature verification per endpoint</li>'
      + '<li>Replay a delivery to the same endpoint</li>'
      + '<li>Copy any delivery as a curl command</li>'
      + '<li>7-day retention, 200 deliveries per endpoint, 256 KiB body limit</li></ul>'
      + '<p><a href="/hooks/manage">Open your endpoints</a> (sign-in required).</p>');
  },
};

// Custom homepage: the package ships no index.html; the seeded
// homepage is the default. Operators may drop in their own index.html
// (or point CUSTOM_INDEX_PATH at their file) and it wins whole --
// served byte-for-byte, never injected with seeded content.
// Guardrails: size cap, UTF-8 text, must look like an HTML document;
// anything else falls back to the seeded homepage instead of serving
// a broken or oversized file.
const CUSTOM_INDEX_PATH = path.resolve(process.env.CUSTOM_INDEX_PATH || path.join(__dirname, 'index.html'));
const CUSTOM_INDEX_MAX = parseInt(process.env.CUSTOM_INDEX_MAX_BYTES || String(2 * 1024 * 1024), 10);
let customIndexCache = { mtimeMs: -1, size: -1, html: null, warned: false };
async function customHomepage() {
  try {
    const st = await fs.promises.stat(CUSTOM_INDEX_PATH);
    if (st.mtimeMs === customIndexCache.mtimeMs && st.size === customIndexCache.size) {
      return customIndexCache.html;
    }
    let html = null;
    if (!st.isFile()) throw new Error('not a file');
    if (st.size === 0) throw new Error('empty file');
    if (st.size > CUSTOM_INDEX_MAX) throw new Error(`file exceeds ${CUSTOM_INDEX_MAX} byte limit`);
    const raw = await fs.promises.readFile(CUSTOM_INDEX_PATH);
    if (raw.includes(0)) throw new Error('binary content');
    const text = raw.toString('utf8');
    if (!/<!doctype\s+html|<html[\s>]/i.test(text.slice(0, 4096))) {
      throw new Error('does not look like an HTML document');
    }
    html = text;
    customIndexCache = { mtimeMs: st.mtimeMs, size: st.size, html, warned: false };
    return html;
  } catch (e) {
    // No custom file is the normal seeded-default form, not an error.
    if (e.code !== 'ENOENT' && !customIndexCache.warned) {
      logError(`custom homepage unavailable (${e.message}); serving built-in homepage`);
      customIndexCache.warned = true;
    }
    customIndexCache.html = null;
    return null;
  }
}

function send(res, status, type, body, opts) {
  const buf = Buffer.from(body);
  securityHeaders(res, res.req, opts);
  res.writeHead(status, { 'Content-Type': type, 'Content-Length': buf.length });
  res.end(res.req && res.req.method === 'HEAD' ? undefined : buf);
}


// ---- webhook debugger (real site business) ----
// Account-based: creating/managing endpoints requires the console
// session (no anonymous creation); receiving is the only public write
// surface. Replay is in-site only -- forwarding to arbitrary external
// URLs is deliberately not offered (SSRF / abuse amplifier).
// Endpoint definitions live in state.json (0600); deliveries are
// JSONL files under runtime/hooks/ (0700 dir, 0600 files). Signing
// secrets are stored in state and never echoed back to any page/API.
const HOOKS_DIR = path.join(RUNTIME_DIR, 'hooks');
const HOOK_MAX_ENDPOINTS = parseInt(process.env.HOOK_MAX_ENDPOINTS || '20', 10);
const HOOK_MAX_RECORDS = parseInt(process.env.HOOK_MAX_RECORDS || '200', 10);
const HOOK_RETENTION_MS = parseFloat(process.env.HOOK_RETENTION_DAYS || '7') * 86400000;
const HOOK_BODY_MAX = 256 * 1024;
const HOOK_QUOTA_BYTES = parseInt(process.env.HOOK_QUOTA_BYTES || String(50 * 1024 * 1024), 10);
const HOOK_RATE_ENDPOINT = parseInt(process.env.HOOK_RATE_ENDPOINT_PER_MIN || '120', 10);
const HOOK_RATE_IP = parseInt(process.env.HOOK_RATE_IP_PER_MIN || '60', 10);
const hookHits = new Map(); // bucket key -> {count, resetAt}
const MASKED_HEADERS = new Set(['authorization', 'cookie', 'x-api-key',
  'proxy-authorization', 'x-auth-token']);
function hookRateOk(key, limit) {
  const now = Date.now();
  pruneRateMap(hookHits, (v) => now > v.resetAt);
  const hit = hookHits.get(key);
  if (!hit || now > hit.resetAt) { hookHits.set(key, { count: 1, resetAt: now + 60000 }); return true; }
  hit.count += 1;
  return hit.count <= limit;
}
function hookFile(id) { return path.join(HOOKS_DIR, `${id}.jsonl`); }
function readHookRecords(id) {
  try {
    return fs.readFileSync(hookFile(id), 'utf8').split('\n').filter(Boolean)
      .map((line) => { try { return JSON.parse(line); } catch (e) { return null; } })
      .filter(Boolean);
  } catch (e) { return []; }
}
function writeHookRecords(id, records) {
  fs.mkdirSync(HOOKS_DIR, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(HOOKS_DIR, 0o700); } catch (e) { /* ignore */ }
  writeSecret(hookFile(id), records.map((r) => JSON.stringify(r)).join('\n')
    + (records.length ? '\n' : ''));
}
// Retention: newest HOOK_MAX_RECORDS per endpoint and HOOK_RETENTION_MS
// age, whichever bites first; then a whole-site quota evicts oldest
// deliveries across endpoints. Pruning is incremental: per-endpoint
// stats are cached, so the common store path does not re-read and
// re-parse the whole delivery file on every delivery; quota eviction
// reads each endpoint once and drops in a single pass.
const hookStats = new Map(); // id -> {count, bytes, oldestTs}
function hookStat(id) {
  let st = hookStats.get(id);
  if (st) return st;
  const records = readHookRecords(id);
  let bytes = 0;
  try { bytes = fs.statSync(hookFile(id)).size; } catch (e) { /* none */ }
  st = { count: records.length, bytes, oldestTs: records.length ? records[0].ts : null };
  hookStats.set(id, st);
  return st;
}
function refreshHookStat(id, records) {
  let bytes = 0;
  try { bytes = fs.statSync(hookFile(id)).size; } catch (e) { /* none */ }
  hookStats.set(id, {
    count: records.length, bytes,
    oldestTs: records.length ? records[0].ts : null,
  });
}
function pruneHookRecords(onlyId) {
  const now = Date.now();
  for (const ep of state.hooks) {
    if (onlyId && ep.id !== onlyId) continue;
    const st = hookStat(ep.id);
    const needsTrim = st.count > HOOK_MAX_RECORDS
      || (st.oldestTs !== null && now - st.oldestTs > HOOK_RETENTION_MS);
    if (!needsTrim) continue;
    const records = readHookRecords(ep.id);
    const kept = records.filter((r) => now - r.ts <= HOOK_RETENTION_MS)
      .slice(-HOOK_MAX_RECORDS);
    if (kept.length !== records.length) writeHookRecords(ep.id, kept);
    refreshHookStat(ep.id, kept);
  }
  let total = 0;
  for (const ep of state.hooks) total += hookStat(ep.id).bytes;
  if (total <= HOOK_QUOTA_BYTES) return;
  // One pass: load each endpoint once, evict globally-oldest first
  // until under quota, write each affected endpoint once.
  const loaded = state.hooks.map((ep) => ({ id: ep.id, records: readHookRecords(ep.id) }));
  const queue = [];
  for (const item of loaded) {
    item.records.forEach((r, idx) => queue.push({ ts: r.ts, id: item.id, idx }));
  }
  queue.sort((a, b) => a.ts - b.ts);
  const dropCount = new Map();
  for (const entry of queue) {
    if (total <= HOOK_QUOTA_BYTES) break;
    const item = loaded.find((x) => x.id === entry.id);
    const record = item.records[entry.idx];
    total -= Buffer.byteLength(JSON.stringify(record)) + 1;
    dropCount.set(entry.id, (dropCount.get(entry.id) || 0) + 1);
  }
  for (const item of loaded) {
    const drop = dropCount.get(item.id) || 0;
    if (!drop) continue;
    const kept = item.records.slice(drop);
    writeHookRecords(item.id, kept);
    refreshHookStat(item.id, kept);
  }
}
function hookSignatureStatus(ep, headers, rawBody) {
  if (!ep.verifySecret) return 'not-configured';
  const headerName = (ep.verifyHeader || 'x-signature').toLowerCase();
  const given = String(headers[headerName] || '').trim();
  const hex = given.toLowerCase().startsWith('sha256=') ? given.slice(7) : given;
  const expected = crypto.createHmac('sha256', ep.verifySecret).update(rawBody).digest('hex');
  return constEq(hex.toLowerCase(), expected) ? 'valid' : 'invalid';
}
function storeHookRecord(ep, req, rawQuery, rawBody, replayOf) {
  const headers = {};
  for (const [k, v] of Object.entries(req.headers || {})) {
    headers[k] = MASKED_HEADERS.has(k.toLowerCase()) ? '[masked]' : String(v).slice(0, 2048);
  }
  const record = {
    id: crypto.randomBytes(8).toString('hex'),
    ts: Date.now(),
    method: req.method,
    path: `/hooks/${ep.token}`,
    query: rawQuery || '',
    headers,
    bodyB64: rawBody.toString('base64'),
    // A replay is labelled as such and never reported as a fresh
    // signature-valid delivery.
    signature: replayOf ? 'replay' : hookSignatureStatus(ep, req.headers || {}, rawBody),
    replayOf: replayOf || null,
    replay: Boolean(replayOf),
    ip: clientIp(req),
  };
  fs.mkdirSync(HOOKS_DIR, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(HOOKS_DIR, 0o700); } catch (e) { /* ignore */ }
  const line = JSON.stringify(record) + '\n';
  fs.appendFileSync(hookFile(ep.id), line, { mode: 0o600 });
  try { fs.chmodSync(hookFile(ep.id), 0o600); } catch (e) { /* ignore */ }
  const st = hookStats.get(ep.id);
  if (st) {
    st.count += 1;
    st.bytes += Buffer.byteLength(line);
    if (st.oldestTs === null) st.oldestTs = record.ts;
  }
  pruneHookRecords(ep.id);
  log(`delivery stored (endpoint ${ep.id}, record ${record.id}, signature ${record.signature})`);
  return record;
}
function readRawBody(req, cap) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    const done = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };
    // Slow-loris guard: the whole body must arrive promptly.
    const timer = setTimeout(() => {
      try { req.destroy(); } catch (e) { /* ignore */ }
      done({ buf: Buffer.alloc(0), tooLarge: false, timedOut: true });
    }, 10000);
    if (timer.unref) timer.unref();
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > cap) {
        // Stop buffering at once; the handler answers 413 and closes
        // the connection instead of draining an unbounded body.
        req.pause();
        done({ buf: Buffer.alloc(0), tooLarge: true });
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => done({ buf: Buffer.concat(chunks), tooLarge: false }));
    req.on('error', () => done({ buf: Buffer.alloc(0), tooLarge: false }));
    req.on('close', () => done({ buf: Buffer.concat(chunks), tooLarge: false }));
  });
}
function hookEndpointView(ep) {
  return {
    id: ep.id, name: ep.name, enabled: ep.enabled,
    receivePath: `/hooks/${ep.token}`,
    verifyHeader: ep.verifyHeader || 'x-signature',
    secretSet: Boolean(ep.verifySecret),
    createdAt: ep.createdAt,
    deliveries: readHookRecords(ep.id).length,
  };
}
function hooksManagePage(sess, notice) {
  pruneHookRecords(null);
  const rows = state.hooks.map((ep) => {
    const v = hookEndpointView(ep);
    return `<section><h2>${esc(ep.name)} ${ep.enabled ? '' : '(disabled)'}</h2>`
      + `<p>Receive: <code>POST ${esc(v.receivePath)}</code> · deliveries: ${v.deliveries}`
      + ` · signing secret: ${v.secretSet ? 'set' : 'not set'} (header ${esc(v.verifyHeader)})</p>`
      + `<p><a href="/hooks/manage/${esc(ep.id)}">View deliveries</a></p>`
      + `<form method="post" action="/hooks/manage/${esc(ep.id)}/toggle"><input type="hidden" name="csrf" value="${esc(sess.csrf)}"><button>${ep.enabled ? 'Disable' : 'Enable'}</button></form>`
      + `<form method="post" action="/hooks/manage/${esc(ep.id)}/rotate"><input type="hidden" name="csrf" value="${esc(sess.csrf)}"><button>Rotate token</button></form>`
      + `<form method="post" action="/hooks/manage/${esc(ep.id)}/secret"><input type="hidden" name="csrf" value="${esc(sess.csrf)}">`
      + `<label>Signing secret <input name="secret" type="password" autocomplete="off" placeholder="${v.secretSet ? 'set (leave blank to keep)' : 'not set'}"></label>`
      + `<label>Signature header <input name="verifyHeader" value="${esc(v.verifyHeader)}"></label>`
      + `<label><input type="checkbox" name="clearSecret" value="1"> Clear secret</label><button>Save secret</button></form>`
      + `<form method="post" action="/hooks/manage/${esc(ep.id)}/delete"><input type="hidden" name="csrf" value="${esc(sess.csrf)}"><button>Delete endpoint</button></form>`
      + '</section>';
  }).join('');
  return page('Webhook endpoints', 'Your webhook endpoints',
    (notice ? `<p>${esc(notice)}</p>` : '')
    + `<p>Endpoints receive at <code>POST /hooks/&lt;endpoint-token&gt;</code> and return `
    + `<code>200 {"received":true,"id":"..."}</code>. Retention: 7 days, ${HOOK_MAX_RECORDS} deliveries `
    + `per endpoint, 256 KiB body limit. Credential headers are masked in stored deliveries.</p>`
    + rows
    + `<h2>Create endpoint</h2><form method="post" action="/hooks/manage/create">`
    + `<input type="hidden" name="csrf" value="${esc(sess.csrf)}">`
    + `<label>Name <input name="name" maxlength="80" required></label><button>Create</button></form>`);
}
function hookRecordPage(sess, ep, record) {
  const raw = Buffer.from(record.bodyB64 || '', 'base64');
  let pretty = raw.toString('utf8');
  try { pretty = JSON.stringify(JSON.parse(pretty), null, 2); } catch (e) { /* raw text */ }
  const headerLines = Object.entries(record.headers || {})
    .map(([k, v]) => `${k}: ${v}`).join('\n');
  const curl = `curl -X ${record.method} '<your-site>/hooks/${ep.token}'`
    + Object.entries(record.headers || {})
      .filter(([k]) => !['host', 'content-length', 'connection'].includes(k.toLowerCase()))
      .map(([k, v]) => ` -H '${k}: ${String(v).replace(/'/g, '')}'`).join('')
    + ` --data-binary '${raw.toString('utf8').replace(/'/g, '')}'`;
  return page('Delivery', `Delivery ${record.id}`,
    `<p><a href="/hooks/manage/${esc(ep.id)}">Back to ${esc(ep.name)}</a></p>`
    + `<p>${esc(new Date(record.ts).toISOString())} · ${esc(record.method)} · signature: ${esc(record.signature)}`
    + (record.replayOf ? ` · <strong>replay</strong> of ${esc(record.replayOf)} (not a fresh provider delivery)` : '') + '</p>'
    + `<h2>Headers</h2><pre>${esc(headerLines)}</pre>`
    + `<h2>Body</h2><pre>${esc(pretty)}</pre>`
    + `<h2>Copy as curl</h2><pre>${esc(curl)}</pre>`
    + `<form method="post" action="/hooks/manage/${esc(ep.id)}/replay/${esc(record.id)}">`
    + `<input type="hidden" name="csrf" value="${esc(sess.csrf)}"><button>Replay to this endpoint</button></form>`);
}
async function handleHooks(req, res, urlPath, rawQuery) {
  // Public receiving surface: POST|PUT|PATCH /hooks/<token>.
  const receiveMatch = urlPath.match(/^\/hooks\/([A-Za-z0-9_-]{16,64})$/);
  if (receiveMatch && receiveMatch[1] !== 'manage') {
    if (!['POST', 'PUT', 'PATCH'].includes(req.method)) return notFoundPage(res);
    const ep = state.hooks.find((e) => e.enabled && constEq(receiveMatch[1], e.token));
    if (!ep) return notFoundPage(res); // unknown/disabled: ordinary 404
    if (!hookRateOk(`ep:${ep.id}`, HOOK_RATE_ENDPOINT)
      || !hookRateOk(`ip:${clientIp(req)}`, HOOK_RATE_IP)) {
      return clientError(res, 429, 'rate limited');
    }
    const { buf, tooLarge, timedOut } = await readRawBody(req, HOOK_BODY_MAX);
    if (tooLarge) return clientError(res, 413, 'payload too large');
    if (timedOut) return clientError(res, 408, 'request timeout');
    const record = storeHookRecord(ep, req, rawQuery, buf, null);
    return send(res, 200, 'application/json',
      JSON.stringify({ received: true, id: record.id }));
  }
  // Management API (session + CSRF header for writes).
  if (urlPath === '/api/hooks' || urlPath.startsWith('/api/hooks/')) {
    const sess = sessionOf(req);
    if (!sess) return notFoundPage(res);
    if (req.method === 'GET' && urlPath === '/api/hooks') {
      noStore(res);
      return send(res, 200, 'application/json',
        JSON.stringify({ endpoints: state.hooks.map(hookEndpointView) }));
    }
    if (!constEq(req.headers['x-csrf'] || '', sess.csrf)) return notFoundPage(res);
    if (req.method === 'POST' && urlPath === '/api/hooks') {
      const { buf, tooLarge } = await readRawBody(req, 65536);
      if (tooLarge) return clientError(res, 413, 'payload too large');
      let name = '';
      try { name = String(JSON.parse(buf.toString('utf8')).name || '').slice(0, 80); } catch (e) { /* bad json */ }
      if (!name || state.hooks.length >= HOOK_MAX_ENDPOINTS) {
        return clientError(res, 400, 'bad request');
      }
      const ep = newHookEndpoint(name);
      noStore(res);
      return send(res, 201, 'application/json', JSON.stringify(hookEndpointView(ep)));
    }
    const delMatch = urlPath.match(/^\/api\/hooks\/([A-Za-z0-9_-]+)$/);
    if (req.method === 'DELETE' && delMatch) {
      const idx = state.hooks.findIndex((e) => e.id === delMatch[1]);
      if (idx < 0) return notFoundPage(res);
      const [removed] = state.hooks.splice(idx, 1);
      hookStats.delete(removed.id);
      persistState();
      try { fs.unlinkSync(hookFile(removed.id)); } catch (e) { /* ignore */ }
      noStore(res);
      return send(res, 200, 'application/json', JSON.stringify({ deleted: true }));
    }
    return notFoundPage(res);
  }
  // Management pages (session required; unauthenticated = ordinary 404).
  if (urlPath === '/hooks/manage' || urlPath.startsWith('/hooks/manage/')) {
    const sess = sessionOf(req);
    if (!sess) return notFoundPage(res);
    if (urlPath === '/hooks/manage' && (req.method === 'GET' || req.method === 'HEAD')) {
      noStore(res);
      return send(res, 200, 'text/html; charset=utf-8', hooksManagePage(sess));
    }
    if (req.method !== 'POST' && req.method !== 'GET' && req.method !== 'HEAD') {
      return notFoundPage(res);
    }
    const parts = urlPath.split('/').filter(Boolean); // hooks, manage, ...
    if (req.method === 'POST') {
      const body = await readBody(req);
      if (body.tooLarge) return clientError(res, 413, 'payload too large');
      if (!constEq(body.get('csrf') || '', sess.csrf)) return notFoundPage(res);
      if (parts[2] === 'create' && parts.length === 3) {
        const name = String(body.get('name') || '').trim().slice(0, 80);
        if (!name || state.hooks.length >= HOOK_MAX_ENDPOINTS) {
          noStore(res);
          return send(res, 200, 'text/html; charset=utf-8',
            hooksManagePage(sess, 'Could not create endpoint (name required, limit reached).'));
        }
        newHookEndpoint(name);
        noStore(res);
        return send(res, 200, 'text/html; charset=utf-8', hooksManagePage(sess, 'Endpoint created.'));
      }
      const ep = state.hooks.find((e) => e.id === parts[2]);
      if (!ep) return notFoundPage(res);
      const action = parts[3];
      if (action === 'toggle') ep.enabled = !ep.enabled;
      else if (action === 'rotate') ep.token = crypto.randomBytes(18).toString('base64url');
      else if (action === 'delete') {
        state.hooks = state.hooks.filter((e) => e.id !== ep.id);
        hookStats.delete(ep.id);
        try { fs.unlinkSync(hookFile(ep.id)); } catch (e) { /* ignore */ }
      } else if (action === 'secret') {
        if (body.get('clearSecret')) ep.verifySecret = '';
        else if (body.get('secret')) ep.verifySecret = String(body.get('secret')).slice(0, 512);
        const header = String(body.get('verifyHeader') || '').trim().toLowerCase();
        if (/^[a-z0-9-]{1,64}$/.test(header)) ep.verifyHeader = header;
      } else if (action === 'replay' && parts[4]) {
        const original = readHookRecords(ep.id).find((r) => r.id === parts[4]);
        if (!original) return notFoundPage(res);
        const fakeReq = {
          method: original.method, headers: { ...original.headers },
          socket: req.socket,
        };
        const record = storeHookRecord(ep, fakeReq, original.query || '',
          Buffer.from(original.bodyB64 || '', 'base64'), original.id);
        noStore(res);
        return send(res, 200, 'text/html; charset=utf-8', hookRecordPage(sess, ep, record));
      } else return notFoundPage(res);
      persistState();
      noStore(res);
      return send(res, 200, 'text/html; charset=utf-8', hooksManagePage(sess, 'Saved.'));
    }
    // GET detail / record
    const ep = state.hooks.find((e) => e.id === parts[2]);
    if (!ep || parts.length > 4) return notFoundPage(res);
    pruneHookRecords(ep.id);
    const records = readHookRecords(ep.id).slice().reverse();
    if (parts.length === 4) {
      const record = records.find((r) => r.id === parts[3]);
      if (!record) return notFoundPage(res);
      noStore(res);
      return send(res, 200, 'text/html; charset=utf-8', hookRecordPage(sess, ep, record));
    }
    noStore(res);
    return send(res, 200, 'text/html; charset=utf-8',
      page('Deliveries', `${ep.name} deliveries`,
        `<p><a href="/hooks/manage">All endpoints</a> · Receive: <code>POST /hooks/${esc(ep.token)}</code></p>`
        + (records.length ? records.map((r) =>
          `<section><h2><a href="/hooks/manage/${esc(ep.id)}/${esc(r.id)}">${esc(r.id)}</a></h2>`
          + `<p>${esc(new Date(r.ts).toISOString())} · ${esc(r.method)} · signature: ${esc(r.signature)}`
          + (r.replayOf ? ` · <strong>replay</strong> of ${esc(r.replayOf)}` : '') + '</p></section>').join('')
          : '<p>No deliveries yet.</p>')));
  }
  return null; // not a hooks route
}
function newHookEndpoint(name) {
  const ep = {
    id: crypto.randomBytes(8).toString('hex'),
    name,
    token: crypto.randomBytes(18).toString('base64url'),
    enabled: true,
    verifySecret: '',
    verifyHeader: 'x-signature',
    createdAt: new Date().toISOString(),
  };
  state.hooks.push(ep);
  persistState();
  return ep;
}

const server = http.createServer(async (req, res) => {
  const t0 = Date.now();
  // Split path/query manually: new URL() would treat a leading '//'
  // as an authority (//admin -> host "admin", path "/"), which would
  // turn a path alias into a different route entirely.
  let rawPath = String(req.url || '/');
  let rawQuery = '';
  const qMark = rawPath.indexOf('?');
  if (qMark >= 0) { rawQuery = rawPath.slice(qMark + 1); rawPath = rawPath.slice(0, qMark); }
  if (/^https?:\/\//i.test(rawPath)) {
    try {
      const abs = new URL(rawPath);
      rawPath = abs.pathname;
      if (!rawQuery) rawQuery = abs.search.slice(1);
    } catch (e) { return notFoundPage(res); }
  }
  const query = new URLSearchParams(rawQuery);
  const urlPath = normalizePath(rawPath);
  if (urlPath === null) return notFoundPage(res);
  // Never log secret-bearing paths or the query string.
  const masked = urlPath === `/${subPath}` || urlPath === `/${specialPath}`
    || urlPath.startsWith(`/${specialPath}/`)
    || (/^\/hooks\/[A-Za-z0-9_-]{16,64}$/.test(urlPath) && urlPath !== '/hooks/manage');
  const logPath = masked ? '/<masked>' : urlPath.replace(/[^\x20-\x7e]/g, '?');
  res.on('finish', () => log(`${req.method} ${logPath} ${res.statusCode} ${Date.now() - t0}ms`));

  try {
    if (urlPath === '/admin' || urlPath === `/${specialPath}`
      || urlPath.startsWith(`/${specialPath}/`)) {
      await handleAdmin(req, res, urlPath);
      if (!res.writableEnded) return notFoundPage(res);
      return undefined;
    }
    if (urlPath === `/${subPath}`) {
      // Account form: no public endpoint at all; ordinary 404 path.
      if (effectiveMode('SUB_MODE') !== 'mixed') return notFoundPage(res);
      // Rate limit first, keyed by client identity, shared across every
      // alias of this path and both token channels (query/header).
      const ip = clientIp(req);
      const now = Date.now();
      pruneRateMap(subHits, (v) => now > v.resetAt);
      const hit = subHits.get(ip);
      if (!hit || now > hit.resetAt) subHits.set(ip, { count: 1, resetAt: now + 60000 });
      else if (++hit.count > 30) return notFoundPage(res);
      if (req.method !== 'GET' && req.method !== 'HEAD') return notFoundPage(res);
      if (!tokenOk(query.get('token') || req.headers['x-sub-token'])) {
        return notFoundPage(res);
      }
      if (!subscriptionContent) return notFoundPage(res);
      noStore(res);
      return send(res, 200, 'text/plain; charset=utf-8', subscriptionContent);
    }
    if (urlPath === '/hooks/manage' || urlPath.startsWith('/hooks/manage/')
      || urlPath === '/api/hooks' || urlPath.startsWith('/api/hooks/')
      || /^\/hooks\/[A-Za-z0-9_-]{16,64}$/.test(urlPath)) {
      await handleHooks(req, res, urlPath, rawQuery);
      if (!res.writableEnded) return notFoundPage(res);
      return undefined;
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return notFoundPage(res);
    // Public API, minimized: health is a bare ok, features are static
    // copy, and operational status requires the console session.
    if (urlPath === '/api/health') {
      return send(res, 200, 'application/json', JSON.stringify(healthBody()));
    }
    if (urlPath === '/favicon.ico' || urlPath === '/favicon.svg') {
      return send(res, 200, 'image/svg+xml', faviconSvg());
    }
    if (urlPath === '/robots.txt') {
      return send(res, 200, 'text/plain; charset=utf-8', robotsTxt());
    }
    if (urlPath === '/api/status') {
      if (!sessionOf(req)) return notFoundPage(res);
      noStore(res);
      return send(res, 200, 'application/json', JSON.stringify({
        name: siteProfile().name, version: VERSION,
        uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
        dryRun: DRY_RUN, engineKind,
        settingsRevision: state.settingsRevision,
        subscriptionPublished: Boolean(subscriptionContent),
      }));
    }
    if (urlPath === '/api/features') {
      return send(res, 200, 'application/json', JSON.stringify({ features: siteProfile().features }));
    }
    if (urlPath === '/assets/app.css') return send(res, 200, 'text/css; charset=utf-8', siteCss());
    if (urlPath === '/assets/app.js') return send(res, 200, 'text/javascript; charset=utf-8', siteJs());
    if (PAGES[urlPath]) return send(res, 200, 'text/html; charset=utf-8', PAGES[urlPath]());
    if (urlPath === '/') {
      const custom = await customHomepage();
      if (custom) return send(res, 200, 'text/html; charset=utf-8', custom, { noCsp: true });
      return send(res, 200, 'text/html; charset=utf-8', homePage());
    }
    return notFoundPage(res);
  } catch (e) {
    logError(`request failed: ${e.message}`);
    if (!res.writableEnded) return notFoundPage(res);
    return undefined;
  }
});

// ---- boot ----
async function boot() {
  log(`starting site server (version ${VERSION}, ${channelCount()} access channel(s))`);
  if (corruptStateCount()) {
    logError(`reminder: ${corruptStateCount()} corrupt state backup(s) remain in the runtime dir; delete them once identity is confirmed`);
  }
  server.headersTimeout = 15000;
  server.requestTimeout = 60000;
  server.listen(PORT, () => alwaysLog(`server is running on ${PORT}${DRY_RUN ? ' (dry-run)' : ''}`));
  if (DRY_RUN) {
    // Dry-run: site + subscription endpoint only. No engine load, no
    // outbound connections, no child processes.
    alwaysLog('dry-run mode: engine not loaded, no outbound activity');
    try { subscriptionContent = fs.readFileSync(SUBSCRIPTION_FILE, 'utf8').trim() || null; } catch (e) { /* none */ }
    return;
  }
  // Subscription file contract: either engine form publishes content by
  // atomically replacing this file; the launcher picks it up.
  const loadSubscriptionFile = () => {
    try {
      // Only chmod when the mode is actually wrong: an unconditional
      // chmod fires the directory watcher below, which reloads and
      // chmods again -- a self-sustaining spin after first publish.
      try {
        if ((fs.statSync(SUBSCRIPTION_FILE).mode & 0o777) !== 0o600) {
          fs.chmodSync(SUBSCRIPTION_FILE, 0o600);
        }
      } catch (e) { /* ignore */ }
      const content = fs.readFileSync(SUBSCRIPTION_FILE, 'utf8').trim();
      if (content) subscriptionContent = content;
    } catch (e) { /* not published yet */ }
  };
  // A publish file from a previous run/engine form is stale (the
  // public address may have changed, or the other form publishes in
  // memory): never revive it. The engine republishes on this boot.
  subscriptionContent = null;
  try { fs.unlinkSync(SUBSCRIPTION_FILE); } catch (e) { /* none */ }
  try { fs.watch(RUNTIME_DIR, (event, filename) => { if (filename === 'feed.txt') loadSubscriptionFile(); }); } catch (e) { /* watch unsupported */ }
  setInterval(loadSubscriptionFile, 5000).unref();

  // Pending-update recovery first: cleanup deletes partial downloads,
  // which recovery may still need to complete a switch.
  recoverPendingEngine();
  await cleanupStale();
  writeSecret(ENGINE_CONFIG, JSON.stringify(engineConfigPayload(), null, 2));
  watchControlFile();

  const engine = await resolveEngine();
  if (engine.path.startsWith(CACHE_DIR + path.sep)) pruneCache(engine.path);
  engineKind = engine.kind;
  if (engine.kind === 'go') {
    // Go engine form: compiled artifact under the supervisor. Operator
    // values (including secrets) travel in the 0600 contract file;
    // the child environment carries only non-secret switches and hash
    // pins, so environ readers see no raw secrets.
    const ENGINE_ENV_KEYS = [
      'ALLOW_UNVERIFIED_BINARIES', 'REQUIRE_BIN_HASH', 'BIN_MANIFEST_PATH',
      'RESOURCE_LOCK_PATH',
      'BIN_SHA256_WEB', 'BIN_SHA256_BOT', 'BIN_SHA256_CORE', 'BIN_SHA256_CONNECTOR',
      'BIN_SHA256_CORE_AMD64', 'BIN_SHA256_CORE_ARM64',
      'BIN_SHA256_CONNECTOR_AMD64', 'BIN_SHA256_CONNECTOR_ARM64',
      'ENGINE_DRY_RUN', 'SHOW_LOG', 'CHANNEL_MODE', 'SUB_MODE',
      'ENGINE_HEARTBEAT_MS', 'ENGINE_UPDATE_CHECK_MS',
    ];
    const engineEnv = { ENGINE_CONFIG, RUNTIME_DIR, INSTANCE_ID: instanceId };
    const resourceLock = path.join(__dirname, 'resource-lock.json');
    if (!process.env.RESOURCE_LOCK_PATH && !process.env.BIN_MANIFEST_PATH
      && fs.existsSync(resourceLock)) {
      engineEnv.RESOURCE_LOCK_PATH = resourceLock;
    }
    for (const k of ENGINE_ENV_KEYS) {
      if (process.env[k] !== undefined) engineEnv[k] = process.env[k];
    }
    // Effective form modes always win over the raw environment.
    engineEnv.CHANNEL_MODE = effectiveMode('CHANNEL_MODE');
    engineEnv.SUB_MODE = effectiveMode('SUB_MODE');
    supervise('engine', () => ({
      cmd: engine.path,
      args: Array.isArray(engine.args) ? engine.args.map(String) : [],
      env: engineEnv,
    }));
    return;
  }
  const mod = require(engine.path);
  if (!mod || typeof mod.start !== 'function') {
    throw new Error('engine module does not export start()');
  }
  await mod.start({
    log,
    logError,
    runtimeDir: RUNTIME_DIR,
    sitePort: PORT,
    instanceId,
    // Current distribution route, only while mixed form is active;
    // a getter so console rotation/mode switches are seen at once.
    getSubscriptionRoute() {
      return effectiveMode('SUB_MODE') === 'mixed' ? { subPath, subToken } : null;
    },
    supervise,
    restartService,
    serviceStatus(name) {
      const svc = services.get(name);
      return Boolean(svc && svc.child && svc.child.exitCode === null);
    },
    writeSecret,
    settings: engineSettings(),
    settingsRevision: state.settingsRevision,
    statusFile: STATUS_FILE,
    reportStatus(status) {
      try { writeSecret(STATUS_FILE, JSON.stringify({ ...status, updatedAt: new Date().toISOString() }, null, 2)); } catch (e) { /* ignore */ }
    },
    onReload(fn) { engineReloadHook = fn; },
    setSubscription(content) { subscriptionContent = content; },
  });
}

boot().catch((e) => {
  alwaysLog(`startup failed: ${e.message}`);
  process.exit(1);
});

// Reserved for the future in-process admin console; not an HTTP surface.
module.exports = { applySettings, getStatus, restartService, cleanupStale };
