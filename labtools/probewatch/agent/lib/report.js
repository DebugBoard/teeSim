/*
 * Event reporting for probewatch.
 *
 * Every hook funnels through report(), which deduplicates by (class, probe,
 * detail) so a sample polling in a tight loop produces one row with a count
 * rather than ten thousand lines. Stacks are captured on first sight only --
 * that is where the analytic value is, and they are expensive.
 */

'use strict';

const seen = new Map();
let stacksEnabled = true;
let stackLimit = 12;

function configure(opts) {
  if (opts && typeof opts.stacks === 'boolean') stacksEnabled = opts.stacks;
  if (opts && typeof opts.stackDepth === 'number') stackLimit = opts.stackDepth;
}

/* Java-side stack, trimmed to frames that belong to the sample rather than
 * to the framework. Returns null when unavailable (native-only call site). */
function javaStack() {
  if (!stacksEnabled) return null;
  try {
    const Exception = Java.use('java.lang.Exception');
    const Log = Java.use('android.util.Log');
    const raw = Log.getStackTraceString(Exception.$new());
    return raw
      .split('\n')
      .filter((l) => l.indexOf('at ') !== -1)
      .filter((l) => !/at (com\.scottyab|android\.util\.Log|java\.lang\.Exception)/.test(l))
      .slice(1, stackLimit + 1)
      .map((l) => l.trim());
  } catch (_) {
    return null;
  }
}

function nativeStack(ctx) {
  if (!stacksEnabled || !ctx) return null;
  try {
    return Thread.backtrace(ctx, Backtracer.ACCURATE)
      .slice(0, stackLimit)
      .map(DebugSymbol.fromAddress)
      .map((s) => String(s));
  } catch (_) {
    return null;
  }
}

/*
 * cls    - probe class: integrity | attestation | root | emulator | debug
 * probe  - specific API or artifact, e.g. "File.exists"
 * detail - the argument that matters, e.g. "/system/bin/su"
 * extra  - { answered, original, replaced, ctx }
 */
function report(cls, probe, detail, extra) {
  const key = cls + '\u0000' + probe + '\u0000' + (detail === undefined ? '' : detail);
  const prior = seen.get(key);

  if (prior) {
    prior.count += 1;
    // Re-emit sparsely so a long-running poll stays visible without flooding.
    if (prior.count !== 10 && prior.count !== 100 && prior.count % 1000 !== 0) return;
    send({ type: 'probe', cls, probe, detail, count: prior.count, repeat: true });
    return;
  }

  const e = extra || {};
  const rec = { count: 1 };
  seen.set(key, rec);

  send({
    type: 'probe',
    cls,
    probe,
    detail,
    count: 1,
    answered: e.answered === undefined ? false : e.answered,
    origin: e.origin === undefined ? null : e.origin,
    original: e.original === undefined ? null : String(e.original),
    replaced: e.replaced === undefined ? null : String(e.replaced),
    stack: e.ctx ? nativeStack(e.ctx) : javaStack(),
    ts: Date.now(),
  });
}

function note(msg, data) {
  send({ type: 'note', msg, data: data === undefined ? null : data });
}

function warn(msg) {
  send({ type: 'warn', msg });
}

/* Emitted on teardown so the CLI can print a fingerprint summary. */
function summary() {
  const rows = [];
  seen.forEach((rec, key) => {
    const p = key.split('\u0000');
    rows.push({ cls: p[0], probe: p[1], detail: p[2], count: rec.count });
  });
  send({ type: 'summary', rows });
}

module.exports = { report, note, warn, summary, configure, javaStack };
