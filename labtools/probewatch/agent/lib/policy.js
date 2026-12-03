/*
 * Per-class policy: does probewatch merely watch a probe, or answer it?
 *
 * Default is observe. Falsifying a check changes the sample's control flow,
 * which is sometimes what you want and sometimes destroys the behaviour you
 * were trying to record -- so it is opt-in, per class, and the report always
 * states which answers were substituted.
 */

'use strict';

const prov = require('./provenance');

const CLASSES = ['integrity', 'attestation', 'root', 'emulator', 'debug', 'foreign'];

let mode = 'observe';            // observe | spoof
let overrides = {};              // cls -> 'observe' | 'spoof'
let identity = {};               // Build field replacements for spoof mode
let scope = 'any';               // any | foreign -- which callers get answered

function configure(cfg) {
  cfg = cfg || {};
  if (cfg.mode === 'spoof' || cfg.mode === 'observe') mode = cfg.mode;
  if (cfg.scope === 'foreign' || cfg.scope === 'any') scope = cfg.scope;
  overrides = cfg.classes || {};
  identity = cfg.identity || {};
}

/* True when this class should have its verdicts replaced. */
function answers(cls) {
  const o = overrides[cls];
  // 'off' must short-circuit before the global mode is consulted, otherwise a
  // class the caller explicitly disabled is still spoofed whenever mode is
  // 'spoof'. install() happens to guard this today, but any future caller
  // reaching answers() directly would silently get the wrong behaviour.
  if (o === 'off') return false;
  if (o === 'spoof') return true;
  if (o === 'observe') return false;
  return mode === 'spoof';
}

function enabled(cls) {
  return overrides[cls] !== 'off';
}

/*
 * Caller-scoped answering.
 *
 * With scope 'foreign', a probe is only answered when it originated from code
 * that does not belong to the host process. That is what lets one generic
 * configuration cover many samples without becoming a blunt instrument: the
 * host's own checks still work, only the injected code is lied to.
 *
 * Reporting is unaffected -- every probe is still logged whatever its origin,
 * so a pass-through is visible in the output rather than silently dropped.
 */
function answersNative(cls, returnAddress) {
  if (!answers(cls)) return false;
  if (scope === 'any') return true;
  return prov.nativeCallerIsForeign(returnAddress);
}

function answersJava(cls) {
  if (!answers(cls)) return false;
  if (scope === 'any') return true;
  return prov.javaCallerIsForeign();
}

function scopeName() {
  return scope;
}

function identityFor(field, fallback) {
  return Object.prototype.hasOwnProperty.call(identity, field) ? identity[field] : fallback;
}

function describe() {
  const out = {};
  CLASSES.forEach((c) => {
    out[c] = !enabled(c) ? 'off' : answers(c) ? 'spoof' : 'observe';
  });
  return { mode, scope, classes: out, identity };
}

module.exports = {
  configure, answers, answersNative, answersJava,
  enabled, identityFor, describe, scopeName, CLASSES,
};
