/*
 * Per-class policy: does probewatch merely watch a probe, or answer it?
 *
 * Default is observe. Falsifying a check changes the sample's control flow,
 * which is sometimes what you want and sometimes destroys the behaviour you
 * were trying to record -- so it is opt-in, per class, and the report always
 * states which answers were substituted.
 */

'use strict';

const CLASSES = ['integrity', 'attestation', 'root', 'emulator', 'debug', 'foreign'];

let mode = 'observe';            // observe | spoof
let overrides = {};              // cls -> 'observe' | 'spoof'
let identity = {};               // Build field replacements for spoof mode

function configure(cfg) {
  cfg = cfg || {};
  if (cfg.mode === 'spoof' || cfg.mode === 'observe') mode = cfg.mode;
  overrides = cfg.classes || {};
  identity = cfg.identity || {};
}

/* True when this class should have its verdicts replaced. */
function answers(cls) {
  const o = overrides[cls];
  if (o === 'spoof') return true;
  if (o === 'observe') return false;
  return mode === 'spoof';
}

function enabled(cls) {
  return overrides[cls] !== 'off';
}

function identityFor(field, fallback) {
  return Object.prototype.hasOwnProperty.call(identity, field) ? identity[field] : fallback;
}

function describe() {
  const out = {};
  CLASSES.forEach((c) => {
    out[c] = !enabled(c) ? 'off' : answers(c) ? 'spoof' : 'observe';
  });
  return { mode, classes: out, identity };
}

module.exports = { configure, answers, enabled, identityFor, describe, CLASSES };
