/*
 * Caller-scoped answering.
 *
 * This is the property that lets one generic configuration cover many samples
 * without becoming a blunt instrument, so it is pinned in both directions:
 * injected code gets answered, the host's own code does not.
 */
const assert = require('assert');

global.send = () => {};
global.Java = { use: () => { throw new Error('no vm'); } };

// Address -> module map standing in for a GMS process with an injected .so.
const MODULES = {
  0x1000: { base: 0x1000, path: '/system/lib64/libc.so' },
  0x2000: { base: 0x2000, path: '/data/app/~~a==/com.google.android.gms-b==/lib/arm64/libgms.so' },
  0x9000: { base: 0x9000, path: '/data/local/tmp/injected.so' },
};
global.Process = {
  findModuleByAddress: (a) => MODULES[Number(a)] || null,
};

const prov = require('../agent/lib/provenance.js');
const policy = require('../agent/lib/policy.js');

prov.setOwnPrefixes(['/data/app/~~a==/com.google.android.gms-b==/lib/arm64/libgms.so']);

const PLATFORM = 0x1000, HOST = 0x2000, INJECTED = 0x9000, UNMAPPED = 0x7777;

let pass = 0, fail = 0;
function check(name, fn) {
  try { fn(); console.log('  ok   ' + name); pass++; }
  catch (e) { console.log('  FAIL ' + name + ': ' + e.message); fail++; }
}

check('address classification maps to the right provenance', () => {
  assert.strictEqual(prov.kindForAddress(PLATFORM), 'platform');
  assert.strictEqual(prov.kindForAddress(HOST), 'own');
  assert.strictEqual(prov.kindForAddress(INJECTED), 'foreign');
  assert.strictEqual(prov.kindForAddress(UNMAPPED), 'anonymous');
});

check("scope 'any' answers every caller", () => {
  policy.configure({ mode: 'spoof', scope: 'any', classes: {} });
  assert.ok(policy.answersNative('root', INJECTED));
  assert.ok(policy.answersNative('root', HOST));
  assert.ok(policy.answersNative('root', PLATFORM));
});

check("scope 'foreign' answers injected code only", () => {
  policy.configure({ mode: 'spoof', scope: 'foreign', classes: {} });
  assert.ok(policy.answersNative('root', INJECTED), 'injected should be answered');
  assert.ok(!policy.answersNative('root', HOST), 'host code must pass through');
  assert.ok(!policy.answersNative('root', PLATFORM), 'platform must pass through');
});

check("scope 'foreign' treats unmapped executable memory as foreign", () => {
  policy.configure({ mode: 'spoof', scope: 'foreign', classes: {} });
  assert.ok(policy.answersNative('root', UNMAPPED),
            'anonymous exec is the classic shape of injected code');
});

check('observe mode answers nobody regardless of scope', () => {
  policy.configure({ mode: 'observe', scope: 'foreign', classes: {} });
  assert.ok(!policy.answersNative('root', INJECTED));
  policy.configure({ mode: 'observe', scope: 'any', classes: {} });
  assert.ok(!policy.answersNative('root', INJECTED));
});

check('a class switched off is never answered, even for injected code', () => {
  policy.configure({ mode: 'spoof', scope: 'foreign', classes: { root: 'off' } });
  assert.ok(!policy.enabled('root'));
  assert.ok(!policy.answersNative('root', INJECTED));
});

check('per-class override beats global mode under foreign scope', () => {
  policy.configure({ mode: 'observe', scope: 'foreign', classes: { debug: 'spoof' } });
  assert.ok(policy.answersNative('debug', INJECTED), 'debug overridden to spoof');
  assert.ok(!policy.answersNative('root', INJECTED), 'root still observe');
  assert.ok(!policy.answersNative('debug', HOST), 'host still passes through');
});

check('attribution failure defaults to not answering', () => {
  const saved = global.Process.findModuleByAddress;
  global.Process.findModuleByAddress = () => { throw new Error('unreadable'); };
  policy.configure({ mode: 'spoof', scope: 'foreign', classes: {} });
  assert.strictEqual(prov.kindForAddress(0x4242), 'unknown');
  assert.ok(!policy.answersNative('root', 0x4242),
            'unknown origin must pass through, not be answered blindly');
  global.Process.findModuleByAddress = saved;
});

check('describe() reports the active scope', () => {
  policy.configure({ mode: 'spoof', scope: 'foreign', classes: {} });
  assert.strictEqual(policy.describe().scope, 'foreign');
  assert.strictEqual(policy.scopeName(), 'foreign');
});

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
