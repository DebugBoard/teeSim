/*
 * Unit test for the KeyDescription decoder. Runs under plain node -- no Frida,
 * no device. Builds DER by hand so the expected security level is unambiguous.
 */
const assert = require('assert');

// Minimal stubs: the module is required for one pure function.
global.send = () => {};
global.Java = { use: () => { throw new Error('nope'); } };

const { decodeKeyDescription } = require('../agent/hooks/attestation.js');

function seq(body) {
  // Short form if it fits, long form otherwise -- exercises both length paths.
  if (body.length < 0x80) return [0x30, body.length].concat(body);
  return [0x30, 0x81, body.length].concat(body);
}
function int(v) {
  const b = [];
  let x = v;
  do { b.unshift(x & 0xff); x >>= 8; } while (x > 0);
  return [0x02, b.length].concat(b);
}
function enumerated(v) { return [0x0a, 0x01, v]; }
function octets(n) { return [0x04, n].concat(new Array(n).fill(0x41)); }

let pass = 0, fail = 0;
function check(name, fn) {
  try { fn(); console.log('  ok   ' + name); pass++; }
  catch (e) { console.log('  FAIL ' + name + ': ' + e.message); fail++; }
}

check('TrustedEnvironment, short length', () => {
  const der = seq(int(300).concat(enumerated(1), int(300), enumerated(1), octets(8)));
  const d = decodeKeyDescription(der);
  assert.strictEqual(d.securityLevelName, 'TrustedEnvironment');
  assert.strictEqual(d.attestationVersion, 300);
});

check('Software level is reported as such', () => {
  const der = seq(int(4).concat(enumerated(0), int(4), enumerated(0), octets(8)));
  assert.strictEqual(decodeKeyDescription(der).securityLevelName, 'Software');
});

check('StrongBox level', () => {
  const der = seq(int(200).concat(enumerated(2), int(200), enumerated(2), octets(8)));
  assert.strictEqual(decodeKeyDescription(der).securityLevelName, 'StrongBox');
});

check('long-form length header', () => {
  const der = seq(int(100).concat(enumerated(1), octets(120)));
  const d = decodeKeyDescription(der);
  assert.strictEqual(d.securityLevelName, 'TrustedEnvironment');
  assert.strictEqual(d.attestationVersion, 100);
});

check('unknown enum value is labelled, not crashed', () => {
  const der = seq(int(1).concat(enumerated(7), octets(4)));
  assert.strictEqual(decodeKeyDescription(der).securityLevelName, 'unknown(7)');
});

check('non-SEQUENCE input returns null', () => {
  assert.strictEqual(decodeKeyDescription([0x04, 0x02, 0x00, 0x01]), null);
});

check('truncated input returns null rather than throwing', () => {
  assert.strictEqual(decodeKeyDescription([0x30, 0x7f, 0x02]), null);
});

check('empty input returns null', () => {
  assert.strictEqual(decodeKeyDescription([]), null);
});

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
