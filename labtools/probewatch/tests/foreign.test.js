/*
 * Provenance classifier tests. A false negative here means injected code is
 * silently filed as legitimate, so the "own" matching is deliberately pinned
 * in both directions.
 */
const assert = require('assert');

global.send = () => {};
global.Java = { use: () => { throw new Error('no vm in test'); } };
global.Process = { enumerateModules: () => [], enumerateRanges: () => [] };
global.Module = { findExportByName: () => null };
global.Interceptor = { attach: () => {} };

const foreign = require('../agent/hooks/foreign.js');
const { classify, _setOwnPrefixes } = foreign;

let pass = 0, fail = 0;
function check(name, fn) {
  try { fn(); console.log('  ok   ' + name); pass++; }
  catch (e) { console.log('  FAIL ' + name + ': ' + e.message); fail++; }
}

// Realistic GMS layout: this is the case the module was written for.
const GMS_APK = '/data/app/~~aBc123==/com.google.android.gms-XyZ789==/base.apk';
const GMS_LIB = '/data/app/~~aBc123==/com.google.android.gms-XyZ789==/lib/arm64';
_setOwnPrefixes([GMS_APK, GMS_LIB, '/data/user/0/com.google.android.gms']);

check('platform paths are platform', () => {
  ['/system/lib64/libc.so', '/apex/com.android.art/lib64/libart.so',
   '/vendor/lib64/hw/gralloc.so', '/product/lib64/libx.so', '/system_ext/lib/liby.so']
    .forEach((p) => assert.strictEqual(classify(p), 'platform', p));
});

check("target's own apk and split siblings are own", () => {
  assert.strictEqual(classify(GMS_APK), 'own');
  assert.strictEqual(classify(GMS_LIB + '/libconscrypt.so'), 'own');
  // Split APK sitting beside base.apk in the same install dir.
  assert.strictEqual(
    classify('/data/app/~~aBc123==/com.google.android.gms-XyZ789==/split_config.arm64_v8a.apk'),
    'own');
});

check('own data dir is own', () => {
  assert.strictEqual(classify('/data/user/0/com.google.android.gms/files/x.so'), 'own');
});

check('injected .so from tmp is foreign', () => {
  assert.strictEqual(classify('/data/local/tmp/payload.so'), 'foreign');
  assert.strictEqual(classify('/sdcard/stage2.so'), 'foreign');
  assert.strictEqual(classify('/data/misc/evil/x.so'), 'foreign');
});

check("another app's code loaded into us is foreign", () => {
  assert.strictEqual(
    classify('/data/app/~~zZz999==/com.attacker.app-QQQ==/base.apk'), 'foreign');
});

check('a DIFFERENT package in the same /data/app parent is NOT own', () => {
  // Guards against prefix matching that is too loose: trimming to the parent
  // directory must stop at the install dir, not at /data/app.
  assert.strictEqual(
    classify('/data/app/~~aBc123==/com.other.pkg-ZZZ==/base.apk'), 'foreign');
});

check('anonymous / non-absolute paths classify as anonymous', () => {
  assert.strictEqual(classify(null), 'anonymous');
  assert.strictEqual(classify(''), 'anonymous');
  assert.strictEqual(classify('[anon:libc_malloc]'), 'anonymous');
});

check('classifier is stable with no own prefixes known', () => {
  _setOwnPrefixes([]);
  assert.strictEqual(classify('/system/lib64/libc.so'), 'platform');
  assert.strictEqual(classify('/data/local/tmp/p.so'), 'foreign');
  _setOwnPrefixes([GMS_APK, GMS_LIB, '/data/user/0/com.google.android.gms']);
});

console.log('\n' + pass + ' passed, ' + fail + ' failed');
process.exit(fail ? 1 : 0);
