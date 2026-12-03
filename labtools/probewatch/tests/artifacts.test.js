/* Matcher tests: these decide what gets reported, so false negatives here
 * mean silently missed probes. */
const assert = require('assert');
const art = require('../agent/lib/artifacts.js');

let pass = 0, fail = 0;
function check(name, fn) {
  try { fn(); console.log('  ok   ' + name); pass++; }
  catch (e) { console.log('  FAIL ' + name + ': ' + e.message); fail++; }
}

check('exact su paths match', () => {
  ['/system/bin/su', '/sbin/su', '/data/local/xbin/su', '/vendor/bin/su']
    .forEach((p) => assert.ok(art.isRootPath(p), p));
});

check('magisk and ksu dirs match', () => {
  ['/data/adb/magisk', '/sbin/.magisk', '/data/adb/ksu', '/data/adb/modules']
    .forEach((p) => assert.ok(art.isRootPath(p), p));
});

check('fragment matching catches unlisted variants', () => {
  assert.ok(art.isRootPath('/data/adb/magisk_backup/boot.img'));
  assert.ok(art.isRootPath('/odm/bin/MAGISK_tool'));   // case-insensitive
  assert.ok(art.isRootPath('/system/xbin/busybox_1_31'));
});

check('ordinary paths do not match', () => {
  ['/system/bin/sh', '/data/data/com.app/files/x.db', '/sdcard/DCIM/a.jpg', '/proc/cpuinfo']
    .forEach((p) => assert.ok(!art.isRootPath(p), p));
});

check('null and empty are safe', () => {
  assert.ok(!art.isRootPath(null));
  assert.ok(!art.isRootPath(''));
  assert.ok(!art.isRootPackage(null));
  assert.ok(!art.isProbeCommand(null));
  assert.strictEqual(art.emulatorHit(null), null);
});

check('root packages match, others do not', () => {
  assert.ok(art.isRootPackage('com.topjohnwu.magisk'));
  assert.ok(art.isRootPackage('me.weishu.kernelsu'));
  assert.ok(!art.isRootPackage('com.android.chrome'));
});

check('probe commands recognised with and without paths', () => {
  assert.ok(art.isProbeCommand('su'));
  assert.ok(art.isProbeCommand('/system/bin/su'));
  assert.ok(art.isProbeCommand('which su'));
  assert.ok(art.isProbeCommand('getprop ro.secure'));
  assert.ok(!art.isProbeCommand('/system/bin/dex2oat'));
});

check('emulator fragments detected in Build values', () => {
  assert.strictEqual(art.emulatorHit('generic_x86'), 'generic');
  assert.strictEqual(art.emulatorHit('ranchu'), 'ranchu');
  assert.ok(art.emulatorHit('sdk_gphone64_arm64'));
  assert.strictEqual(art.emulatorHit('google/shiba/shiba:14'), null);
});

check('proc leak list is exact-match only', () => {
  assert.ok(art.isProcLeak('/proc/self/maps'));
  assert.ok(art.isProcLeak('/proc/self/status'));
  assert.ok(!art.isProcLeak('/proc/self/maps.bak'));
});

console.log('\n' + pass + ' passed, ' + fail + ' failed');


/* --- regression: bare "/su" must not swallow ordinary paths --- */
const assert2 = require('assert');
let p2 = 0, f2 = 0;
function check2(name, fn) {
  try { fn(); console.log('  ok   ' + name); p2++; }
  catch (e) { console.log('  FAIL ' + name + ': ' + e.message); f2++; }
}

console.log('\nregression: su matching is structural');
check2('su binary still matches in any location', () => {
  ['/system/bin/su', '/sbin/su', '/custom/path/su', '/su/bin/su', '/system/xbin/su.bak']
    .forEach((p) => assert2.ok(art.isRootPath(p), p));
});

check2('paths merely containing the letters su do NOT match', () => {
  [
    '/data/data/com.app/subscriptions',
    '/data/data/com.app/files/support.json',
    '/data/user/0/com.app/summary.db',
    '/system/bin/surfaceflinger',
    '/data/app/com.sub.app-1/base.apk',
  ].forEach((p) => assert2.ok(!art.isRootPath(p), 'false positive on ' + p));
});

console.log('\nregression: ' + p2 + ' passed, ' + f2 + ' failed');
process.exit((fail + f2) ? 1 : 0);
