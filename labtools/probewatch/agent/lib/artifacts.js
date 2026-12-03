/*
 * The artifact inventory a sample looks for. Kept in one place so the native
 * and Java hooks agree on what counts as a hit, and so adding a path that a
 * new sample probes does not mean touching five files.
 */

'use strict';

/* Binaries and directories left behind by root solutions. */
const ROOT_PATHS = [
  '/system/bin/su', '/system/xbin/su', '/sbin/su', '/su/bin/su',
  '/system/sd/xbin/su', '/data/local/xbin/su', '/data/local/bin/su',
  '/data/local/su', '/system/bin/failsafe/su', '/system/bin/.ext/.su',
  '/system/usr/we-need-root/su-backup', '/system/xbin/mu',
  '/vendor/bin/su', '/cache/su', '/dev/su', '/system/bin/sudo',
  '/sbin/.magisk', '/data/adb/magisk', '/data/adb/magisk.db',
  '/data/adb/ksu', '/data/adb/ap', '/data/adb/modules',
  '/data/adb/service.d', '/data/adb/post-fs-data.d',
  '/system/app/Superuser.apk', '/system/app/SuperSU',
  '/system/etc/init.d/99SuperSUDaemon', '/system/xbin/daemonsu',
  '/system/bin/busybox', '/system/xbin/busybox', '/data/local/busybox',
  '/system/lib/libsupol.so', '/system/bin/.magisk',
];

/* Substrings that mark a path as root/instrumentation related even when the
 * exact path is not in the list above. Deliberately does NOT include a bare
 * "/su": that also matches ordinary paths like /data/data/app/subscriptions,
 * and a false positive here makes a real file look absent in spoof mode,
 * breaking the sample for reasons that are very hard to debug. The su binary
 * is matched structurally by SU_BINARY_RE instead. */
const ROOT_FRAGMENTS = ['magisk', 'supersu', 'superuser', 'kernelsu', 'busybox', 'zygisk', 'apatch'];

/* A path component that is exactly "su" (or su with a common suffix), rather
 * than any path that merely contains the letters. */
const SU_BINARY_RE = /(^|\/)su(\.[A-Za-z0-9]+)?$|\/su\//;

/* Package names of root managers and hiding frameworks. */
const ROOT_PACKAGES = [
  'com.topjohnwu.magisk', 'io.github.vvb2060.magisk', 'io.github.huskydg.magisk',
  'com.noshufou.android.su', 'com.noshufou.android.su.elite',
  'eu.chainfire.supersu', 'com.koushikdutta.superuser',
  'com.thirdparty.superuser', 'com.yellowes.su',
  'me.weishu.kernelsu', 'me.bmax.apatch',
  'com.kingroot.kinguser', 'com.kingo.root', 'com.smedialink.oneclickroot',
  'com.zhiqupk.root.global', 'com.alephzain.framaroot',
  'com.zachspong.temprootremovejb', 'com.ramdroid.appquarantine',
  'de.robv.android.xposed.installer', 'org.lsposed.manager',
];

/* Commands whose execution is almost always a probe rather than real work. */
const PROBE_COMMANDS = ['su', 'which', 'mount', 'getprop', 'id', 'busybox', 'magisk', 'ps'];

/* Emulator giveaways in Build fields and system properties. */
const EMULATOR_FRAGMENTS = [
  'generic', 'unknown', 'goldfish', 'ranchu', 'vbox', 'virtualbox',
  'emulator', 'sdk_gphone', 'sdk_google', 'android_x86', 'nox', 'bluestacks',
  'genymotion', 'ttvm', 'andy', 'droid4x', 'cuttlefish', 'vsoc',
];

const EMULATOR_PROPS = [
  'ro.kernel.qemu', 'ro.kernel.qemu.gles', 'ro.boot.qemu',
  'ro.hardware', 'ro.product.cpu.abi', 'ro.bootloader',
  'ro.bootmode', 'ro.secure', 'ro.debuggable', 'ro.build.tags',
  'init.svc.qemud', 'init.svc.goldfish-logcat', 'qemu.hw.mainkeys',
  'qemu.sf.lcd_density', 'ro.build.selinux',
];

/* Files that leak instrumentation state when read wholesale. */
const PROC_LEAKS = ['/proc/self/maps', '/proc/self/status', '/proc/self/mounts', '/proc/mounts', '/proc/self/cmdline'];

function isRootPath(p) {
  if (!p) return false;
  if (ROOT_PATHS.indexOf(p) !== -1) return true;
  const low = p.toLowerCase();
  for (let i = 0; i < ROOT_FRAGMENTS.length; i++) {
    if (low.indexOf(ROOT_FRAGMENTS[i]) !== -1) return true;
  }
  return SU_BINARY_RE.test(low);
}

function isRootPackage(p) {
  return !!p && ROOT_PACKAGES.indexOf(p) !== -1;
}

function isProbeCommand(cmd) {
  if (!cmd) return false;
  const base = String(cmd).split('/').pop().split(' ')[0];
  return PROBE_COMMANDS.indexOf(base) !== -1;
}

function isProcLeak(p) {
  return !!p && PROC_LEAKS.indexOf(p) !== -1;
}

function emulatorHit(v) {
  if (!v) return null;
  const low = String(v).toLowerCase();
  for (let i = 0; i < EMULATOR_FRAGMENTS.length; i++) {
    if (low.indexOf(EMULATOR_FRAGMENTS[i]) !== -1) return EMULATOR_FRAGMENTS[i];
  }
  return null;
}

module.exports = {
  ROOT_PATHS, SU_BINARY_RE, ROOT_PACKAGES, PROBE_COMMANDS, EMULATOR_PROPS, PROC_LEAKS,
  isRootPath, isRootPackage, isProbeCommand, isProcLeak, emulatorHit,
};
