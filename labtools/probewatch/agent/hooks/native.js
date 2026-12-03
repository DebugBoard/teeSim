/*
 * Native (libc) probe interception.
 *
 * A packed sample that does its environment checks in a .so never touches the
 * Java APIs the other hooks cover. These are the calls it uses instead. The
 * path filter runs before anything else because open/stat are extremely hot --
 * reporting unconditionally here would bury the interesting events and slow
 * the target to a crawl.
 */

'use strict';

const { report, note, warn } = require('../lib/report');
const policy = require('../lib/policy');
const prov = require('../lib/provenance');
const art = require('../lib/artifacts');

const CLS = 'root';

/* Keeps allocated replacement strings alive for the process lifetime. */
const pinned = [];
let sanitizedMaps = null;
let sanitizedStatus = null;

function readFileLines(path) {
  try {
    const f = new File(path, 'r');
    // Frida's File has no readAll on all versions; fall back to fopen via libc.
    f.close();
  } catch (_) {}
  try {
    const fopen = new NativeFunction(Module.findExportByName(null, 'fopen'),
      'pointer', ['pointer', 'pointer']);
    const fgets = new NativeFunction(Module.findExportByName(null, 'fgets'),
      'pointer', ['pointer', 'int', 'pointer']);
    const fclose = new NativeFunction(Module.findExportByName(null, 'fclose'),
      'int', ['pointer']);
    const fp = fopen(Memory.allocUtf8String(path), Memory.allocUtf8String('r'));
    if (fp.isNull()) return [];
    const buf = Memory.alloc(4096);
    const lines = [];
    while (!fgets(buf, 4096, fp).isNull()) lines.push(buf.readUtf8String());
    fclose(fp);
    return lines;
  } catch (_) {
    return [];
  }
}

function writeTemp(name, content) {
  const dirs = ['/data/local/tmp/', '/data/data/'];
  for (let i = 0; i < dirs.length; i++) {
    const p = dirs[i] + name;
    try {
      const f = new File(p, 'w');
      f.write(content);
      f.close();
      return p;
    } catch (_) {}
  }
  return null;
}

/* A /proc/self/maps with instrumentation and root mappings removed. Built once,
 * on first probe, because it must reflect the libraries loaded by then. */
function buildSanitizedMaps() {
  if (sanitizedMaps) return sanitizedMaps;
  const bad = /frida|gadget|gum-js-loop|linjector|magisk|zygisk|lsposed|xposed|substrate/i;
  const lines = readFileLines('/proc/self/maps').filter((l) => !bad.test(l));
  sanitizedMaps = writeTemp('.pw_maps', lines.join(''));
  if (!sanitizedMaps) warn('could not stage sanitized /proc/self/maps; maps reads pass through');
  return sanitizedMaps;
}

function buildSanitizedStatus() {
  if (sanitizedStatus) return sanitizedStatus;
  const lines = readFileLines('/proc/self/status')
    .map((l) => (l.indexOf('TracerPid:') === 0 ? 'TracerPid:\t0\n' : l));
  sanitizedStatus = writeTemp('.pw_status', lines.join(''));
  return sanitizedStatus;
}

function redirect(args, idx, path) {
  if (art.isProcLeak(path)) {
    let sub = null;
    if (path.indexOf('maps') !== -1) sub = buildSanitizedMaps();
    else if (path.indexOf('status') !== -1) sub = buildSanitizedStatus();
    if (sub) {
      const p = Memory.allocUtf8String(sub);
      pinned.push(p);
      args[idx] = p;
      return sub;
    }
  }
  return null;
}

function hookPathProbe(name, pathArgIndex, failValue) {
  const addr = Module.findExportByName(null, name);
  if (addr === null) return;

  Interceptor.attach(addr, {
    onEnter(args) {
      this.hit = false;
      this.leak = null;
      let path;
      try { path = args[pathArgIndex].readUtf8String(); } catch (_) { return; }
      if (path === null) return;

      // Decided per call, not per hook: with scope 'foreign' the same probe
      // is answered for injected code and passed through for the host's.
      this.spoof = policy.answersNative(CLS, this.returnAddress);
      this.origin = prov.kindForAddress(this.returnAddress);

      if (art.isProcLeak(path)) {
        this.leak = path;
        if (this.spoof) {
          const sub = redirect(args, pathArgIndex, path);
          report(CLS, name + '[proc]', path, {
            answered: !!sub, original: path, replaced: sub || 'passthrough',
            origin: this.origin, ctx: this.context,
          });
        } else {
          report(CLS, name + '[proc]', path, { origin: this.origin, ctx: this.context });
        }
        return;
      }

      if (!art.isRootPath(path)) return;
      this.hit = true;
      this.path = path;
    },
    onLeave(retval) {
      if (!this.hit) return;
      const original = retval.toInt32 ? retval.toInt32() : String(retval);
      if (!this.spoof) {
        report(CLS, name, this.path, { original, origin: this.origin, ctx: this.context });
        return;
      }
      report(CLS, name, this.path, {
        answered: true, original, replaced: failValue,
        origin: this.origin, ctx: this.context,
      });
      retval.replace(ptr(failValue));
    },
  });
  note('hooked native ' + name);
}

function hookPropertyGet() {
  const addr = Module.findExportByName(null, '__system_property_get');
  if (addr === null) return;
  if (!policy.enabled('emulator')) return;

  Interceptor.attach(addr, {
    onEnter(args) {
      this.key = null;
      this.out = args[1];
      this.spoof = policy.answersNative('emulator', this.returnAddress);
      this.origin = prov.kindForAddress(this.returnAddress);
      try { this.key = args[0].readUtf8String(); } catch (_) {}
    },
    onLeave() {
      if (this.key === null) return;
      if (art.EMULATOR_PROPS.indexOf(this.key) === -1) return;
      let value = null;
      try { value = this.out.readUtf8String(); } catch (_) {}
      const clean = { 'ro.kernel.qemu': '0', 'ro.boot.qemu': '0', 'ro.secure': '1',
                      'ro.debuggable': '0', 'ro.build.tags': 'release-keys' };
      if (!this.spoof || !Object.prototype.hasOwnProperty.call(clean, this.key)) {
        report('emulator', '__system_property_get', this.key,
               { original: value, origin: this.origin, ctx: this.context });
        return;
      }
      const replacement = policy.identityFor(this.key, clean[this.key]);
      try {
        this.out.writeUtf8String(replacement);
        report('emulator', '__system_property_get', this.key, {
          answered: true, original: value, replaced: replacement,
          origin: this.origin, ctx: this.context,
        });
      } catch (_) {}
    },
  });
  note('hooked native __system_property_get');
}

function install() {
  if (policy.enabled(CLS)) {
    // access/stat report 0 on success, so -1 is the "absent" answer.
    hookPathProbe('access', 0, -1);
    hookPathProbe('stat', 0, -1);
    hookPathProbe('lstat', 0, -1);
    hookPathProbe('open', 0, -1);
    hookPathProbe('openat', 1, -1);
    // fopen returns a FILE*, so NULL is the "absent" answer.
    hookPathProbe('fopen', 0, 0);
  }
  hookPropertyGet();
}

module.exports = { install };
