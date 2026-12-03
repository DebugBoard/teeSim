/*
 * Foreign-code inventory.
 *
 * Purely observational -- this module never substitutes a value.
 *
 * When a sample has been injected into a process it does not own (GMS being
 * the case that motivated this), the first analysis problem is not hooking it
 * but LOCATING it: you cannot instrument the injected module's anti-debug
 * branch until you know which of a few hundred mappings is actually it.
 *
 * Classification is by provenance, not by signature, so it does not depend on
 * knowing the sample in advance:
 *
 *   platform  - /system, /apex, /vendor, /product: shipped with the OS
 *   own       - the target's own APK, split APKs and native lib dir
 *   foreign   - everything else: loaded from /data/local/tmp, a cache dir,
 *               an anonymous executable mapping, or an RWX region
 *
 * Anonymous executable and RWX ranges get called out separately because
 * neither has a legitimate reason to exist in a release Android process --
 * they are the classic shape of injected code that never touched a file.
 */

'use strict';

const { report, note } = require('../lib/report');
const policy = require('../lib/policy');

const CLS = 'foreign';

const PLATFORM_PREFIXES = ['/system/', '/apex/', '/vendor/', '/product/', '/system_ext/', '/odm/'];
const LOADER_SUSPECT_DIRS = ['/data/local/tmp', '/sdcard', '/storage', '/data/media', '/cache'];

let ownPrefixes = [];

function learnOwnPaths() {
  const prefixes = [];
  try {
    const ActivityThread = Java.use('android.app.ActivityThread');
    const app = ActivityThread.currentApplication();
    if (app !== null) {
      const ai = app.getApplicationInfo();
      ['sourceDir', 'nativeLibraryDir', 'dataDir', 'deviceProtectedDataDir'].forEach((f) => {
        try {
          const v = ai[f].value;
          if (v) prefixes.push(String(v));
        } catch (_) {}
      });
      try {
        const splits = ai.splitSourceDirs.value;
        if (splits !== null) for (let i = 0; i < splits.length; i++) prefixes.push(String(splits[i]));
      } catch (_) {}
    }
  } catch (_) {}
  return prefixes;
}

function classify(path) {
  if (!path || path.charAt(0) !== '/') return 'anonymous';
  for (let i = 0; i < PLATFORM_PREFIXES.length; i++) {
    if (path.indexOf(PLATFORM_PREFIXES[i]) === 0) return 'platform';
  }
  for (let i = 0; i < ownPrefixes.length; i++) {
    // Compare against the containing directory so sibling files in the APK
    // directory (split APKs, extracted .so) are still "own".
    const base = ownPrefixes[i].replace(/\/[^/]*$/, '');
    if (base && path.indexOf(base) === 0) return 'own';
  }
  return 'foreign';
}

/* Snapshot of everything executable already mapped when we attached. */
function inventoryModules() {
  let modules;
  try { modules = Process.enumerateModules(); } catch (_) { return; }

  let platform = 0, own = 0;
  modules.forEach((m) => {
    const kind = classify(m.path);
    if (kind === 'platform') { platform++; return; }
    if (kind === 'own') { own++; return; }
    report(CLS, 'module[' + kind + ']', m.path || m.name, {
      original: m.base + ' +' + m.size,
    });
  });

  note('module inventory: ' + modules.length + ' total, ' +
       platform + ' platform, ' + own + ' own, ' +
       (modules.length - platform - own) + ' flagged');
}

/*
 * Executable memory with no file behind it, and anything writable+executable.
 * Reported separately from modules because injected code frequently has no
 * backing file at all and so never appears in the module list.
 */
function inventoryAnonymousExec() {
  let ranges;
  try { ranges = Process.enumerateRanges('r-x'); } catch (_) { ranges = []; }

  let anon = 0;
  ranges.forEach((r) => {
    if (r.file) return;
    anon++;
    report(CLS, 'anonymous-exec', String(r.base), {
      original: 'size=' + r.size + ' prot=' + r.protection,
    });
  });

  let rwx = [];
  try { rwx = Process.enumerateRanges('rwx'); } catch (_) {}
  rwx.forEach((r) => {
    report(CLS, 'rwx-range', String(r.base), {
      original: 'size=' + r.size + (r.file ? ' file=' + r.file.path : ' anonymous'),
    });
  });

  note('range scan: ' + anon + ' anonymous executable, ' + rwx.length + ' rwx');
}

/* Catch code that arrives after we attached. */
function hookNativeLoaders() {
  ['dlopen', 'android_dlopen_ext'].forEach((sym) => {
    const addr = Module.findExportByName(null, sym);
    if (addr === null) return;
    Interceptor.attach(addr, {
      onEnter(args) {
        try { this.path = args[0].readUtf8String(); } catch (_) { this.path = null; }
      },
      onLeave() {
        if (!this.path) return;
        const kind = classify(this.path);
        if (kind === 'platform' || kind === 'own') return;
        report(CLS, sym, this.path, { original: kind, ctx: this.context });
      },
    });
    note('hooked ' + sym);
  });
}

/* Dex loaded at runtime -- the usual delivery route for a Java-side payload. */
function hookDexLoaders() {
  const watch = [
    ['dalvik.system.DexClassLoader', 'java.lang.String'],
    ['dalvik.system.PathClassLoader', 'java.lang.String'],
    ['dalvik.system.BaseDexClassLoader', 'java.lang.String'],
  ];

  watch.forEach(([cls]) => {
    let K;
    try { K = Java.use(cls); } catch (_) { return; }
    try {
      K.$init.overloads.forEach((o) => {
        o.implementation = function () {
          const path = arguments.length ? String(arguments[0]) : '';
          const kind = classify(path);
          const suspect = LOADER_SUSPECT_DIRS.some((d) => path.indexOf(d) === 0);
          if (kind === 'foreign' || kind === 'anonymous' || suspect) {
            report(CLS, cls.split('.').pop(), path, { original: kind });
          }
          return o.apply(this, arguments);
        };
      });
      note('hooked ' + cls);
    } catch (_) {}
  });

  // In-memory dex never touches the filesystem, so the path heuristics above
  // cannot see it; any use at all is worth a line.
  try {
    const IM = Java.use('dalvik.system.InMemoryDexClassLoader');
    IM.$init.overloads.forEach((o) => {
      o.implementation = function () {
        report(CLS, 'InMemoryDexClassLoader', 'in-memory dex', { original: 'no backing file' });
        return o.apply(this, arguments);
      };
    });
    note('hooked dalvik.system.InMemoryDexClassLoader');
  } catch (_) {}
}

function install() {
  if (!policy.enabled(CLS)) return;
  ownPrefixes = learnOwnPaths();
  if (ownPrefixes.length) note('own code paths: ' + ownPrefixes.length + ' known');
  inventoryModules();
  inventoryAnonymousExec();
  hookNativeLoaders();
  hookDexLoaders();
}

module.exports = { install, classify, _setOwnPrefixes(p) { ownPrefixes = p; } };
