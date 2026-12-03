/*
 * Code provenance: which module a path or an address belongs to, and whether
 * a given call originated from code that does not belong in this process.
 *
 * This is what makes a generic interceptor possible without a blunt one. A
 * triage run cannot know each sample in advance, but it does not need to:
 * injected code is structurally distinguishable from its host regardless of
 * what the sample is. Gating on the ORIGIN of a probe gives one mechanism
 * that works across samples while leaving the host's own checks intact.
 *
 * Native attribution is reliable -- the return address lands in a mapping
 * with a known path. Java attribution is best-effort: see javaCallerIsForeign.
 */

'use strict';

const PLATFORM_PREFIXES = ['/system/', '/apex/', '/vendor/', '/product/', '/system_ext/', '/odm/'];

let ownPrefixes = [];
let ownLoaderNames = [];          // classloader toString() of the host app
const addrCache = new Map();      // module base -> kind
const classCache = new Map();     // class name -> boolean isForeign

function setOwnPrefixes(p) {
  ownPrefixes = p || [];
  addrCache.clear();
}

function classify(path) {
  if (!path || path.charAt(0) !== '/') return 'anonymous';
  for (let i = 0; i < PLATFORM_PREFIXES.length; i++) {
    if (path.indexOf(PLATFORM_PREFIXES[i]) === 0) return 'platform';
  }
  for (let i = 0; i < ownPrefixes.length; i++) {
    const base = ownPrefixes[i].replace(/\/[^/]*$/, '');
    if (base && path.indexOf(base) === 0) return 'own';
  }
  return 'foreign';
}

/*
 * Kind of the module containing an address. An address in no module at all is
 * anonymous executable memory, which is itself a strong foreign signal -- code
 * that never touched a file.
 */
function kindForAddress(addr) {
  if (addr === null || addr === undefined) return 'unknown';
  let mod;
  try {
    mod = Process.findModuleByAddress(addr);
  } catch (_) {
    return 'unknown';
  }
  if (mod === null) return 'anonymous';

  const key = String(mod.base);
  const hit = addrCache.get(key);
  if (hit !== undefined) return hit;

  const kind = classify(mod.path);
  addrCache.set(key, kind);
  return kind;
}

/*
 * True when a native call came from code that does not belong to the host.
 * 'unknown' deliberately returns false: when attribution fails, the safe
 * default is to leave the call alone rather than answer it blindly.
 */
function nativeCallerIsForeign(returnAddress) {
  const kind = kindForAddress(returnAddress);
  return kind === 'foreign' || kind === 'anonymous';
}

function rememberOwnLoader() {
  try {
    const ActivityThread = Java.use('android.app.ActivityThread');
    const app = ActivityThread.currentApplication();
    if (app === null) return;
    const cl = app.getClassLoader();
    if (cl !== null) ownLoaderNames.push(String(cl.toString()));
  } catch (_) {}
}

/*
 * Best-effort Java attribution.
 *
 * Walks the current stack and asks, for each frame's class, which classloader
 * defined it. A class whose loader is neither the boot loader nor one of the
 * host's own loaders came from somewhere else -- a runtime dex load, which is
 * the usual delivery route for a Java-side payload.
 *
 * Weaker than the native path, and easy to defeat on purpose: a sample that
 * dispatches through a platform class or a JNI thunk can present a stack that
 * looks entirely legitimate. Treat a false here as "not proven foreign", not
 * as "proven clean".
 */
function javaCallerIsForeign() {
  let frames;
  try {
    const Thread = Java.use('java.lang.Thread');
    frames = Thread.currentThread().getStackTrace();
  } catch (_) {
    return false;
  }

  for (let i = 0; i < frames.length; i++) {
    let name;
    try { name = String(frames[i].getClassName()); } catch (_) { continue; }
    if (!name || name.indexOf('java.') === 0 || name.indexOf('android.') === 0 ||
        name.indexOf('dalvik.') === 0 || name.indexOf('com.android.') === 0) {
      continue;
    }

    const cached = classCache.get(name);
    if (cached !== undefined) {
      if (cached) return true;
      continue;
    }

    let foreign = false;
    try {
      const Class = Java.use('java.lang.Class');
      const k = Class.forName(name);
      const loader = k.getClassLoader();
      if (loader !== null) {
        const ls = String(loader.toString());
        foreign = ownLoaderNames.indexOf(ls) === -1 &&
                  ls.indexOf('BootClassLoader') === -1;
      }
    } catch (_) {
      foreign = false;
    }

    classCache.set(name, foreign);
    if (foreign) return true;
  }
  return false;
}

module.exports = {
  classify, setOwnPrefixes, kindForAddress,
  nativeCallerIsForeign, javaCallerIsForeign, rememberOwnLoader,
  _reset() { ownPrefixes = []; ownLoaderNames = []; addrCache.clear(); classCache.clear(); },
  _setOwnLoaderNames(n) { ownLoaderNames = n; },
};
