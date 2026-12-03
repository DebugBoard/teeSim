/*
 * Root-detection probes at the Java layer.
 *
 * This is where most samples actually decide they are in a lab. The native
 * counterparts live in hooks/native.js -- a sample that uses JNI or a packed
 * .so will bypass everything here, so run both.
 */

'use strict';

const { report, note } = require('../lib/report');
const policy = require('../lib/policy');
const art = require('../lib/artifacts');

const CLS = 'root';

function hookFileProbes() {
  const File = Java.use('java.io.File');

  const guard = (name) => {
    try {
      File[name].implementation = function () {
        const path = this.getAbsolutePath();
        if (!art.isRootPath(path)) return this[name]();
        const original = this[name]();
        const spoof = policy.answersJava(CLS);
        if (!spoof) {
          report(CLS, 'File.' + name, path, { original });
          return original;
        }
        report(CLS, 'File.' + name, path, { answered: true, original, replaced: false });
        return false;
      };
    } catch (_) {}
  };

  ['exists', 'canRead', 'canWrite', 'canExecute', 'isDirectory', 'isFile'].forEach(guard);
  note('hooked java.io.File presence probes');

  // listFiles on /system/xbin and friends is used to spot busybox/su without
  // naming them; strip matching entries rather than the whole listing.
  try {
    File.listFiles.overload().implementation = function () {
      const out = this.listFiles();
      const spoof = policy.answersJava(CLS);
      if (!spoof || out === null) return out;
      let hit = false;
      for (let i = 0; i < out.length; i++) {
        if (art.isRootPath(out[i].getAbsolutePath())) { hit = true; break; }
      }
      if (!hit) return out;
      report(CLS, 'File.listFiles', this.getAbsolutePath(), {
        answered: true, original: 'len=' + out.length, replaced: 'filtered',
      });
      const keep = [];
      for (let i = 0; i < out.length; i++) {
        if (!art.isRootPath(out[i].getAbsolutePath())) keep.push(out[i]);
      }
      return Java.array('java.io.File', keep);
    };
  } catch (_) {}
}

function hookExec() {

  try {
    const Runtime = Java.use('java.lang.Runtime');
    Runtime.exec.overload('java.lang.String').implementation = function (cmd) {
      const spoof = policy.answersJava(CLS);
      if (art.isProbeCommand(cmd)) {
        report(CLS, 'Runtime.exec', String(cmd), { answered: spoof });
        if (spoof) {
          // Point the call at a command that exists and reports nothing.
          return this.exec('/system/bin/true');
        }
      } else {
        report(CLS, 'Runtime.exec', String(cmd));
      }
      return this.exec(cmd);
    };

    Runtime.exec.overload('[Ljava.lang.String;').implementation = function (argv) {
      const spoof = policy.answersJava(CLS);
      const joined = argv ? argv.join(' ') : '';
      const probe = argv && argv.length ? art.isProbeCommand(argv[0]) : false;
      report(CLS, 'Runtime.exec[]', joined, { answered: spoof && probe });
      if (spoof && probe) return this.exec(Java.array('java.lang.String', ['/system/bin/true']));
      return this.exec(argv);
    };
    note('hooked Runtime.exec');
  } catch (_) {}

  try {
    const PB = Java.use('java.lang.ProcessBuilder');
    PB.start.implementation = function () {
      let cmd = '';
      try { cmd = this.command().toString(); } catch (_) {}
      report(CLS, 'ProcessBuilder.start', cmd);
      return this.start();
    };
    note('hooked ProcessBuilder.start');
  } catch (_) {}
}

function hookPackageQueries() {

  try {
    const PM = Java.use('android.app.ApplicationPackageManager');
    const NameNotFound = Java.use('android.content.pm.PackageManager$NameNotFoundException');

    PM.getPackageInfo.overload('java.lang.String', 'int').implementation = function (pkg, flags) {
      if (!art.isRootPackage(pkg)) return this.getPackageInfo(pkg, flags);
      const spoof = policy.answersJava(CLS);
      if (!spoof) {
        let found = true;
        try { this.getPackageInfo(pkg, flags); } catch (_) { found = false; }
        report(CLS, 'PackageManager.getPackageInfo', String(pkg), { original: found });
        return this.getPackageInfo(pkg, flags);
      }
      report(CLS, 'PackageManager.getPackageInfo', String(pkg), {
        answered: true, original: 'queried', replaced: 'NameNotFoundException',
      });
      throw NameNotFound.$new(pkg);
    };
    note('hooked PackageManager.getPackageInfo');

    PM.getInstalledPackages.overload('int').implementation = function (flags) {
      const list = this.getInstalledPackages(flags);
      const spoof = policy.answersJava(CLS);
      if (!spoof) {
        report(CLS, 'PackageManager.getInstalledPackages', 'flags=' + flags,
               { original: 'len=' + list.size() });
        return list;
      }
      const ArrayList = Java.use('java.util.ArrayList');
      const out = ArrayList.$new();
      let removed = 0;
      for (let i = 0; i < list.size(); i++) {
        const pi = Java.cast(list.get(i), Java.use('android.content.pm.PackageInfo'));
        if (art.isRootPackage(pi.packageName.value)) { removed++; continue; }
        out.add(list.get(i));
      }
      report(CLS, 'PackageManager.getInstalledPackages', 'flags=' + flags, {
        answered: true, original: 'len=' + list.size(), replaced: 'removed=' + removed,
      });
      return out;
    };
    note('hooked PackageManager.getInstalledPackages');
  } catch (_) {}
}

/*
 * Build.TAGS is a static field, not a call, so there is no caller to attribute
 * it to. Under scope 'foreign' it is therefore reported but never rewritten:
 * changing it would affect every consumer in the process, which is exactly the
 * blunt behaviour caller scoping exists to avoid.
 */
function hookBuildTags() {
  const spoof = policy.answers(CLS) && policy.scopeName() === 'any';
  try {
    const Build = Java.use('android.os.Build');
    const tags = Build.TAGS.value;
    if (tags && tags.indexOf('test-keys') !== -1) {
      if (spoof) {
        Build.TAGS.value = policy.identityFor('TAGS', 'release-keys');
        report(CLS, 'Build.TAGS', 'test-keys', {
          answered: true, original: tags, replaced: Build.TAGS.value,
        });
      } else {
        report(CLS, 'Build.TAGS', 'test-keys', { original: tags });
      }
    }
  } catch (_) {}
}

/* RootBeer is common enough in packed samples to be worth naming directly. */
function hookRootBeer() {
  let RB;
  try { RB = Java.use('com.scottyab.rootbeer.RootBeer'); } catch (_) { return; }

  Object.keys(RB).forEach((m) => {
    if (m.indexOf('is') !== 0 && m.indexOf('check') !== 0 && m.indexOf('detect') !== 0) return;
    try {
      const overloads = RB[m].overloads;
      overloads.forEach((o) => {
        if (String(o.returnType.className) !== 'boolean') return;
        o.implementation = function () {
          const original = o.apply(this, arguments);
          const spoof = policy.answersJava(CLS);
          if (!spoof) {
            report(CLS, 'RootBeer.' + m, 'called', { original });
            return original;
          }
          report(CLS, 'RootBeer.' + m, 'called', { answered: true, original, replaced: false });
          return false;
        };
      });
    } catch (_) {}
  });
  note('hooked com.scottyab.rootbeer.RootBeer');
}

function install() {
  if (!policy.enabled(CLS)) return;
  hookFileProbes();
  hookExec();
  hookPackageQueries();
  hookBuildTags();
  hookRootBeer();
}

module.exports = { install };
