/*
 * Anti-debug and anti-instrumentation probes.
 *
 * These matter for probewatch specifically: a sample that detects Frida will
 * often kill itself before any other hook fires, so this class is worth
 * spoofing even in an otherwise observe-only run.
 */

'use strict';

const { report, note } = require('../lib/report');
const policy = require('../lib/policy');
const prov = require('../lib/provenance');

const CLS = 'debug';

function hookDebugApis() {

  try {
    const Debug = Java.use('android.os.Debug');
    Debug.isDebuggerConnected.implementation = function () {
      const original = this.isDebuggerConnected();
      const spoof = policy.answersJava(CLS);
      if (!spoof) {
        report(CLS, 'Debug.isDebuggerConnected', 'called', { original });
        return original;
      }
      report(CLS, 'Debug.isDebuggerConnected', 'called',
             { answered: true, original, replaced: false });
      return false;
    };
    Debug.waitingForDebugger.implementation = function () {
      const original = this.waitingForDebugger();
      const spoof = policy.answersJava(CLS);
      report(CLS, 'Debug.waitingForDebugger', 'called',
             { answered: spoof, original, replaced: spoof ? false : null });
      return spoof ? false : original;
    };
    note('hooked android.os.Debug');
  } catch (_) {}

  try {
    const AI = Java.use('android.content.pm.ApplicationInfo');
    // FLAG_DEBUGGABLE = 0x2
    AI.flags.value; // touch to confirm field exists
    note('ApplicationInfo.flags readable (FLAG_DEBUGGABLE checks visible in stacks)');
  } catch (_) {}
}

function hookPtrace() {
  const ptrace = Module.findExportByName(null, 'ptrace');
  if (ptrace === null) return;

  Interceptor.attach(ptrace, {
    onEnter(args) {
      this.request = args[0].toInt32();
      this.spoof = policy.answersNative(CLS, this.returnAddress);
      this.origin = prov.kindForAddress(this.returnAddress);
    },
    onLeave(retval) {
      // PTRACE_TRACEME = 0; a self-trace that succeeds blocks a debugger.
      if (this.request !== 0) return;
      report(CLS, 'ptrace', 'PTRACE_TRACEME', {
        answered: this.spoof,
        original: retval.toInt32(),
        replaced: this.spoof ? 0 : null,
        origin: this.origin,
        ctx: this.context,
      });
      if (this.spoof) retval.replace(ptr(0));
    },
  });
  note('hooked native ptrace');
}

function install() {
  if (!policy.enabled(CLS)) return;
  hookDebugApis();
  hookPtrace();
}

module.exports = { install };
