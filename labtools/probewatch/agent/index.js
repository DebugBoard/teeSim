/*
 * probewatch agent entry point.
 *
 * Config is substituted by the bundler in probewatch.py at the marker below,
 * so the agent is self-contained and needs no handshake before the first hook
 * lands -- which matters when spawning, because a sample's checks often run in
 * Application.attachBaseContext, before anything else gets a chance.
 */

'use strict';

const report = require('./lib/report');
const policy = require('./lib/policy');

const CONFIG = __PROBEWATCH_CONFIG__;

const JAVA_HOOKS = [
  ['integrity', require('./hooks/integrity')],
  ['attestation', require('./hooks/attestation')],
  ['root', require('./hooks/root')],
  ['emulator', require('./hooks/emulator')],
  ['debug', require('./hooks/debug')],
  ['foreign', require('./hooks/foreign')],
];

const NATIVE_HOOKS = [
  ['native', require('./hooks/native')],
];

function installNative() {
  NATIVE_HOOKS.forEach(([name, mod]) => {
    try {
      mod.install();
    } catch (e) {
      report.warn('native hook group ' + name + ' failed: ' + e.message);
    }
  });
}

function installJava() {
  if (!Java.available) {
    report.warn('no Java VM in this process; Java hooks skipped');
    return;
  }
  Java.perform(() => {
    JAVA_HOOKS.forEach(([name, mod]) => {
      try {
        mod.install();
      } catch (e) {
        report.warn('hook group ' + name + ' failed: ' + e.message);
      }
    });
    report.note('java hooks installed');
  });
}

function main() {
  policy.configure(CONFIG);
  report.configure(CONFIG);
  report.note('probewatch online', policy.describe());

  installNative();
  installJava();
}

rpc.exports = {
  // Pulled by the CLI on teardown so the run ends with a fingerprint table.
  summary() {
    report.summary();
    return true;
  },
};

main();
