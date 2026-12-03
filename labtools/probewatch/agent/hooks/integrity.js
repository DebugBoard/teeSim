/*
 * Integrity verdict channels: SafetyNet Attestation and Play Integrity.
 *
 * IMPORTANT, and the reason observe is the default here:
 *
 *   Both APIs return a token the client cannot forge. SafetyNet returns a JWS
 *   signed by Google; Play Integrity returns a token that is opaque to the
 *   client and is decrypted server-side. Replacing either one only changes the
 *   behaviour of a sample that parses the verdict LOCALLY and does not verify
 *   the signature -- which is common in malware, because it must gate its
 *   payload before it trusts any network, but is not universal.
 *
 *   If the sample forwards the token to its own backend and waits for a
 *   decision, nothing done in this process will change the verdict. The call
 *   is still logged, and that log is the finding: it tells you the sample
 *   outsources its environment check and will need network emulation instead.
 */

'use strict';

const { report, note, warn } = require('../lib/report');
const policy = require('../lib/policy');

const CLS = 'integrity';

function b64url(s) {
  const bytes = [];
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) bytes.push(c);
    else if (c < 0x800) bytes.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  const tbl = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i], b1 = bytes[i + 1], b2 = bytes[i + 2];
    out += tbl[b0 >> 2];
    out += tbl[((b0 & 3) << 4) | ((b1 === undefined ? 0 : b1) >> 4)];
    if (b1 !== undefined) out += tbl[((b1 & 15) << 2) | ((b2 === undefined ? 0 : b2) >> 6)];
    if (b2 !== undefined) out += tbl[b2 & 63];
  }
  return out;
}

/* A structurally valid JWS whose payload reports a clean device. The
 * signature is deliberately not valid -- it cannot be. A sample that checks
 * the signature will reject this, and that rejection is itself a finding. */
function cleanJws(nonce, pkg) {
  const header = { alg: 'RS256', x5c: [] };
  const payload = {
    nonce: nonce || '',
    timestampMs: Date.now(),
    apkPackageName: pkg || '',
    apkCertificateDigestSha256: [],
    ctsProfileMatch: true,
    basicIntegrity: true,
    evaluationType: 'BASIC,HARDWARE_BACKED',
  };
  return b64url(JSON.stringify(header)) + '.' + b64url(JSON.stringify(payload)) + '.' + b64url('probewatch');
}

function hookSafetyNet() {
  // The verdict arrives as a JWS string off the AttestationResponse.
  try {
    const Resp = Java.use('com.google.android.gms.safetynet.SafetyNetApi$AttestationResponse');
    Resp.getJwsResult.implementation = function () {
      const original = this.getJwsResult();
      const spoof = policy.answersJava(CLS);
      if (!spoof) {
        report(CLS, 'SafetyNet.getJwsResult', 'read', { original: trunc(original) });
        return original;
      }
      const replaced = cleanJws('', pkgName());
      report(CLS, 'SafetyNet.getJwsResult', 'read', {
        answered: true,
        original: trunc(original),
        replaced: 'ctsProfileMatch=true basicIntegrity=true (unsigned)',
      });
      return replaced;
    };
    note('hooked SafetyNetApi$AttestationResponse.getJwsResult');
  } catch (_) {
    /* class absent: app does not use SafetyNet */
  }

  try {
    const Client = Java.use('com.google.android.gms.safetynet.SafetyNetClient');
    Client.attest.overload('[B', 'java.lang.String').implementation = function (nonce, key) {
      report(CLS, 'SafetyNetClient.attest', 'called', {
        original: 'nonce=' + (nonce ? nonce.length : 0) + 'B',
      });
      return this.attest(nonce, key);
    };
    note('hooked SafetyNetClient.attest');
  } catch (_) {}
}

function hookPlayIntegrity() {
  // Classic flow. The token is encrypted to the developer's key, so unless the
  // sample holds that key and decrypts in-process, observation is all there is.
  try {
    const Resp = Java.use('com.google.android.play.core.integrity.IntegrityTokenResponse');
    Resp.token.implementation = function () {
      const t = this.token();
      report(CLS, 'IntegrityTokenResponse.token', 'read', { original: trunc(t) });
      if (policy.answers(CLS)) {
        warn('Play Integrity token read: cannot be forged client-side (server-decrypted). ' +
             'Logged only. If this gates the payload, the sample needs backend emulation.');
      }
      return t;
    };
    note('hooked IntegrityTokenResponse.token');
  } catch (_) {}

  try {
    const Mgr = Java.use('com.google.android.play.core.integrity.IntegrityManager');
    Mgr.requestIntegrityToken.implementation = function (req) {
      report(CLS, 'IntegrityManager.requestIntegrityToken', 'called');
      return this.requestIntegrityToken(req);
    };
    note('hooked IntegrityManager.requestIntegrityToken');
  } catch (_) {}

  try {
    const Std = Java.use('com.google.android.play.core.integrity.StandardIntegrityManager$StandardIntegrityToken');
    Std.token.implementation = function () {
      const t = this.token();
      report(CLS, 'StandardIntegrityToken.token', 'read', { original: trunc(t) });
      return t;
    };
    note('hooked StandardIntegrityToken.token');
  } catch (_) {}
}

function pkgName() {
  try {
    const ActivityThread = Java.use('android.app.ActivityThread');
    return ActivityThread.currentPackageName() || '';
  } catch (_) {
    return '';
  }
}

function trunc(s) {
  if (s === null || s === undefined) return null;
  s = String(s);
  return s.length > 64 ? s.slice(0, 64) + '…(' + s.length + ')' : s;
}

function install() {
  if (!policy.enabled(CLS)) return;
  hookSafetyNet();
  hookPlayIntegrity();
}

module.exports = { install };
