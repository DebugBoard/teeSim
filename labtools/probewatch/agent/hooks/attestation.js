/*
 * Key attestation result channels.
 *
 * The verdict a sample acts on is not the certificate chain itself -- it is
 * what the sample reads OUT of the chain. In practice that is one call:
 *
 *   X509Certificate.getExtensionValue("1.3.6.1.4.1.11129.2.1.17")
 *
 * which yields the DER-encoded KeyDescription. The sample then reads
 * attestationSecurityLevel (Software / TrustedEnvironment / StrongBox) and,
 * usually, rootOfTrust.verifiedBootState. Hooking this call tells you exactly
 * what the sample learned about the device, which is normally enough to
 * explain why it refused to run.
 */

'use strict';

const { report, note } = require('../lib/report');
const policy = require('../lib/policy');

const CLS = 'attestation';
const KEY_ATTESTATION_OID = '1.3.6.1.4.1.11129.2.1.17';
const SEC_LEVEL = { 0: 'Software', 1: 'TrustedEnvironment', 2: 'StrongBox' };

/*
 * Minimal DER walk over KeyDescription. We want the first INTEGER
 * (attestationVersion) and the first ENUMERATED (attestationSecurityLevel),
 * which are the first two fields of the outer SEQUENCE. Deliberately not a
 * general ASN.1 parser -- just enough to label the record.
 */
function decodeKeyDescription(bytes) {
  try {
    let i = 0;
    const len = bytes.length;
    const readLen = () => {
      let l = bytes[i++] & 0xff;
      if (l & 0x80) {
        const n = l & 0x7f;
        l = 0;
        for (let k = 0; k < n; k++) l = (l << 8) | (bytes[i++] & 0xff);
      }
      return l;
    };

    if ((bytes[i++] & 0xff) !== 0x30) return null;   // outer SEQUENCE
    readLen();

    let attestationVersion = null;
    let securityLevel = null;

    while (i < len && (attestationVersion === null || securityLevel === null)) {
      const tag = bytes[i++] & 0xff;
      const l = readLen();
      if (tag === 0x02 && attestationVersion === null) {        // INTEGER
        let v = 0;
        for (let k = 0; k < l; k++) v = (v << 8) | (bytes[i + k] & 0xff);
        attestationVersion = v;
      } else if (tag === 0x0a && securityLevel === null) {      // ENUMERATED
        let v = 0;
        for (let k = 0; k < l; k++) v = (v << 8) | (bytes[i + k] & 0xff);
        securityLevel = v;
      }
      i += l;
    }

    if (securityLevel === null) return null;
    return {
      attestationVersion,
      securityLevel,
      securityLevelName: SEC_LEVEL[securityLevel] || ('unknown(' + securityLevel + ')'),
    };
  } catch (_) {
    return null;
  }
}

function hookExtensionRead() {
  let X509;
  try {
    X509 = Java.use('java.security.cert.X509Certificate');
  } catch (_) {
    return;
  }

  X509.getExtensionValue.implementation = function (oid) {
    const out = this.getExtensionValue(oid);

    if (oid !== KEY_ATTESTATION_OID) {
      // Other extension reads are usually chain plumbing; count them quietly.
      report(CLS, 'X509.getExtensionValue', oid);
      return out;
    }

    let label = 'absent';
    if (out !== null) {
      // getExtensionValue returns the extension wrapped in an OCTET STRING.
      const arr = Java.array('byte', out);
      const inner = [];
      for (let k = 0; k < arr.length; k++) inner.push(arr[k] & 0xff);
      // Skip the outer OCTET STRING header to reach the KeyDescription.
      let off = 0;
      if (inner[0] === 0x04) {
        off = 2;
        if (inner[1] & 0x80) off = 2 + (inner[1] & 0x7f);
      }
      const d = decodeKeyDescription(inner.slice(off));
      label = d
        ? 'securityLevel=' + d.securityLevelName + ' attestationVersion=' + d.attestationVersion
        : 'present(' + inner.length + 'B, undecoded)';
    }

    report(CLS, 'X509.getExtensionValue[key-attestation]', label, {
      original: label,
    });
    return out;
  };
  note('hooked X509Certificate.getExtensionValue');
}

function hookKeyStoreChain() {
  try {
    const KS = Java.use('java.security.KeyStore');
    KS.getCertificateChain.implementation = function (alias) {
      const chain = this.getCertificateChain(alias);
      report(CLS, 'KeyStore.getCertificateChain', String(alias), {
        original: chain === null ? 'null' : 'len=' + chain.length,
      });
      return chain;
    };
    note('hooked KeyStore.getCertificateChain');
  } catch (_) {}
}

function hookChainValidation() {
  // A sample that validates the chain against a pinned Google root will throw
  // here. In spoof mode we swallow the exception; the throw itself is logged
  // either way, because it pinpoints the check that rejected the device.
  try {
    const CPV = Java.use('java.security.cert.CertPathValidator');
    CPV.validate.overload(
      'java.security.cert.CertPath',
      'java.security.cert.CertPathParameters'
    ).implementation = function (path, params) {
      try {
        const r = this.validate(path, params);
        report(CLS, 'CertPathValidator.validate', 'accepted');
        return r;
      } catch (e) {
        const spoof = policy.answersJava(CLS);
        if (!spoof) {
          report(CLS, 'CertPathValidator.validate', 'rejected', { original: String(e.message) });
          throw e;
        }
        report(CLS, 'CertPathValidator.validate', 'rejected', {
          answered: true,
          original: String(e.message),
          replaced: 'exception suppressed',
        });
        return null;
      }
    };
    note('hooked CertPathValidator.validate');
  } catch (_) {}
}

function hookAttestationRequest() {
  // Seeing the challenge go in confirms the sample asked for fresh attestation
  // rather than reusing a cached chain.
  try {
    const Spec = Java.use('android.security.keystore.KeyGenParameterSpec$Builder');
    Spec.setAttestationChallenge.implementation = function (c) {
      report(CLS, 'KeyGenParameterSpec.setAttestationChallenge', c === null ? 'null' : c.length + 'B');
      return this.setAttestationChallenge(c);
    };
    note('hooked KeyGenParameterSpec$Builder.setAttestationChallenge');
  } catch (_) {}
}

function install() {
  if (!policy.enabled(CLS)) return;
  hookExtensionRead();
  hookKeyStoreChain();
  hookChainValidation();
  hookAttestationRequest();
}

// decodeKeyDescription is exported for the unit test in tests/.
module.exports = { install, decodeKeyDescription };
