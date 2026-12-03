/*
 * Emulator and virtualisation fingerprinting.
 *
 * Relevant even on physical modded devices, because the same code paths read
 * Build fields and system properties that a modded device also answers oddly
 * (ro.debuggable=1, ro.secure=0, test-keys). Observation here usually explains
 * a refusal that looks like an attestation failure but is not one.
 */

'use strict';

const { report, note } = require('../lib/report');
const policy = require('../lib/policy');
const art = require('../lib/artifacts');

const CLS = 'emulator';

/* Values a physical retail device would report, used only in spoof mode and
 * only for fields the sample actually reads. Override via profile identity. */
const CLEAN_IDENTITY = {
  BRAND: 'google',
  MANUFACTURER: 'Google',
  MODEL: 'Pixel 8',
  DEVICE: 'shiba',
  PRODUCT: 'shiba',
  HARDWARE: 'shiba',
  BOARD: 'shiba',
  FINGERPRINT: 'google/shiba/shiba:14/AP2A.240905.003/12231197:user/release-keys',
  TAGS: 'release-keys',
  TYPE: 'user',
  HOST: 'abfarm-release',
};

const CLEAN_PROPS = {
  'ro.kernel.qemu': '0',
  'ro.boot.qemu': '0',
  'ro.secure': '1',
  'ro.debuggable': '0',
  'ro.build.tags': 'release-keys',
  'ro.build.type': 'user',
  'ro.hardware': 'shiba',
};

function hookBuildFields() {
  // Static fields have no caller to attribute; see hookBuildTags in root.js.
  const spoof = policy.answers(CLS) && policy.scopeName() === 'any';
  let Build;
  try { Build = Java.use('android.os.Build'); } catch (_) { return; }

  Object.keys(CLEAN_IDENTITY).forEach((field) => {
    let current;
    try { current = Build[field].value; } catch (_) { return; }

    const hit = art.emulatorHit(current);
    if (!hit && field !== 'TAGS') return;

    if (!spoof) {
      if (hit) report(CLS, 'Build.' + field, hit, { original: current });
      return;
    }

    const replacement = policy.identityFor(field, CLEAN_IDENTITY[field]);
    try {
      Build[field].value = replacement;
      report(CLS, 'Build.' + field, hit || 'normalised', {
        answered: true, original: current, replaced: replacement,
      });
    } catch (_) {}
  });
  note('inspected android.os.Build identity fields');
}

function hookSystemProperties() {
  try {
    const SP = Java.use('android.os.SystemProperties');
    SP.get.overload('java.lang.String').implementation = function (key) {
      const original = this.get(key);
      return decide.call(this, key, original, () => this.get(key));
    };
    SP.get.overload('java.lang.String', 'java.lang.String').implementation = function (key, def) {
      const original = this.get(key, def);
      return decide.call(this, key, original, () => this.get(key, def));
    };

    function decide(key, original) {
      const spoof = policy.answersJava(CLS);
      const watched = art.EMULATOR_PROPS.indexOf(key) !== -1;
      const hit = art.emulatorHit(original);
      if (!watched && !hit) return original;

      if (!spoof) {
        report(CLS, 'SystemProperties.get', String(key), { original });
        return original;
      }
      if (!Object.prototype.hasOwnProperty.call(CLEAN_PROPS, key)) {
        report(CLS, 'SystemProperties.get', String(key), { original });
        return original;
      }
      const replacement = policy.identityFor(key, CLEAN_PROPS[key]);
      report(CLS, 'SystemProperties.get', String(key), {
        answered: true, original, replaced: replacement,
      });
      return replacement;
    }
    note('hooked SystemProperties.get');
  } catch (_) {}
}

function hookTelephony() {
  try {
    const TM = Java.use('android.telephony.TelephonyManager');
    [
      'getDeviceId', 'getImei', 'getMeid', 'getSubscriberId', 'getLine1Number',
      'getSimSerialNumber', 'getNetworkOperatorName', 'getSimOperatorName',
    ].forEach((m) => {
      try {
        TM[m].overloads.forEach((o) => {
          o.implementation = function () {
            const original = o.apply(this, arguments);
            report(CLS, 'TelephonyManager.' + m, 'read', { original });
            return original;
          };
        });
      } catch (_) {}
    });
    note('hooked TelephonyManager identity reads');
  } catch (_) {}
}

function hookSensors() {
  // A bare sensor list is a strong emulator signal; samples count them.
  try {
    const SM = Java.use('android.hardware.SensorManager');
    SM.getSensorList.implementation = function (type) {
      const list = this.getSensorList(type);
      report(CLS, 'SensorManager.getSensorList', 'type=' + type, {
        original: 'len=' + list.size(),
      });
      return list;
    };
    note('hooked SensorManager.getSensorList');
  } catch (_) {}
}

function install() {
  if (!policy.enabled(CLS)) return;
  hookBuildFields();
  hookSystemProperties();
  hookTelephony();
  hookSensors();
}

module.exports = { install };
