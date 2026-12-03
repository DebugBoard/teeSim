/*
 * Builds the agent exactly as probewatch.py does, then loads it under a
 * stubbed Frida runtime. Catches the failure mode that unit tests cannot:
 * a module that does not resolve, or a hook group that throws on install.
 */
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');

const ROOT = path.join(__dirname, '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-test-'));

function buildBundle(profile) {
  // probewatch.py imports frida lazily, so it can be exec'd here as-is.
  const py = `
import json, types, sys
path = ${JSON.stringify(path.join(ROOT, 'probewatch.py'))}
m = types.ModuleType('pw'); m.__dict__['__file__'] = path
exec(compile(open(path).read(), 'pw', 'exec'), m.__dict__)
cfg = m.load_profile(${JSON.stringify(profile)})
cfg.setdefault('mode','observe'); cfg.setdefault('classes',{}); cfg.setdefault('identity',{})
cfg['stacks']=True; cfg['stackDepth']=12
sys.stdout.write(m.bundle(cfg))
`;
  return execFileSync('python3', ['-c', py], { maxBuffer: 32 * 1024 * 1024 }).toString();
}

function runUnderStub(bundleSrc, label) {
  const bundlePath = path.join(tmp, 'bundle.js');
  fs.writeFileSync(bundlePath, bundleSrc);
  const harness = fs.readFileSync(path.join(__dirname, '_harness_body.js'), 'utf8')
    .replace("require('./bundle.js')", `require(${JSON.stringify(bundlePath)})`);
  const harnessPath = path.join(tmp, 'harness.js');
  fs.writeFileSync(harnessPath, harness);
  const out = execFileSync('node', [harnessPath]).toString();
  console.log('  --- ' + label + ' ---');
  out.trim().split('\n').forEach((l) => console.log('  ' + l));
  return out;
}

let fail = 0;
['observe.json', 'clean.json', 'unwedge.json', 'inventory.json', 'triage.json'].forEach((profile) => {
  try {
    const src = buildBundle(profile);
    assert.ok(!src.includes('__PROBEWATCH_CONFIG__'), 'config not inlined');
    assert.ok(src.includes("require('index')"), 'entry point missing');
    const out = runUnderStub(src, profile);
    assert.ok(/module-resolution errors: 0/.test(out), 'module resolution failed');
    assert.ok(/warns\s+: 0/.test(out), 'install produced warnings');
    assert.ok(/probewatch online/.test(out), 'agent did not come online');
    console.log('  ok   ' + profile + '\n');
  } catch (e) {
    console.log('  FAIL ' + profile + ': ' + e.message + '\n');
    fail++;
  }
});

fs.rmSync(tmp, { recursive: true, force: true });
console.log(fail ? fail + ' profile(s) failed' : 'all profiles built and installed cleanly');
process.exit(fail ? 1 : 0);
