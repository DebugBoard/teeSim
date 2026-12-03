// Stubs just enough of the Frida runtime to prove the bundle's module wiring
// resolves and every hook group installs without throwing out of its guard.
const events = [];
global.send = (o) => events.push(o);
global.ptr = (v) => ({ v, isNull: () => Number(v) === 0, toInt32: () => Number(v) });
global.rpc = {};

function permissive(name) {
  const target = function () { return permissive(name + '()'); };
  return new Proxy(target, {
    get(_t, prop) {
      if (prop === 'overloads') return [];
      if (prop === 'value') return 'generic_sdk_goldfish';
      if (prop === 'className') return 'boolean';
      if (prop === 'returnType') return { className: 'boolean' };
      if (prop === Symbol.toPrimitive || prop === 'toString') return () => name;
      return permissive(name + '.' + String(prop));
    },
    set() { return true; },
    apply() { return permissive(name + '()'); },
  });
}

let useCalls = 0;
global.Java = {
  available: true,
  perform: (cb) => cb(),
  use: (n) => { useCalls++; return permissive(n); },
  array: (_t, a) => a,
  cast: (o) => o,
};

const hookedNative = [];
global.Module = {
  findExportByName: (_m, name) => {
    hookedNative.push(name);
    return ptr(0x1000);
  },
};
global.Interceptor = { attach: () => {} };
global.NativeFunction = function () { return () => ptr(0); };
global.Memory = { alloc: () => ptr(0x2000), allocUtf8String: () => ptr(0x2000) };
global.Thread = { backtrace: () => [] };
global.Backtracer = { ACCURATE: 1 };
global.DebugSymbol = { fromAddress: (a) => String(a) };
global.Process = {
  enumerateModules: () => ([
    { path: '/system/lib64/libc.so', name: 'libc.so', base: ptr(0x1000), size: 4096 },
    { path: '/data/local/tmp/injected.so', name: 'injected.so', base: ptr(0x9000), size: 8192 },
  ]),
  enumerateRanges: (prot) => (prot === 'rwx'
    ? [{ base: ptr(0xdead0000), size: 4096, protection: 'rwx', file: null }]
    : [{ base: ptr(0xbeef0000), size: 8192, protection: 'r-x', file: null }]),
};
global.File = function () { throw new Error('no fs in harness'); };

try {
  require('./bundle.js');
} catch (e) {
  console.log('FATAL:', e.message);
  console.log(e.stack.split('\n').slice(0, 5).join('\n'));
  process.exit(1);
}

const notes = events.filter((e) => e.type === 'note');
const warns = events.filter((e) => e.type === 'warn');
const probes = events.filter((e) => e.type === 'probe');

console.log('Java.use calls      :', useCalls);
console.log('native syms resolved:', [...new Set(hookedNative)].join(', '));
console.log('notes               :', notes.length);
console.log('warns               :', warns.length);
console.log('probes              :', probes.length);
console.log('');
const modErr = warns.filter((w) => /not bundled/.test(w.msg));
console.log('module-resolution errors:', modErr.length);
warns.forEach((w) => console.log('  warn:', w.msg));
console.log('');
console.log('first notes:');
notes.slice(0, 6).forEach((n) => console.log('  .', n.msg, n.data ? JSON.stringify(n.data) : ''));
