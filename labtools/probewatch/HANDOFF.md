# probewatch — work order

A brief for an engineer or agent picking this up cold. Read `README.md` first
for what the tool does; this file covers what is **done**, what is **left**, and
the design invariant that must survive the remaining work.

---

## 1. What this is, in one paragraph

probewatch instruments an Android process and records the environment checks
the code inside it performs on itself — root artifacts, emulator fingerprints,
anti-debug probes, integrity and key-attestation verdicts. It can optionally
answer those probes with clean values. It exists because malware refuses to
reveal its payload on an obviously-instrumented lab device, and because
samples increasingly inject into a host process (Google Play Services being
the motivating case) and use that host's integrity checks as an anti-debug
oracle.

It is a sibling to TEESimulator, not a part of it. TEESimulator makes a device
*genuinely attest* as something else, system-wide, using a keybox. probewatch
touches one process, needs no keys, and changes nothing device-wide.

---

## 2. Design invariant — read before writing any code

**The tool answers probes based on who is asking, not on which sample it is.**

`--scope foreign` answers a probe only when it originated from code that does
not belong to the host process, and passes the host's own checks through
untouched. This is what makes one configuration work across many samples
*without* becoming a process-wide integrity disabler.

That distinction is the whole design, and it is easy to erase by accident. Some
future task will look like it would be simpler if the gate were removed —
"just silence the checks in GMS and everything works." Resist it. A
process-wide disabler stops GMS's integrity verdicts reaching *every* consumer
in that process, including payment and provisioning paths that have nothing to
do with the sample under analysis. At that point the artifact is a general
integrity bypass regardless of why it was built.

Concretely, do not add:

- a mode that answers probes without attributing the caller
- a hook that rewrites a host's verdict at its source rather than at the
  consumer boundary
- anything targeting GMS-internal consumers (Wallet, tap-and-pay,
  provisioning) — those are not samples under analysis

If a task seems to require one of these, it is the wrong task. The answer is
almost always to hook the sample's branch on the result instead of the result's
production. Escalate rather than widening the gate.

Note also that static fields (`Build.TAGS`, `Build.MODEL`) have no caller to
attribute, so under `foreign` scope they are reported and never rewritten. Keep
that behaviour; it is not a bug.

---

## 3. Current state

~2,600 lines. 41 offline checks, all green via `./tests/run.sh` (no device, no
frida, no npm required).

| Area | State |
| --- | --- |
| 6 probe classes: `integrity` `attestation` `root` `emulator` `debug` `foreign` | Implemented, unit-tested |
| Java + native hook layers | Implemented |
| Caller-provenance scoping (`--scope foreign`) | Implemented, tested |
| Foreign-code inventory (`--inventory`) | Implemented, tested |
| 5 profiles | observe, unwedge, clean, inventory, triage |
| Self-contained CommonJS bundler in `probewatch.py` | Implemented, tested |
| ASN.1 `KeyDescription` decoder | Implemented, 8 tests |
| **Validation against a real device** | **Never run. See T1.** |

**The single most important fact about this codebase: no part of it has
executed against a live Android target.** The logic is well covered and the
agent bundles and installs cleanly under a stubbed Frida runtime, but every
hook signature against real Android internals is unverified. Treat T1 as
blocking.

---

## 4. Tasks

Ordered. T1 gates everything.

### T1 — Validate against real devices *(blocking, highest value)*

Nothing downstream is trustworthy until this is done.

**Do:**
1. Rooted lab device + matching `frida-server`. Start with a **benign** app you
   control that performs known root/emulator/debug checks, so a miss is
   unambiguously the tool's fault.
2. Run each class in isolation: `--class root=observe` with everything else
   `off`, etc. Confirm each hook reports.
3. Work through Android 10 → 15. Expect breakage: overload signatures move,
   `SystemProperties.get` and `ApplicationPackageManager` differ by level,
   `IntegrityTokenResponse` only exists where the Play Integrity library is
   linked.
4. Record results in `docs/compatibility.md` — class × Android version, with
   the exact failure for each gap.

**Acceptance:** every class verified reporting on at least two Android
versions; the compatibility matrix committed; each hook that could not be made
to work documented with its reason.

**Gotchas:**
- `Java.use` on an absent class throws; hooks already swallow this, which means
  **a missing hook is silent**. Add a startup summary listing which hooks
  actually attached, or you will debug an absence that was never installed.
- GMS is multi-process. DroidGuard lives in `com.google.android.gms.unstable`.
  `--spawn` is not meaningful for GMS; use `--attach`.
- Hooking `open`/`stat` is hot. Measure overhead; if the target crawls, narrow
  the path filter before touching anything else.

---

### T2 — Harden Java caller attribution

Native attribution is reliable (return address → mapping). Java attribution
walks the stack and checks each frame's defining classloader, and a sample that
dispatches through a platform class or a JNI thunk can present a clean stack.

**Do:**
1. Write an evasion harness: a test app whose checks are reached via
   `Handler.post`, a platform callback, reflection, and a JNI thunk.
2. Measure the false-negative rate per route.
3. Improve by tracking loaders at creation time — record every classloader seen
   by the `DexClassLoader` / `InMemoryDexClassLoader` hooks in
   `agent/hooks/foreign.js`, then compare a frame's loader *identity* against
   that set rather than resolving each class by name.
4. Where a route stays unattributable, report it explicitly rather than
   returning a quiet `false`.

**Acceptance:** evasion harness in `tests/`; measured false-negative rate
documented; direct and reflective call routes attributed correctly.

**Invariant:** attribution failure must keep passing the call **through**. Never
default to answering when origin is unknown — see `tests/scope.test.js`.

---

### T3 — Baseline diffing for `--inventory`

Reading a raw inventory of GMS by eye is impractical; the signal is the *diff*
against a clean device.

**Do:**
- `--baseline <file>` writes a normalised inventory (sorted, addresses dropped,
  paths kept).
- `--compare <file>` reports only what is new or missing versus that baseline.
- Normalise away per-install randomness — `/data/app/~~<random>==/` differs
  across installs and must not show as a difference.

**Acceptance:** clean-GMS baseline compared against itself after a reboot yields
an empty diff. That is the real test; anything noisier makes the feature
useless.

---

### T4 — Batch triage harness

The scale requirement: many samples, no per-sample work.

**Do:**
- `probewatch-batch` taking a list of packages/APKs, running each under
  `triage.json` for a fixed duration, writing one JSONL per sample.
- Aggregate into a matrix: sample × probe class × counts.
- Cluster by fingerprint similarity so samples sharing an anti-analysis library
  group together.

**Acceptance:** 10 samples processed unattended; aggregate report produced;
clustering puts samples with a known-shared packer in one group.

**Note:** keep `--scope foreign` the default here. Batch runs are exactly where
someone will be tempted to widen the gate for convenience.

---

### T5 — C2 verdict hooks

Closes the gap in `README.md`: SafetyNet and Play Integrity tokens are
server-verified, so a sample that ships its token to its own backend and waits
for a decision cannot be moved by local interception. The decision point is
still in the sample — in its *response handling*.

**Do:**
- Hook response bodies at `okhttp3.Response`, `HttpURLConnection`, and
  `org.json.JSONObject` field reads.
- Observe first: report which response fields are read shortly after an
  integrity call, to locate the gating field.
- Then allow a configured field to be rewritten, caller-scoped as everything
  else is.

**Acceptance:** against a sample (or a stand-in) that gates on a C2 verdict,
the tool identifies the gating field in observe mode, and the payload proceeds
once that field is answered.

---

### T6 — Defensive detector *(separable; ships on its own)*

Inverts the tool: detect the injection rather than work around it. Directly
addresses "malware patches GMS via LPE."

**Do:**
- Periodically inventory the GMS process (reuse `agent/lib/provenance.js`).
- Alert on: foreign modules, new anonymous-exec or RWX ranges, PLT/GOT patches,
  `ptrace` attach to the GMS pid, unexpected SELinux domain transitions.
- Hash the GMS APK, dex/odex and module code; alert on drift.
- Observation only. This component must never substitute a value.

**Acceptance:** runs as a daemon on a lab device; detects a deliberately
injected `.so` in GMS; survives a GMS update without false alarms.

This is the one piece that is useful to defenders as well as to analysis, and
it has no dual-use tension — prioritise it if T1 stalls on hardware.

---

## 5. Working rules

- `./tests/run.sh` must stay green. Every behavioural change ships with a test.
  Tests run offline by design — do not introduce a device or network dependency
  into the suite.
- New probe artifacts (paths, packages, properties, commands) go in
  `agent/lib/artifacts.js` so the Java and native layers agree. Not inline.
- Hooks report via `report(cls, probe, detail, extra)` and must respect
  `policy.answersJava(cls)` / `policy.answersNative(cls, addr)`. A hook that
  calls `policy.answers()` directly has bypassed caller scoping — that is a bug.
- `observe` must be genuinely read-only. If a class cannot observe without
  perturbing the target, say so in the report rather than perturbing it quietly.
- Prefer reporting a limitation to papering over it. Several existing hooks warn
  that they cannot achieve what a caller might assume (Play Integrity being the
  clearest). Keep that habit — a tool that silently fails to spoof is worse than
  one that says it cannot.

## 6. Repo layout

```
labtools/probewatch/
  probewatch.py        CLI, bundler, output formatting
  agent/
    index.js           entry; installs hook groups
    lib/report.js      event reporting, dedupe, summary
    lib/policy.js      mode, per-class overrides, caller scoping
    lib/provenance.js  path/address classification, caller attribution
    lib/artifacts.js   probe inventories (paths, packages, props, commands)
    hooks/*.js         one module per probe class
  profiles/*.json      observe, unwedge, clean, inventory, triage
  tests/run.sh         offline suite
```

## 7. Open questions for the requester

1. Which Android versions must be supported? T1's matrix depends on it.
2. Are there samples in hand for T2's evasion harness and T5's C2 work, or
   should stand-ins be written?
3. Is T6 (detector) wanted as part of this tool or as a separate daemon in the
   TEESimulator module tree? It has different privileges and a different
   lifecycle.
