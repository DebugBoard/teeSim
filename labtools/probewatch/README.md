# probewatch

Observe — and optionally answer — the environment checks an Android app performs
on *itself*.

Built for malware analysis on modded lab devices. Where TEESimulator makes the
device *genuinely attest* as something else, probewatch works at the other end
of the pipe: it intercepts the channels through which a sample learns the
results of its own checks. No keybox, no keystore involvement, nothing
device-wide — it is scoped to one process, the sample under analysis.

## Why observation is the default

`--spoof` is opt-in, per class, because falsifying a verdict changes the
sample's control flow. A sample that silently takes a decoy path when it thinks
it is being watched will take that decoy path *better* if you lie to it clumsily.
Knowing a sample's detection arsenal is usually worth more than getting past it,
so the default run changes nothing and just records.

Typical workflow: one `observe` run to learn what the sample probes, then a
targeted run that answers only the classes that actually gated the payload.

## What it cannot do

**Play Integrity and SafetyNet verdicts are server-verified.** The client
receives a token it cannot forge — SafetyNet's JWS is signed by Google, and a
Play Integrity token is decrypted server-side. Interception only changes the
behaviour of a sample that evaluates the verdict **locally without checking the
signature**. That covers a lot of malware, which must gate its payload before it
trusts any network, but it is not universal.

If the sample ships the token to its own backend and waits for a decision,
nothing done in-process will change the answer. The call is still logged, and
*that log is the finding*: it tells you the sample outsources its environment
check and needs network emulation instead. probewatch prints a warning when it
sees this case rather than pretending it succeeded.

Likewise, a sample that validates an attestation chain against a pinned Google
root will reject anything probewatch hands it. The rejection is recorded, which
localises the check precisely.

## Install

```sh
pip install frida-tools          # host side
# frida-server running on the device, matching your frida version
```

No `npm`, no `frida-compile`: `probewatch.py` bundles `agent/` itself.

## Use

```sh
# Learn what the sample checks. Changes nothing.
./probewatch.py -p com.sample.apk --spawn

# Same, but keep a machine-readable record.
./probewatch.py -p com.sample.apk --spawn --out run1.jsonl

# Hide only the instrumentation, so the sample keeps running but every
# environment verdict it acts on is still its own.
./probewatch.py -p com.sample.apk --spawn --profile unwedge.json

# Answer specific classes after you know which ones matter.
./probewatch.py -p com.sample.apk --spawn --class root=spoof --class debug=spoof

# Everything clean. Blunt; use once you know what you are hiding.
./probewatch.py -p com.sample.apk --spawn --profile clean.json
```

`--spawn` starts the app suspended and hooks before any of its code runs, which
matters because environment checks are often in `attachBaseContext`. `--attach`
joins a running process and will miss those.

Useful flags: `-D <adb-serial>` to pick a device, `-H host:port` for a remote
frida-server, `--duration N` to detach automatically, `--no-stacks` to cut
overhead on a chatty sample.

## Probe classes

| Class | What it covers | Spoofable in-process |
| --- | --- | --- |
| `integrity` | SafetyNet `getJwsResult`, Play Integrity token reads | Only if verified locally — see above |
| `attestation` | `getExtensionValue` on the key-attestation OID, chain retrieval, `CertPathValidator` | Partly: security level is reported, validation errors can be suppressed |
| `root` | su/magisk/busybox artifacts via `java.io.File` and libc (`access`, `stat`, `open`, `fopen`), `Runtime.exec`, root-manager package queries, `Build.TAGS`, RootBeer | Yes |
| `emulator` | `Build` identity fields, `SystemProperties`/`__system_property_get`, telephony identifiers, sensor enumeration | Yes |
| `debug` | `Debug.isDebuggerConnected`, `PTRACE_TRACEME`, `/proc/self/status` TracerPid, `/proc/self/maps` instrumentation mappings | Yes |
| `foreign` | Code provenance: modules, anonymous-executable and RWX ranges, `dlopen`, runtime dex loaders | Never — observation only |

Each class takes `observe` (default), `spoof`, or `off` via `--class NAME=MODE`
or a profile, and `--scope` decides which callers a `spoof` applies to. Both a Java and a native layer are hooked for the `root` and
`emulator` classes: a packed sample doing its checks in a `.so` never touches
the Java APIs.

## Triage without a disabler per sample

The problem with a blunt interceptor is not that it is generic, it is that it
answers *everyone*. Silencing a host's checks process-wide defangs them for the
host's own code too, which is how a lab instrument turns into an integrity
bypass.

Those two properties come apart. Gate on **who is asking** rather than on which
sample it is:

```sh
./probewatch.py -p <host.process> --attach --profile triage.json
```

`--scope foreign` (what `triage.json` selects) answers a probe only when it
originated from code that does not belong to the host process, and passes the
host's own checks straight through. Injected code is structurally
distinguishable from its host whatever the sample is, so one configuration
covers many samples with no per-sample work — and the host keeps working.

Every probe is still reported whichever way it is decided, with an `origin`
field, so a pass-through is visible in the output rather than silently dropped.

Two limits worth knowing:

- **Native attribution is reliable; Java attribution is best-effort.** Native
  origin comes from the return address, which lands in a known mapping. Java
  origin is inferred from the stack and the defining classloader, and a sample
  that dispatches through a platform class or a JNI thunk can present a clean
  stack. Read a `false` as "not proven foreign", not "proven host".
- **Static fields cannot be scoped.** `Build.TAGS` and friends are fields, not
  calls, so there is no caller to attribute. Under `--scope foreign` they are
  reported but never rewritten, since changing one would affect every consumer
  in the process.

When attribution fails outright, the probe passes through unanswered. The
default is to leave a call alone rather than answer it blind.

## Locating injected code

When a payload has been injected into a process it does not own, the first
problem is not hooking it but finding it: you cannot instrument the injected
module's anti-debug branch until you know which of several hundred mappings is
actually it.

```sh
./probewatch.py -p <host.process> --attach --inventory
```

`--inventory` silences every other class and classifies the target's code by
provenance — `platform` (`/system`, `/apex`, `/vendor`), `own` (the target's
own APK, splits and native lib dir), and `foreign` (everything else). It also
reports anonymous executable and RWX ranges, which have no legitimate reason to
exist in a release process and are the usual shape of code that never touched a
file, plus `dlopen` and runtime dex loads that arrive after attach.

This class never substitutes a value. It answers "what is in here that should
not be", which is the prerequisite for hooking the payload rather than its host.

## Output

Live events, then a deduplicated fingerprint at exit. Repeated probes collapse
into a count, so a polling loop produces one row rather than flooding the log.

```
[root       ] File.exists /system/bin/su  was=true  now=false  ANSWERED
[attestation] X509.getExtensionValue[key-attestation] securityLevel=Software
[integrity  ] SafetyNet.getJwsResult read  was=eyJhbGciOi…(1184)
  ! Play Integrity token read: cannot be forged client-side (server-decrypted).

========================================================================
probe fingerprint
========================================================================

root  (12 distinct)
       847x  access /system/bin/su
        23x  File.exists /data/adb/magisk
```

`--out` appends one JSON object per line, including the capture stack for each
first sighting — that is what tells you *where* in the sample the check lives.

## Profiles

- `observe.json` — record only.
- `unwedge.json` — spoof `debug` alone, so the sample does not kill itself over
  Frida while its environment verdicts stay authentic. Usually the right second run.
- `clean.json` — spoof everything, with a Pixel 8 identity.
- `inventory.json` — code provenance only; what `--inventory` selects.
- `triage.json` — spoof, but `--scope foreign`: answers injected code only.
  The generic option for a host process such as GMS.

Profile `identity` entries override individual `Build` fields and system
properties, so you can match a lab device to a specific target fingerprint.

## Tests

```sh
./tests/run.sh
```

Runs offline — no device, no frida, no npm. Covers the ASN.1 `KeyDescription`
decoder, the artifact matchers, the provenance classifier, caller scoping, and
an integration check that builds every profile's bundle and installs each hook
group under a stubbed Frida runtime.

## Adding a probe

Most additions are one line in `agent/lib/artifacts.js` — the path, package,
property and command inventories live there so the Java and native hooks agree
on what counts as a hit. New API hooks go in the matching `agent/hooks/*.js`,
report through `report(cls, probe, detail, extra)`, and must respect
`policy.answers(cls)` so `observe` stays truly read-only.

## Scope

This is a lab instrument for samples you are analysing. That holds even when
the sample is resident in a process it does not own: the target is the injected
code, which `--inventory` exists to find, not the host's own integrity
pipeline.

Pointing it at an app whose integrity checks are protecting someone else — a
payment or banking app, DRM — is not what it is for, and the server-side
verification described above means it would not work there anyway.
