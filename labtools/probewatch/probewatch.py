#!/usr/bin/env python3
"""
probewatch -- observe and optionally answer the environment checks an Android
app performs on itself.

Built for malware analysis on modded lab devices. The default mode changes
nothing in the target: it records every anti-analysis probe the sample makes
and prints the resulting fingerprint. Falsifying verdicts is opt-in, per class,
because it alters control flow and can hide the behaviour you wanted to see.

Usage:
    ./probewatch.py -p com.sample.apk --spawn
    ./probewatch.py -p com.sample.apk --spawn --profile profiles/clean.json
    ./probewatch.py -p com.sample.apk --attach --class root=spoof --class debug=spoof
    ./probewatch.py -p com.sample.apk --spawn --out run1.jsonl
"""

import argparse
import json
import os
import re
import sys
import time
from collections import OrderedDict

# Imported lazily so --help and profile validation work on a host without it.
frida = None


def _need_frida():
    global frida
    if frida is None:
        try:
            import frida as _f
        except ImportError:
            sys.exit("frida is required to attach: pip install frida-tools")
        frida = _f
    return frida

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.join(HERE, "agent")

CLASSES = ("integrity", "attestation", "root", "emulator", "debug", "foreign")

# ---------------------------------------------------------------- bundling

REQUIRE_RE = re.compile(r"""require\(\s*['"]([^'"]+)['"]\s*\)""")


def _canonical(path):
    """Module id relative to the agent directory, without extension."""
    rel = os.path.relpath(path, AGENT_DIR).replace(os.sep, "/")
    return rel[:-3] if rel.endswith(".js") else rel


def _resolve(spec, from_id):
    """Resolve a require() spec against the requiring module's directory."""
    if not spec.startswith("."):
        return spec
    base = os.path.dirname(from_id)
    joined = os.path.normpath(os.path.join(base, spec)).replace(os.sep, "/")
    return joined.lstrip("./") if joined.startswith("./") else joined


def bundle(config):
    """
    Inline the agent's CommonJS modules into one script.

    Frida accepts a single source string, and shipping our own three-line
    module registry avoids making every analyst install a node toolchain just
    to edit a hook.
    """
    sources = OrderedDict()
    for root, _dirs, files in os.walk(AGENT_DIR):
        for name in sorted(files):
            if not name.endswith(".js"):
                continue
            full = os.path.join(root, name)
            mid = _canonical(full)
            with open(full, "r", encoding="utf-8") as fh:
                sources[mid] = fh.read()

    if "index" not in sources:
        sys.exit("agent/index.js not found under %s" % AGENT_DIR)

    parts = [
        "(function(){",
        "var __defs={},__cache={};",
        "function require(id){",
        "  if(__cache[id])return __cache[id].exports;",
        "  var d=__defs[id];",
        "  if(!d)throw new Error('module not bundled: '+id);",
        "  var m={exports:{}};__cache[id]=m;",
        "  d(m,m.exports,function(s){return require(__res(id,s));});",
        "  return m.exports;",
        "}",
        # Mirrors _resolve() on the Python side for runtime require calls.
        "function __res(from,spec){",
        "  if(spec.charAt(0)!=='.')return spec;",
        "  var base=from.indexOf('/')===-1?'':from.slice(0,from.lastIndexOf('/'));",
        "  var segs=(base?base.split('/'):[]).concat(spec.split('/'));",
        "  var out=[];",
        "  for(var i=0;i<segs.length;i++){",
        "    var s=segs[i];",
        "    if(s==='.'||s==='')continue;",
        "    if(s==='..')out.pop();else out.push(s);",
        "  }",
        "  return out.join('/');",
        "}",
    ]

    for mid, src in sources.items():
        if mid == "index":
            src = src.replace("__PROBEWATCH_CONFIG__", json.dumps(config))
        parts.append("__defs[%s]=function(module,exports,require){" % json.dumps(mid))
        parts.append(src)
        parts.append("};")

    parts.append("require('index');")
    parts.append("})();")
    return "\n".join(parts)


# ---------------------------------------------------------------- output

CLASS_COLOR = {
    "foreign": "\033[92m",
    "integrity": "\033[95m",
    "attestation": "\033[96m",
    "root": "\033[93m",
    "emulator": "\033[94m",
    "debug": "\033[91m",
}
RESET = "\033[0m"
DIM = "\033[2m"
BOLD = "\033[1m"


class Sink:
    def __init__(self, path, color, show_stacks):
        self.fh = open(path, "a", encoding="utf-8") if path else None
        self.color = color
        self.show_stacks = show_stacks
        self.counts = {}
        self.answered = 0
        self.rows = []

    def _c(self, s, code):
        return "%s%s%s" % (code, s, RESET) if self.color else s

    def probe(self, ev):
        cls = ev.get("cls", "?")
        self.counts[cls] = self.counts.get(cls, 0) + 1
        if ev.get("answered"):
            self.answered += 1

        if self.fh:
            self.fh.write(json.dumps(ev) + "\n")
            self.fh.flush()

        if ev.get("repeat"):
            print("%s %s %s" % (
                self._c("[%-11s]" % cls, CLASS_COLOR.get(cls, "")),
                ev.get("probe", ""),
                self._c("x%d" % ev.get("count", 0), DIM),
            ))
            return

        mark = self._c("ANSWERED", BOLD) if ev.get("answered") else ""
        detail = ev.get("detail")
        line = "%s %s" % (
            self._c("[%-11s]" % cls, CLASS_COLOR.get(cls, "")),
            self._c(ev.get("probe", ""), BOLD),
        )
        if detail:
            line += " %s" % detail
        if ev.get("original") is not None:
            line += self._c("  was=%s" % ev["original"], DIM)
        if ev.get("replaced") is not None:
            line += self._c("  now=%s" % ev["replaced"], DIM)
        if ev.get("origin"):
            line += self._c("  from=%s" % ev["origin"], DIM)
        if mark:
            line += "  " + mark
        print(line)

        if self.show_stacks and ev.get("stack"):
            for frame in ev["stack"][:6]:
                print(self._c("                  %s" % frame, DIM))

    def note(self, ev):
        extra = ""
        if ev.get("data"):
            extra = " %s" % json.dumps(ev["data"])
        print(self._c("  . %s%s" % (ev.get("msg", ""), extra), DIM))

    def warn(self, ev):
        print(self._c("  ! %s" % ev.get("msg", ""), "\033[91m"))

    def summary(self, ev):
        self.rows = ev.get("rows", [])

    def final(self):
        print()
        print(self._c("=" * 72, DIM))
        print(self._c("probe fingerprint", BOLD))
        print(self._c("=" * 72, DIM))

        if not self.rows:
            print("  no probes recorded")
        else:
            by_class = {}
            for r in self.rows:
                by_class.setdefault(r["cls"], []).append(r)
            for cls in CLASSES:
                rows = by_class.get(cls)
                if not rows:
                    continue
                rows.sort(key=lambda r: -r["count"])
                print()
                print(self._c("%s  (%d distinct)" % (cls, len(rows)),
                              CLASS_COLOR.get(cls, "") + BOLD))
                for r in rows[:40]:
                    detail = (" " + r["detail"]) if r["detail"] else ""
                    print("    %6dx  %s%s" % (r["count"], r["probe"], detail))

        print()
        total = sum(self.counts.values())
        print("  %d probe events, %d answers substituted" % (total, self.answered))
        if self.fh:
            print("  events written to %s" % self.fh.name)
        if self.fh:
            self.fh.close()


# ---------------------------------------------------------------- config

def load_profile(path):
    if not path:
        return {}
    if not os.path.isabs(path) and not os.path.exists(path):
        cand = os.path.join(HERE, "profiles", path)
        if os.path.exists(cand):
            path = cand
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def build_config(args):
    cfg = load_profile(args.profile)
    cfg.setdefault("mode", "observe")
    cfg.setdefault("classes", {})
    cfg.setdefault("identity", {})

    if args.spoof:
        cfg["mode"] = "spoof"
    if args.scope:
        cfg["scope"] = args.scope
    cfg.setdefault("scope", "any")
    for item in args.cls or []:
        if "=" not in item:
            sys.exit("--class expects NAME=observe|spoof|off, got %r" % item)
        name, value = item.split("=", 1)
        if name not in CLASSES:
            sys.exit("unknown class %r (choose from %s)" % (name, ", ".join(CLASSES)))
        if value not in ("observe", "spoof", "off"):
            sys.exit("class %s: expected observe|spoof|off, got %r" % (name, value))
        cfg["classes"][name] = value

    if args.inventory:
        # Observation of provenance only: silence the probe classes so the
        # output is just the code inventory.
        for name in CLASSES:
            cfg["classes"][name] = "off"
        cfg["classes"]["foreign"] = "observe"
        cfg["mode"] = "observe"

    cfg["stacks"] = not args.no_stacks
    cfg["stackDepth"] = args.stack_depth
    return cfg


# ---------------------------------------------------------------- main

def pick_device(args):
    _need_frida()
    if args.device:
        return frida.get_device(args.device, timeout=10)
    if args.host:
        return frida.get_device_manager().add_remote_device(args.host)
    return frida.get_usb_device(timeout=10)


def main():
    ap = argparse.ArgumentParser(
        prog="probewatch",
        description="Observe (and optionally answer) an Android app's self-checks.",
    )
    ap.add_argument("-p", "--package", required=True, help="target package name")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--spawn", action="store_true",
                      help="start the app suspended so early checks are caught")
    mode.add_argument("--attach", action="store_true",
                      help="attach to the already-running app")
    ap.add_argument("-D", "--device", help="frida device id (adb serial)")
    ap.add_argument("-H", "--host", help="remote frida-server host:port")
    ap.add_argument("--profile", help="profile JSON (name under profiles/ or a path)")
    ap.add_argument("--spoof", action="store_true",
                    help="answer every class with a clean verdict (default: observe only)")
    ap.add_argument("--class", dest="cls", action="append", metavar="NAME=MODE",
                    help="per-class override, e.g. root=spoof or integrity=off")
    ap.add_argument("--out", help="append JSONL events to this file")
    ap.add_argument("--no-stacks", action="store_true", help="skip stack capture (faster)")
    ap.add_argument("--stack-depth", type=int, default=12, help="frames to keep (default 12)")
    ap.add_argument("--scope", choices=("any", "foreign"), default=None,
                    help="which callers get answered. 'any' (default) answers every "
                         "caller; 'foreign' answers only probes originating from code "
                         "that does not belong to the host process, leaving the host's "
                         "own checks working. Use 'foreign' on a host like GMS.")
    ap.add_argument("--inventory", action="store_true",
                    help="locate foreign code in the target only; disables every "
                         "other class. Use on a process hosting injected code.")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--duration", type=int, metavar="SECONDS",
                    help="detach automatically after this long")
    args = ap.parse_args()

    cfg = build_config(args)
    source = bundle(cfg)

    color = not args.no_color and sys.stdout.isatty()
    sink = Sink(args.out, color, not args.no_stacks)

    device = pick_device(args)

    pid = None
    if args.spawn:
        pid = device.spawn([args.package])
        session = device.attach(pid)
    else:
        session = device.attach(args.package)

    script = session.create_script(source)

    def on_message(message, _data):
        if message.get("type") == "error":
            sink.warn("agent error: %s" % message.get("description", message))
            return
        payload = message.get("payload") or {}
        kind = payload.get("type")
        if kind == "probe":
            sink.probe(payload)
        elif kind == "note":
            sink.note(payload)
        elif kind == "warn":
            sink.warn(payload)
        elif kind == "summary":
            sink.summary(payload)

    script.on("message", on_message)
    script.load()

    print("probewatch: %s mode=%s scope=%s classes=%s" % (
        args.package, cfg["mode"], cfg.get("scope", "any"),
        json.dumps(cfg["classes"]) if cfg["classes"] else "default"))
    if cfg["mode"] == "spoof" and cfg.get("scope") == "any":
        print("probewatch: scope=any answers every caller in the process, "
              "including the host's own code. Use --scope foreign to answer "
              "only injected code.")

    if pid is not None:
        device.resume(pid)
        print("probewatch: resumed pid %d" % pid)
    print("probewatch: Ctrl-C to stop\n")

    deadline = time.time() + args.duration if args.duration else None
    try:
        while True:
            if deadline and time.time() > deadline:
                print("\nprobewatch: duration reached")
                break
            time.sleep(0.4)
    except KeyboardInterrupt:
        print("\nprobewatch: stopping")

    # Pull the deduplicated table before the script goes away.
    try:
        script.exports_sync.summary()
        time.sleep(0.4)
    except Exception as exc:
        sink.warn("could not collect summary: %s" % exc)

    try:
        session.detach()
    except Exception:
        pass

    sink.final()


if __name__ == "__main__":
    main()
