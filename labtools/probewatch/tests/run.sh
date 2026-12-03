#!/usr/bin/env sh
# Offline test suite: no device, no frida, no npm. Validates the pure logic
# and proves the agent bundle loads and installs under a stubbed runtime.
set -e
cd "$(dirname "$0")/.."

echo "== unit: DER decoder =="
node tests/der.test.js
echo
echo "== unit: artifact matchers =="
node tests/artifacts.test.js
echo
echo "== unit: provenance classifier =="
node tests/foreign.test.js
echo
echo "== unit: caller scoping =="
node tests/scope.test.js
echo
echo "== integration: bundle + install under stubbed Frida =="
node tests/bundle.test.js
