#!/usr/bin/env bash
# Runs the local MVP demo against examples/healthcare. Requires cvc5 1.3.1.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -z "${CVC5:-}" ]; then
  if command -v cvc5 >/dev/null 2>&1; then CVC5="$(command -v cvc5)"; else
    echo "set CVC5 to a cvc5 1.3.1 binary or add cvc5 to PATH" >&2
    exit 2
  fi
fi
export CVC5
cargo build --release
set +e
./target/release/never-allow check --config examples/healthcare/never-allow.yml
code=$?
set -e
if [ "$code" -ne 1 ]; then
  echo "expected exit 1 for the failing example, got $code" >&2
  exit 1
fi
# A doctor-only policy should pass the nurse rule but still fail ward-escape.
cp examples/healthcare/policies.cedar /tmp/policies.cedar.bak
trap 'cp /tmp/policies.cedar.bak examples/healthcare/policies.cedar; rm -f /tmp/policies.cedar.bak' EXIT
cat > examples/healthcare/policies.cedar <<'CEDAR'
permit(
  principal == Role::"doctor",
  action == Action::"read",
  resource is Patient
);
CEDAR
set +e
./target/release/never-allow check --config examples/healthcare/never-allow.yml
code=$?
set -e
if [ "$code" -ne 1 ]; then
  echo "expected exit 1 for the restricted-ward failure, got $code" >&2
  exit 1
fi
echo "smoke ok"
