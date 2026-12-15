#!/usr/bin/env bash
#
# verify-docs-consistency.sh — DOCS-01/DOCS-02/DOCS-03 guard.
#
# Asserts documentation facts that have drifted in the past: released version,
# example artifact names, test grouping, PIN handling and agent-guidance file names.
#
# Exit codes: 0 all assertions pass · 1 at least one failed
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

FAILED=0
pass() { echo "[PASS] $*"; }
fail() { echo "[FAIL] $*" >&2; FAILED=1; }

contains() { grep -qE -- "$2" "$1"; }

# --- README facts (DOCS-01) -------------------------------------------------
RELEASED_VERSION="$(sed -nE 's/^\*\*当前版本: ([0-9]+\.[0-9]+\.[0-9]+)\*\*.*/\1/p' README.md)"
if [[ -n "$RELEASED_VERSION" ]]; then
    pass "README declares a released version ($RELEASED_VERSION)"
    if grep -Fq -- "### $RELEASED_VERSION (" README.md &&
       grep -Fq -- "<version>$RELEASED_VERSION</version>" README.md; then
        pass "README changelog and Maven dependency match $RELEASED_VERSION"
    else
        fail "README changelog or Maven dependency does not match $RELEASED_VERSION"
    fi
else
    fail "README does not declare a released version"
fi

if grep -q 'liuzx-sdf-jce-1\.1\.3' README.md; then
    fail "README still references the outdated liuzx-sdf-jce-1.1.3 artifact"
else
    pass "README examples no longer hardcode 1.1.3 artifact names"
fi

if contains README.md '\-Phardware-tests'; then
    pass "README documents -Phardware-tests"
else
    fail "README does not document -Phardware-tests"
fi

if contains README.md 'LIUZX_SMOKE_PIN'; then
    pass "README documents LIUZX_SMOKE_PIN"
else
    fail "README does not document LIUZX_SMOKE_PIN"
fi

# --- agent guidance (DOCS-02 / DOCS-03) -------------------------------------
if [[ -f CODEBUDDY.md ]]; then
    pass "CODEBUDDY.md agent guidance exists"
else
    fail "expected CODEBUDDY.md to exist"
fi

if [[ -f CODEBUDDY.md ]] && grep -qE '固定为 *`?"liuzx"' CODEBUDDY.md; then
    fail "CODEBUDDY.md still asserts the provider name is fixed to \"liuzx\""
else
    pass "CODEBUDDY.md does not pin the provider name to \"liuzx\""
fi

if [[ -f CLAUDE.md ]] && grep -qE '固定为 *`?"liuzx"' CLAUDE.md; then
    fail "CLAUDE.md still asserts the provider name is fixed to \"liuzx\""
else
    pass "CLAUDE.md does not pin the provider name to \"liuzx\""
fi

if [[ -f .feisuan/rules/project_rule.md ]] && grep -q '1\.8' .feisuan/rules/project_rule.md; then
    pass ".feisuan rule mentions the Java 1.8 source level"
else
    fail ".feisuan rule does not mention the Java 1.8 source level"
fi

if [[ "${FAILED}" -eq 0 ]]; then
    echo "[verify-docs-consistency] RESULT: PASS"
else
    echo "[verify-docs-consistency] RESULT: FAIL" >&2
fi
exit "${FAILED}"
