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
if contains README.md '当前版本: 1\.1\.5'; then
    pass "README current version is 1.1.5"
else
    fail "README does not declare 当前版本: 1.1.5"
fi

if contains README.md '### 1\.1\.5'; then
    pass "README has a 1.1.5 changelog section"
else
    fail "README is missing the 1.1.5 changelog section"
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
if [[ -f CODEBUDDY.md && ! -f AGENTS.md ]]; then
    pass "agent guidance is CODEBUDDY.md (no conflicting AGENTS.md)"
else
    fail "expected CODEBUDDY.md to exist and AGENTS.md to be absent"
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
