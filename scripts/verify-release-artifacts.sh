#!/usr/bin/env bash
#
# verify-release-artifacts.sh <version> — BUILD-04 release gate.
#
# Checks that a released version produced the complete, signed artifact set:
#   - main jar, -sources.jar, -javadoc.jar exist
#   - each has a non-empty .asc (GPG) sibling
#   - the main jar and every target/lib dependency jar pass `jarsigner -verify`
#   - <version> is a release version (not a SNAPSHOT)
#
# Exit codes: 0 OK · 1 verification failure · 2 usage/precondition error
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

VERSION="${1:-}"
if [[ -z "${VERSION}" ]]; then
    echo "Usage: scripts/verify-release-artifacts.sh <version>   (e.g. 1.1.6)" >&2
    exit 2
fi
if ! [[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "[verify-release] ERROR: '${VERSION}' is not a release version (x.y.z, no SNAPSHOT)" >&2
    exit 2
fi

FAILED=0
fail() { echo "[FAIL] $*" >&2; FAILED=1; }
pass() { echo "[PASS] $*"; }

ARTIFACTS=(
    "target/liuzx-sdf-jce-${VERSION}.jar"
    "target/liuzx-sdf-jce-${VERSION}-sources.jar"
    "target/liuzx-sdf-jce-${VERSION}-javadoc.jar"
)

for artifact in "${ARTIFACTS[@]}"; do
    if [[ ! -s "${artifact}" ]]; then
        fail "missing or empty: ${artifact}"
        continue
    fi
    pass "exists: ${artifact}"
    if [[ -s "${artifact}.asc" ]]; then
        pass "gpg signature: ${artifact}.asc"
    else
        fail "missing or empty GPG signature: ${artifact}.asc"
    fi
done

# Signatures of the provider jar and every dependency jar.
if [[ -s "target/liuzx-sdf-jce-${VERSION}.jar" ]]; then
    if jarsigner -verify "target/liuzx-sdf-jce-${VERSION}.jar" 2>&1 | grep -qE "jar 已验证|jar verified"; then
        pass "signed: target/liuzx-sdf-jce-${VERSION}.jar"
    else
        fail "unsigned or invalid: target/liuzx-sdf-jce-${VERSION}.jar"
    fi
fi
if [[ -d target/lib ]]; then
    if ./scripts/verify-signed-libs.sh >/dev/null 2>&1; then
        pass "signed: all target/lib dependency jars"
    else
        fail "unsigned dependency jar(s) in target/lib (run scripts/verify-signed-libs.sh)"
    fi
else
    fail "target/lib missing (run 'mvn package' first)"
fi

if [[ "${FAILED}" -eq 0 ]]; then
    echo "[verify-release] RESULT: PASS (${VERSION})"
else
    echo "[verify-release] RESULT: FAIL (${VERSION})" >&2
fi
exit "${FAILED}"
