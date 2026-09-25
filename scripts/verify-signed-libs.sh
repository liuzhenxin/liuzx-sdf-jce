#!/usr/bin/env bash
#
# verify-signed-libs.sh — BUILD-02 regression guard.
#
# JCE's JarVerifier authenticates the provider jar AND every dependency jar, so an
# unsigned dependency makes Cipher/KeyGenerator/Mac throw
# "JCE cannot authenticate the provider LiuZX" at runtime. This script asserts that
# every jar copied to target/lib is signed.
#
# Exit codes: 0 all signed · 1 at least one unsigned/failed · 2 target/lib missing/empty
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

LIB_DIR="target/lib"
if [[ ! -d "${LIB_DIR}" ]]; then
    echo "[verify-signed-libs] ERROR: ${LIB_DIR} not found; run 'mvn package' first" >&2
    exit 2
fi

shopt -s nullglob
JARS=("${LIB_DIR}"/*.jar)
shopt -u nullglob

if [[ ${#JARS[@]} -eq 0 ]]; then
    echo "[verify-signed-libs] ERROR: no jars found in ${LIB_DIR}" >&2
    exit 2
fi

FAILED=0
for jar in "${JARS[@]}"; do
    OUTPUT="$(jarsigner -verify "${jar}" 2>&1 || true)"
    if echo "${OUTPUT}" | grep -qE "jar 已验证|jar verified"; then
        echo "[PASS] ${jar}"
    else
        echo "[FAIL] ${jar}: not signed or verification failed" >&2
        echo "${OUTPUT}" | sed 's/^/       /' >&2
        FAILED=1
    fi
done

echo "[verify-signed-libs] checked ${#JARS[@]} dependency jar(s)"
if [[ "${FAILED}" -eq 0 ]]; then
    echo "[verify-signed-libs] RESULT: PASS"
else
    echo "[verify-signed-libs] RESULT: FAIL" >&2
fi
exit "${FAILED}"
