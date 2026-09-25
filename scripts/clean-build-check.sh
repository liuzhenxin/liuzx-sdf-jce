#!/usr/bin/env bash
#
# clean-build-check.sh — BUILD-04 reproducibility check.
#
# Builds the project against a throwaway local Maven repository so the build does not
# silently depend on pre-populated state, then verifies that every dependency jar is
# signed. Falls back to an online build if the offline resolution is incomplete.
#
# Exit codes: 0 OK · non-zero on build or signing failure
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${ROOT_DIR}"

TMP_REPO="$(mktemp -d -t liuzx-m2-XXXXXX)"
trap 'rm -rf "${TMP_REPO}"' EXIT

echo "[clean-build] temp local repo: ${TMP_REPO}"

echo "[clean-build] offline build (mvn -o -Dmaven.repo.local=... clean package -DskipTests)"
if ! mvn -o -q -Dmaven.repo.local="${TMP_REPO}" -DskipTests clean package; then
    echo "[clean-build] offline resolution incomplete; retrying online (dependencies will be downloaded)"
    mvn -q -Dmaven.repo.local="${TMP_REPO}" -DskipTests clean package
fi

echo "[clean-build] verifying dependency signatures"
./scripts/verify-signed-libs.sh

echo "[clean-build] RESULT: PASS"
