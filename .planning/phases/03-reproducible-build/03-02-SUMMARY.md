---
phase: 03-reproducible-build
plan: 02
subsystem: release
tags: [release, reproducibility, gpg, artifacts, tsa]

requires:
  - phase: 03-reproducible-build
    provides: "target/lib 通用签名与 verify-signed-libs.sh"
provides:
  - "scripts/verify-release-artifacts.sh 发布产物校验"
  - "scripts/clean-build-check.sh 干净仓库复现"
  - "RELEASE.md 发布前/后校验与 TSA 处置"
affects: [release]

tech-stack:
  added: []
  patterns:
    - "发布门禁：产物完整性 + 干净仓库复现"

key-files:
  created:
    - scripts/verify-release-artifacts.sh
    - scripts/clean-build-check.sh
  modified:
    - RELEASE.md

key-decisions:
  - "产物校验覆盖 主jar/-sources/-javadoc + 各自 .asc + 签名者 + 非 SNAPSHOT 版本"
  - "干净仓库复现先离线后在线回退，避免强依赖预置本地状态"

patterns-established:
  - "发布前 clean-build-check.sh；发布后 verify-release-artifacts.sh"

requirements-completed: [BUILD-04]

duration: 30min
completed: 2026-09-25
---

# Phase 3 Plan 02: 发布可复现与校验 Summary

**发布产物可一键校验（jar/sources/javadoc/.asc/签名/正式版本），并可在临时本地仓库中复现构建；TSA 失败处置已文档化。**

## Performance

- **Duration:** ~30 min
- **Tasks:** 3
- **Files modified:** 3

## Accomplishments

- `scripts/verify-release-artifacts.sh <version>`：存在性 + `.asc` + `jarsigner` + 版本格式
- `scripts/clean-build-check.sh`：临时 `maven.repo.local` 复现构建并校验依赖签名
- `RELEASE.md`：新增「4.0 发布前/后校验」与 TSA 失败处置（重试 / `-Djce.tsa` / 留空的影响）

## Task Commits

1. **Task 1:** `02c1ed1`
2. **Task 2:** `6e08d70`
3. **Task 3:** `ecaa7ec`

## Verification Evidence

- `verify-release-artifacts.sh` 无参数 → exit 2；`1.1.6-SNAPSHOT` → exit 2；缺失产物 → exit 1（守卫正确）
- **通过路径**：临时设为正式版本 `1.1.6`，`mvn -o -Prelease,gpg-signing -DskipTests verify` 生成并 GPG 签名 4 个文件，`verify-release-artifacts.sh 1.1.6` → **PASS**；随后还原 pom
- `clean-build-check.sh` → **PASS**（离线失败自动回退在线，构建后依赖全部签名）

## Deviations from Plan

无。

## Self-Check: PASSED

- [x] 两个脚本 `bash -n` 通过且可执行
- [x] 失败路径（缺 `.asc` / SNAPSHOT / 缺 arg）均返回非 0
- [x] 通过路径对正式版本产物返回 0
- [x] `clean-build-check.sh` 退出 0
- [x] `RELEASE.md` 含 `verify-release-artifacts.sh`、`clean-build-check.sh`、`jce.tsa`
