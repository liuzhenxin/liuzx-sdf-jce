---
phase: 3
slug: reproducible-build
status: draft
nyquist_compliant: true
wave_0_complete: false
created: 2026-09-25
---

# Phase 3 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | JUnit 5 + shell 断言（jarsigner / 文件存在性） |
| **Config file** | `pom.xml` |
| **Quick run command** | `mvn -o -q package -DskipTests && ./scripts/verify-signed-libs.sh` |
| **Full suite command** | `mvn -o verify -DskipTests=false`（含真机时另计） |
| **Estimated runtime** | ~60–120 秒 |

---

## Sampling Rate

- **After every task commit:** 打包并运行对应校验脚本
- **After every plan wave:** 全量 `mvn -o clean package -DskipTests` + 两个校验脚本
- **Before `$gsd-verify-work`:** 发布产物校验脚本 + 干净本地仓库构建
- **Max feedback latency:** ~120 秒

---

## Per-Task Verification Map

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| 03-01-01 | 01 | 1 | BUILD-02 | T-3-01 | 所有 `target/lib/*.jar` 均被签名 | shell | `scripts/verify-signed-libs.sh` | ❌ W0 | ⬜ pending |
| 03-01-02 | 01 | 1 | BUILD-02 | T-3-01 | 升级依赖版本后仍全部签名 | build | 临时改版本 → `mvn package` → 校验 → 还原 | ❌ W0 | ⬜ pending |
| 03-01-03 | 01 | 1 | BUILD-02 | T-3-01 | pom 不再含带版本号的 jar 文件名 | static | `! grep -E 'lib/[a-z]+-[0-9]' pom.xml` | ❌ W0 | ⬜ pending |
| 03-02-01 | 02 | 1 | BUILD-04 | T-3-02 | 发布产物完整性可自动校验 | shell | `scripts/verify-release-artifacts.sh <ver>` | ❌ W0 | ⬜ pending |
| 03-02-02 | 02 | 1 | BUILD-04 | T-3-02 | 干净本地仓库可复现构建 | build | `mvn -o -Dmaven.repo.local=<tmp> clean package -DskipTests` | ❌ W0 | ⬜ pending |
| 03-02-03 | 02 | 1 | BUILD-04 | T-3-02 | 发布步骤文档化且含 TSA 失败处置 | static | `README`/`RELEASE.md` 含 `jce.tsa` 与复现步骤 | ❌ W0 | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

- [ ] `scripts/verify-signed-libs.sh` — 断言 `target/lib` 所有 jar 已签名
- [ ] `scripts/verify-release-artifacts.sh` — 断言发布产物（jar/sources/javadoc/.asc/版本）
- [ ] 依赖上已有 `jarsigner`（JDK），无需安装

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| 真实 Maven Central 发布复现 | BUILD-04 | 需要 Central 凭据与不可逆发布 | 按 `RELEASE.md` 在干净环境执行 `./release.sh --version <ver>`，发布后用 `verify-release-artifacts.sh` 校验 |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 120s
- [x] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
