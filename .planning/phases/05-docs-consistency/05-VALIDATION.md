---
phase: 5
slug: docs-consistency
status: draft
nyquist_compliant: true
wave_0_complete: false
created: 2026-09-25
---

# Phase 5 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | 静态 grep 断言（文档一致性） + JUnit（回归） |
| **Config file** | 无（文档） |
| **Quick run command** | `grep` 断言脚本 |
| **Full suite command** | `mvn -o test`（确保文档改动未破坏构建） |
| **Estimated runtime** | ~60 秒 |

---

## Sampling Rate

- **After every task commit:** 运行该任务的 grep 断言
- **After every plan wave:** `mvn -o test`（回归）
- **Before `$gsd-verify-work`:** 全部 grep 断言 + 无残留 `1.1.3`/`AGENTS.md`
- **Max feedback latency:** ~60 秒

---

## Per-Task Verification Map

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| 05-01-01 | 01 | 1 | DOCS-01 | — | README 版本与发布一致 | static | `grep -q "当前版本: 1.1.5" README.md` | ❌ W0 | ⬜ pending |
| 05-01-02 | 01 | 1 | DOCS-01 | — | 示例不再写死旧版本 | static | `! grep -q "liuzx-sdf-jce-1.1.3" README.md` | ❌ W0 | ⬜ pending |
| 05-01-03 | 01 | 1 | DOCS-01 | — | 变更日志含 1.1.5 | static | `grep -q "### 1.1.5" README.md` | ❌ W0 | ⬜ pending |
| 05-02-01 | 02 | 1 | DOCS-03 | — | 根指导文件改名 | static | `test -f CODEBUDDY.md && ! test -f AGENTS.md` | ❌ W0 | ⬜ pending |
| 05-02-02 | 02 | 1 | DOCS-02 | — | Provider 名与代码一致 | static | `! grep -q 'liuzx"' CODEBUDDY.md CLAUDE.md` | ❌ W0 | ⬜ pending |
| 05-02-03 | 02 | 1 | DOCS-02 | — | `.feisuan` 不再与 1.8 矛盾 | static | `grep -q "1.8" .feisuan/rules/project_rule.md` | ❌ W0 | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

- [ ] `scripts/verify-docs-consistency.sh` — 集中断言 README/指导文档的关键事实

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| 文档可读性与准确性 | DOCS-01/02 | 语义正确性无法完全 grep | 人工通读 README 与 CODEBUDDY.md，确认算法清单/配置项/命令与实际一致 |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 60s
- [x] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
