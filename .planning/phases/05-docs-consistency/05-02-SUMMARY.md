---
phase: 05-docs-consistency
plan: 02
subsystem: docs
tags: [agents-md, codebuddy, claude, guidance, secrets]

requires: []
provides:
  - "CODEBUDDY.md 作为唯一详版 agent 指导"
  - "三份指导文档事实与代码一致"
  - "移除文档中的旧签名口令"
affects: []

tech-stack:
  added: []
  patterns:
    - "单一详版指导 + 精简引用"

key-files:
  modified:
    - CODEBUDDY.md (原 AGENTS.md，git rename)
    - CLAUDE.md
    - .feisuan/rules/project_rule.md

key-decisions:
  - "根指导文件改名为 CODEBUDDY.md，消除与工作区级 AGENTS.md 的语义冲突"
  - "Provider 名统一表述为 主名 LiuZX + 兼容名 liuzx"

patterns-established:
  - "文档不以明文记录签名口令"

requirements-completed: [DOCS-02, DOCS-03]

duration: 25min
completed: 2026-09-25
---

# Phase 5 Plan 02: 指导文档对齐 Summary

**根 `AGENTS.md` 改名为 `CODEBUDDY.md`，三份指导文档的 Provider 名、算法清单、配置格式、Java 版本与测试策略均对齐代码，并清除旧签名口令。**

## Performance

- **Duration:** ~25 min
- **Tasks:** 3
- **Files modified:** 3（含 1 次 git rename）

## Accomplishments

- `git mv AGENTS.md CODEBUDDY.md`，并注明与工作区级 `AGENTS.md` 的区别
- CODEBUDDY.md：新增 Provider 名说明（`LiuZX` + legacy `liuzx`）、补全算法（ECDSA/EdDSA/DSA/HMAC/SM2 协商/内部 SM4/CFB/OFB）、`sdf-config.json` 对象格式与 `liuzx.sdf.*` 属性表、`registerServices()`/`put(...)`
- CLAUDE.md：Provider 名、测试命令（默认单测 + `-Phardware-tests`）、**移除明文签名口令**、指向 CODEBUDDY.md
- `.feisuan`：源码级别 `1.8`、签名口令外置说明、移除明文口令

## Task Commits

1. **Task 1+2+3:** `d2a640d`；断言脚本 `5c45219`

## Deviations from Plan

**[Rule 2 - Security] 文档中的明文签名口令**
- **Found during:** Task 2
- **Issue:** `CLAUDE.md` 与 `.feisuan` 仍写入旧签名口令（弱口令，且已轮换）
- **Fix:** 改为说明由 `jce-signing` profile 注入，删除明文口令
- **Verification:** `grep -rn "123456" CLAUDE.md CODEBUDDY.md .feisuan/rules/project_rule.md` → 无

**Total deviations:** 1（Rule 2 auto-fixed，安全相关）。

## Self-Check: PASSED

- [x] `CODEBUDDY.md` 存在，`AGENTS.md` 不存在（git rename）
- [x] 三份文档不再断言 Provider 名固定 `"liuzx"`
- [x] `.feisuan` 含源码级别 `1.8`
- [x] `./scripts/verify-docs-consistency.sh` 退出 0
- [x] `mvn -o test` 仍通过
