---
phase: 05-docs-consistency
plan: 01
subsystem: docs
tags: [readme, versioning, changelog]

requires: []
provides:
  - "README 版本/示例/变更日志与发布一致"
  - "scripts/verify-docs-consistency.sh"
affects: []

tech-stack:
  added: []
  patterns:
    - "示例用 <version> 占位，避免版本漂移"

key-files:
  modified:
    - README.md
  created:
    - scripts/verify-docs-consistency.sh

key-decisions:
  - "示例 artifact 名统一为 liuzx-sdf-jce-<version>.jar 占位；当前版本与依赖示例写 1.1.5"

patterns-established:
  - "文档事实门禁脚本"

requirements-completed: [DOCS-01]

duration: 20min
completed: 2026-09-25
---

# Phase 5 Plan 01: README 对齐 Summary

**README 的当前版本、打包/运行示例、Maven 依赖与变更日志已对齐到实际发布状态（1.1.5）。**

## Performance

- **Duration:** ~20 min
- **Tasks:** 3
- **Files modified:** 2

## Accomplishments

- `当前版本: 1.1.5（2026-09-25）` + 新增 1.1.5 变更日志（façade、签名安全、可复现构建、测试基线、CI、PIN、打包脱敏）
- 示例 artifact 名改为 `target/liuzx-sdf-jce-<version>.jar`；依赖示例 `<version>1.1.5</version>`
- `scripts/verify-docs-consistency.sh`：断言版本/日志/占位/`-Phardware-tests`/`LIUZX_SMOKE_PIN`

## Task Commits

1. **Task 1+2:** `68f3811`
2. **Task 3:** `5c45219`

## Deviations from Plan

无。（`1.1.3` 仅作为历史变更日志标题保留，验收以 `liuzx-sdf-jce-1.1.3` 产物名为准。）

## Self-Check: PASSED

- [x] README 含 `当前版本: 1.1.5` 与 `### 1.1.5`
- [x] `grep -c "liuzx-sdf-jce-1.1.3" README.md` 为 0
- [x] `./scripts/verify-docs-consistency.sh` 退出 0
