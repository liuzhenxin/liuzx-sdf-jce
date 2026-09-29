---
phase: 04-ci
plan: 01
subsystem: testing
tags: [junit5, tags, surefire, build]

requires: []
provides:
  - "mvn test 默认运行硬件无关单测"
  - "@Tag(\"hardware\") 分组与 hardware-tests profile"
  - "README 测试分组说明"
affects: [04-02, 04-03]

tech-stack:
  added: []
  patterns:
    - "设备相关测试必须打 @Tag(\"hardware\")"

key-files:
  modified:
    - pom.xml
    - README.md
    - "src/test/java/org/liuzx/jce/provider/test/*.java (12 files)"

key-decisions:
  - "skipTests 默认改为 false；surefire 默认 excludedGroups=hardware"
  - "hardware-tests / shudun-it profile 用不存在的标签 __no_such_tag__ 清除默认排除（空值会被 Maven 合并忽略）"

patterns-established:
  - "单元测试默认门禁 + 真机测试显式 profile"

requirements-completed: [BUILD-01, TEST-02]

duration: 25min
completed: 2026-09-25
---

# Phase 4 Plan 01: 测试基线与分组 Summary

**`mvn test` 默认运行 82 个硬件无关单测；12 个真机测试加 `@Tag("hardware")` 默认排除，可用 `-Phardware-tests` 开启。**

## Performance

- **Duration:** ~25 min
- **Tasks:** 3
- **Files modified:** 14

## Accomplishments

- `skipTests` 默认 `false`；surefire `excludedGroups=hardware`
- 12 个真机测试类打 `@Tag("hardware")`
- 新增 `hardware-tests` profile；`shudun-it` 同步清除默认排除
- README 新增「测试与硬件分组」小节

## Task Commits

1. **Task 1:** `f3a3236`
2. **Task 2:** `125b9dc`
3. **Task 3:** `adfb222`

## Verification Evidence

- `mvn -o test` → **82 tests, 0 failures, 3 skipped**，不含任何真机测试类
- `mvn -o test -Phardware-tests -Dtest=SM3DigestTest` → 实际运行并因无设备失败（证明分组可切换）

## Deviations from Plan

**[Rule 1 - Bug] 空 `<excludedGroups>` 无法清除默认排除**
- **Found during:** Task 3 验证
- **Issue:** Maven 合并插件配置时空值被忽略，`-Phardware-tests` 仍排除 hardware
- **Fix:** 用 `__no_such_tag__` 作为「无效排除标签」
- **Verification:** `-Phardware-tests` 成功运行 SM3DigestTest

## Self-Check: PASSED

- [x] `mvn -o test` 退出 0 且 Tests run > 0
- [x] 12 个 `@Tag("hardware")`
- [x] `-Phardware-tests` 可运行真机测试
- [x] README 含 `-Phardware-tests` 与打标签规则
