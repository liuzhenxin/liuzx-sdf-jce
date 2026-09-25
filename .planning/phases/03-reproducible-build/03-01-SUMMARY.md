---
phase: 03-reproducible-build
plan: 01
subsystem: build
tags: [maven, signing, jce, dependencies, reproducibility]

requires: []
provides:
  - "target/lib/*.jar 通用签名（ant fileset）"
  - "scripts/verify-signed-libs.sh 依赖全签名门禁"
  - "依赖升级不影响签名配置"
affects: [03-02]

tech-stack:
  added: []
  patterns:
    - "依赖签名与版本解耦：按目录批量签名"

key-files:
  created:
    - scripts/verify-signed-libs.sh
    - src/test/java/org/liuzx/jce/provider/DependencySigningConfigTest.java
  modified:
    - pom.xml
    - RELEASE.md

key-decisions:
  - "用 ant <signjar> 嵌套 <fileset dir=target/lib includes=*.jar> 取代逐个硬编码文件名"
  - "保留 lazy=true 以兼容增量构建"

patterns-established:
  - "依赖签名门禁：scripts/verify-signed-libs.sh"

requirements-completed: [BUILD-02]

duration: 25min
completed: 2026-09-25
---

# Phase 3 Plan 01: 依赖签名泛化 Summary

**依赖 JAR 签名改为对 `target/lib/*.jar` 的通用签名；实测将 gson 升到 2.9.1 后新文件名自动被签名且 JCE 认证通过。**

## Performance

- **Duration:** ~25 min
- **Tasks:** 3
- **Files modified:** 4

## Accomplishments

- `pom.xml` 单个 `<signjar>` + `<fileset ... includes="*.jar"/>`；删除 `jna-5.10.0.jar`/`gson-2.9.0.jar` 硬编码
- `scripts/verify-signed-libs.sh`：逐个 `jarsigner -verify`，任一未签名即非 0
- `DependencySigningConfigTest`：静态断言 pom 无版本化依赖文件名
- `RELEASE.md` 新增「依赖版本升级」小节

## Task Commits

1. **Task 1:** `83ddbdf`
2. **Task 2:** `a7c0d8e`
3. **Task 3:** `cd98c14`

## Verification Evidence

- `mvn -o clean package -DskipTests` → BUILD SUCCESS
- `./scripts/verify-signed-libs.sh` → PASS（2 jars）
- **依赖升级实测**：gson `2.9.0` → `2.9.1` 后重新打包，`target/lib` 出现 `gson-2.9.1.jar` 且校验 PASS，JCE 认证 OK；随后还原为 `2.9.0`
- `mvn -o test -DskipTests=false -Dtest=DependencySigningConfigTest` → 2 tests, 0 failures

## Deviations from Plan

无。

## Self-Check: PASSED

- [x] pom 无 `jna-5.10.0.jar` / `gson-2.9.0.jar`
- [x] `verify-signed-libs.sh` PASS
- [x] 依赖版本升级后仍全部签名且 JCE 认证通过
- [x] `DependencySigningConfigTest` 通过
