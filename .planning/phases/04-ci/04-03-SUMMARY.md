---
phase: 04-ci
plan: 03
subsystem: testing
tags: [spi, negative-path, laziness, junit]

requires: []
provides:
  - "Cipher/KeyGenerator SPI 惰性会话管理器"
  - "14 个设备无关负路径测试"
affects: []

tech-stack:
  added: []
  patterns:
    - "设备前参数校验可在无硬件下测试（同包直接实例化 SPI）"

key-files:
  modified:
    - src/main/java/org/liuzx/jce/provider/symmetric/SM4CipherSpi.java
    - src/main/java/org/liuzx/jce/provider/symmetric/SM4KeyGenerator.java
    - src/main/java/org/liuzx/jce/provider/asymmetric/sm2/SM2CipherSpi.java
    - src/main/java/org/liuzx/jce/provider/asymmetric/rsa/RSACipherSpi.java
  created:
    - src/test/java/org/liuzx/jce/provider/symmetric/SM4CipherSpiNegativeTest.java
    - src/test/java/org/liuzx/jce/provider/symmetric/SM4KeyGeneratorNegativeTest.java
    - src/test/java/org/liuzx/jce/provider/asymmetric/sm2/SM2CipherSpiNegativeTest.java
    - src/test/java/org/liuzx/jce/provider/asymmetric/rsa/RSACipherSpiNegativeTest.java

key-decisions:
  - "SPI 构造器改为惰性获取 SDFSessionManager，使 engineInit 校验无需设备即可测试"
  - "负路径测试与 SPI 同包，直接调用 protected engineInit（避免未签名 classes 下 Cipher.getInstance 的 JCE 认证失败）"

patterns-established:
  - "同包 SPI 单元测试绕过 JCE provider 认证"

requirements-completed: [TEST-01]

duration: 30min
completed: 2026-09-25
---

# Phase 4 Plan 03: SPI 负路径测试 Summary

**Cipher/KeyGenerator SPI 惰性化后，14 个设备无关负路径测试可在无硬件环境运行并覆盖参数校验分支。**

## Performance

- **Duration:** ~30 min
- **Tasks:** 3
- **Files modified:** 8

## Accomplishments

- `SM4CipherSpi`、`SM4KeyGenerator`、`SM2CipherSpi`、`RSACipherSpi` 构造器不再加载本地库，改为惰性 `sessionManager()`
- 新增 4 个同包负路径测试类，共 14 个用例：
  - SM4：非 SecretKey、未知参数、CBC 缺 IV、IV 长度错误、16 字节 IV 通过
  - SM4 KeyGenerator：keysize 56/256 拒绝、128 通过、不支持 AlgorithmParameterSpec
  - SM2/RSA：加密/解密密钥类型错误、非法 opmode

## Task Commits

1. **Task 1: SPI 惰性化** - `cfeeffb`
2. **Task 2+3: 负路径测试** - `0d92b76`

## Deviations from Plan

**[Rule 1 - Design] 测试改为同包直接实例化 SPI**
- **Found during:** Task 2
- **Issue:** `Cipher.getInstance` 在未签名 classes 的 `mvn test` 下会因 JCE 认证失败；且 `engineInit` 为 `protected`，跨包不可调用
- **Fix:** 拆成 4 个与 SPI 同包的测试类，直接调用 `engineInit`
- **Verification:** 14 个负路径用例全部通过（无设备）

**[Rule 1 - Missed file] `SM4KeyGenerator` 也需惰性化**
- **Fix:** 一并改为惰性 `sessionManager()`（计划仅列了 3 个 Cipher SPI）

**Total deviations:** 2（Rule 1 auto-fixed）。

## Self-Check: PASSED

- [x] `mvn -o test` → **96 tests, 0 failures, 3 skipped**
- [x] 14 个负路径测试在无设备下通过
- [x] 既有正向行为未回归（API/配置/门禁测试全绿）
