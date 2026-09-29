---
phase: 4
slug: ci
status: draft
nyquist_compliant: true
wave_0_complete: false
created: 2026-09-25
---

# Phase 4 — Validation Strategy

> Per-phase validation contract for feedback sampling during execution.

---

## Test Infrastructure

| Property | Value |
|----------|-------|
| **Framework** | JUnit 5（jupiter 5.8.2）+ Surefire 2.22.2 |
| **Config file** | `pom.xml` |
| **Quick run command** | `mvn -o test -Dtest='org.liuzx.jce.api.*Test,SigningCredentialConfigTest,DependencySigningConfigTest'` |
| **Full suite command** | `mvn -o test`（默认仅单元测试） |
| **Hardware suite** | `mvn -o test -Phardware-tests`（需真实设备） |
| **Estimated runtime** | ~30–60 秒（单元）/ 真机另计 |

---

## Sampling Rate

- **After every task commit:** `mvn -o test`
- **After every plan wave:** `mvn -o test` + `mvn -o test -DskipTests=false` 一致性检查
- **Before `$gsd-verify-work`:** 默认 `mvn -o test` 全绿；`-Phardware-tests` 分组可切换
- **Max feedback latency:** ~60 秒

---

## Per-Task Verification Map

| Task ID | Plan | Wave | Requirement | Threat Ref | Secure Behavior | Test Type | Automated Command | File Exists | Status |
|---------|------|------|-------------|------------|-----------------|-----------|-------------------|-------------|--------|
| 04-01-01 | 01 | 1 | BUILD-01 | — | 默认构建运行单元测试 | build | `mvn -o test` 退出 0 且 Tests run > 0 | ❌ W0 | ⬜ pending |
| 04-01-02 | 01 | 1 | TEST-02 | — | 硬件测试被默认排除 | build | `mvn -o test` 输出不含 `SM2SignatureTest` 等 | ❌ W0 | ⬜ pending |
| 04-01-03 | 01 | 1 | TEST-02 | — | `-Phardware-tests` 可切换 | build | `mvn -o test -Phardware-tests` 尝试运行硬件测试 | ❌ W0 | ⬜ pending |
| 04-02-01 | 02 | 1 | BUILD-03 | — | CI 编译 + 单测门禁 | config | `.github/workflows/ci.yml` 含 `mvn -B -ntp test` | ❌ W0 | ⬜ pending |
| 04-03-01 | 03 | 1 | TEST-01 | — | SPI 参数校验可在无设备下测试 | unit | `mvn -o test -Dtest='*SpiNegative*'` | ❌ W0 | ⬜ pending |
| 04-03-02 | 03 | 1 | TEST-01 | — | 惰性会话访问不改变行为 | unit | 既有 API 测试全绿 | ❌ W0 | ⬜ pending |

*Status: ⬜ pending · ✅ green · ❌ red · ⚠️ flaky*

---

## Wave 0 Requirements

- [ ] 12 个硬件测试类加 `@Tag("hardware")`
- [ ] `pom.xml` surefire 默认 `<excludedGroups>hardware</excludedGroups>` 与 `hardware-tests` profile
- [ ] `src/test/java/org/liuzx/jce/provider/spi/*Negative*Test.java`
- [ ] `.github/workflows/ci.yml`

---

## Manual-Only Verifications

| Behavior | Requirement | Why Manual | Test Instructions |
|----------|-------------|------------|-------------------|
| GitHub Actions 实际运行 | BUILD-03 | 需推送到 GitHub 才触发 | 推送后查看 Actions 运行结果；或本地用 `act` |

---

## Validation Sign-Off

- [ ] All tasks have `<automated>` verify or Wave 0 dependencies
- [ ] Sampling continuity: no 3 consecutive tasks without automated verify
- [ ] Wave 0 covers all MISSING references
- [ ] No watch-mode flags
- [ ] Feedback latency < 60s
- [x] `nyquist_compliant: true` set in frontmatter

**Approval:** pending
