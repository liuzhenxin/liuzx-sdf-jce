# Phase 4: 测试基线与 CI 门禁 (ci) — Research

**Researched:** 2026-09-25
**Domain:** 测试分组/默认执行策略、CI 门禁、SPI 负路径测试
**Confidence:** HIGH

---

## 1. 现状与证据

### BUILD-01 — 测试默认被跳过（HIGH）

`pom.xml`：`<skipTests>true</skipTests>`（第 49 行）。因此 `mvn test` / `mvn package` **默认不运行任何测试**，
包括与硬件无关的单元测试（`SdfConfigTest`、`RSAKeyConverterTest`、`SDFLibrarySelectionTest`、
`SDFDeviceOpenerTest`、`SDFSessionManagerLifecycleTest`、`SigningCredentialConfigTest`、
`DependencySigningConfigTest`、`org.liuzx.jce.api.*Test` 等）。

### TEST-02 — 单元/硬件测试未分组（MEDIUM）

`src/test/java/org/liuzx/jce/provider/test/` 下 12 个类是真机测试（`*Test` 命名），只有 `ShudunIT` 用
`@EnabledIfSystemProperty(named="shudun.it.enabled")` 门控。其余会在无设备时直接失败。
`shudun-it` profile 通过 `includes=**/*ShudunIT.java` 单独运行，但没有「默认证件无关」的机制。

### TEST-01 — 缺少 SPI 负路径测试（MEDIUM）

现有测试几乎全是正路径（真机）。SPI 中存在**设备无关**的参数校验分支：

| 类 | 校验 |
|---|---|
| `SM4CipherSpi.engineInit` | key 必须是 `SecretKey`；params 必须是 `IvParameterSpec`；CBC 必须有 IV；IV 长度 16；外部密钥必须 16 字节 |
| `SM2CipherSpi.engineInit` | 加密需 `SM2PublicKey` 或内部 `SM2PrivateKey`；解密需 `SM2PrivateKey`；opmode 必须合法 |
| `RSACipherSpi.engineInit` | 类似类型/opmode 校验 |
| `SM4KeyGenerator.engineInit` | keysize 必须 128；不支持 `AlgorithmParameterSpec` |

**障碍**：SPI 构造器当前调用 `SDFSessionManager.getInstance()`（`SM4CipherSpi` 第 42 行），
该调用会加载本地库与 `SDFConfig`，在无设备/无库环境下抛 `ExceptionInInitializerError`，
使负路径测试无法在普通环境运行。

### BUILD-03 — 无 CI（HIGH）

仓库无 `.github/workflows`。无编译/单测门禁。

## 2. 设计选项

### BUILD-01 + TEST-02

| 选项 | 做法 | 评价 |
|---|---|---|
| A（推荐） | 去掉 `skipTests` 默认 true；硬件测试加 `@Tag("hardware")`；surefire 默认 `<excludedGroups>hardware</excludedGroups>`；新增 `hardware-tests` profile 取消排除 | `mvn test` 默认跑单元测试；真机测试显式开启 |
| B | 按命名区分（`*IT` 为硬件），默认 excludes `**/*IT.java` | 需重命名 12 个类，diff 大 |
| C | 保持 skipTests=true，CI 里 `-DskipTests=false` 并枚举单元测试 | 开发者本地仍不跑，未达 BUILD-01 |

采用 A。`@Tag` 是 JUnit 5 原生能力，改动小且语义清晰。

### TEST-01

| 选项 | 做法 | 评价 |
|---|---|---|
| A（推荐） | SPI 构造器改为**惰性**获取 `SDFSessionManager`（首次真正需要设备时），使 `engineInit` 的参数校验可在无设备下测试 | 小重构、提升可测性、不改变运行时行为 |
| B | 测试用 dummy 可加载库绕过初始化 | 跨平台脆弱（macOS/Linux 路径不同） |
| C | 跳过负路径测试 | 不满足 TEST-01 |

采用 A，并为 SPI 增加 `protected SDFSessionManager sessionManager()` 惰性访问器。

### BUILD-03

GitHub Actions：JDK 25（Temurin），`mvn -B -ntp test`（仅单元测试）。
注意：`mvn test` **不触发** `package` 阶段的签名/enforcer，因此 CI 无需 jce-signing 凭据。

## 3. 验证策略

| 需求 | 验证 |
|---|---|
| BUILD-01 | `mvn -o test` 默认运行且通过（无 `-DskipTests`）；硬件测试被排除 |
| TEST-02 | `mvn test -Phardware-tests` 会尝试运行硬件测试（无设备时失败，证明分组生效）；文档说明两种运行方式 |
| TEST-01 | 新增负路径测试在无设备下通过；`mvn -o test` 包含它们 |
| BUILD-03 | `.github/workflows/ci.yml` 存在且 `mvn -B -ntp test` 为门槛；本地可用 `act`/语法校验（若无 act 则 YAML 结构校验） |

## 4. 风险

- 去掉 `skipTests=true` 后，任何新加入的、依赖设备的 `*Test` 若忘记打 `@Tag("hardware")` 会破坏默认构建。
  → 在 CONTRIBUTING/README 与测试 Javadoc 中明确规则。
- SPI 惰性化后，若某处在构造期期望 `sessionManager` 非空，需回归；现有用法都在方法体内访问。
- CI 首次运行需要网络下载依赖。

---

*Research complete. Ready for planning.*
