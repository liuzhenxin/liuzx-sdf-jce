# LiuZX SDF JCE Provider

LiuZX 是基于 GM/T 0018-2012《密码设备应用接口规范》的 Java JCE Provider。应用注册 `LiuZX` 后，可以通过 `Signature`、`Cipher`、`MessageDigest` 等标准接口调用 SDF 密码设备。实际可用的算法取决于厂商动态库和设备能力。

[项目介绍](https://liuzhenxin.github.io/liuzx-sdf-jce/) · [Maven 依赖](#通过-maven-引入) · [构建](#1-构建) · [动态库配置](#1-sdf-动态库配置) · [JCE 示例](#jce-调用示例) · [冒烟测试](#3-非交互冒烟测试)

## 快速开始

| 目标 | 准备条件 | 第一步 |
| --- | --- | --- |
| 在 Java 应用中接入 | 已发布的 `1.1.6`、匹配 JVM 架构的 SDF 库和可访问的设备 | [添加 Maven 依赖并注册 Provider](#通过-maven-引入) |
| 在本地验证源码 | JDK 和 Maven，无需签名凭据或密码机 | 在仓库根目录执行 `mvn -B -ntp test` |
| 运行开发版 Demo | 已构建的 `1.1.7-SNAPSHOT` 主 JAR 和 `target/lib/` | 执行 `./run.sh demo --help` 或 `run.bat demo --help` |

**升级到 1.1.7-SNAPSHOT** 后，主 JAR 和源码 JAR 均不再包含 `native/`。使用数盾设备时，除了选择 `Shudun`，还需通过 `liuzx.sdf.library.path` 或外部 profile 指定动态库。仅查看帮助无需设备。

项目核心代码由 AI 辅助生成，并根据厂商头文件（`libsdf.h`）和硬件调试结果迭代。

## ✨ 特性

- **符合JCE标准**: 可通过 `Security.addProvider()` 动态注册，并通过标准JCE API（`Signature`, `Cipher`, `KeyPairGenerator`等）进行调用。
- **算法与接口**
  - **SM2**: 内部/外部密钥对的签名、验签、加密、解密，以及 SM2 密钥协商（ECDH）。
  - **SM3**: 消息摘要计算（硬件实现）。
  - **SM4**: **ECB/CBC/CFB/OFB** 四种模式（PKCS5Padding / NoPadding）的加密与解密，支持硬件内部密钥（通过 `SDFSM4Keys.internalKey(index)` 使用），以及 SM4-MAC。
  - **RSA**: 内部/外部密钥对的签名（SHA1/SHA256/SHA512/MD5）、加密、解密。**`RSA/ECB/PKCS1Padding` 为标准 PKCS#1 v1.5 填充**，签名产物与标准 JCE 验签互通。
  - **ECDSA / EdDSA / DSA**: 签名与验签（`SHA256withECDSA` / `EdDSA` / `SHA1withDSA`）。**注意：实测数盾 SDF 库不导出 `SDF_GenerateKeyPair_ECDSA/EDDSA/DSA` 等函数，这三个算法在数盾设备上不可用**；需使用导出这些函数的厂商库（如 Dysx）。
  - **摘要/HMAC**: SHA-1/SHA-224/SHA-256/SHA-384/SHA-512/MD5（硬件）、HmacSM3/HmacSHA1/HmacSHA256/HmacSHA512。
- **硬件密钥支持**: 支持使用存储在密码设备内部的 SM2/RSA/SM4 密钥进行密码运算，私钥永不离开硬件。
- **数盾 (Shudun) 厂商支持**: 支持 Linux x86_64、Linux aarch64 和 Windows x86_64 的外部数盾 SDF 动态库。**注：数盾 SDF 库按变长布局读写 RSA 结构体**（bits + m[kb] + e[kb] + d[kb] + CRT 子区间），≤2048 位密钥各子区间整体平移，4096 位占满标准 `m[512]/e[512]` 结构；本 Provider 已按该布局适配（转换统一在 `RSAKeyConverter`），支持最大 4096 位。
- **跨平台**: 通过配置文件支持在不同操作系统和CPU架构（Linux/Windows/macOS, x86_64/aarch64）下加载对应的SDF动态库。
- **可配置的日志系统**: 内置一个无第三方依赖的日志系统，支持通过配置文件开关、设置级别和输出路径。
- **国际化**: 演示程序支持中英文切换。
- **性能测试工具**: 内置了针对内部密钥签名和外部密钥对生成的多线程压力测试程序。

---

## 📋 版本说明

**当前版本: 1.1.6**（2026-12-02）

### 1.1.7（开发中）

- 主 JAR 和源码 JAR 排除 `native/`，部署时单独提供厂商动态库。
- 新增非交互 [`demo` 子命令](#jce-调用示例)，可按算法运行签名验签、加解密、摘要及 MAC 示例。
- MAC 计算后若 `SDF_DestroyKey` 返回通信错误，会话池会丢弃该会话。若计算和清理都失败，保留计算错误。
- [冒烟测试](#3-非交互冒烟测试)可记录 SDF 调用耗时、跳过 SM4 MAC 做对照，并在 RSA 操作后检查会话。详见 [SIQT 设备连接与密钥生命周期](doc/siqt/SIQT-JCE.md)。

### 1.1.6 (2026-12-02)

- **设备会话恢复**：重连前清理池中的旧会话，等借出的会话归还后再重建设备句柄。数盾设备重启后，`SDF_GetDeviceInfo` 返回的失效会话错误可触发同一 JVM 内恢复。
- **消费方 façade**：支持按算法查询内部签名公钥，增加 RSA SHA-256 摘要签名和对应能力标志。
- **海光设备配置**：新增 HG3X50 SDF 厂商配置。

### 1.1.5 (2026-09-25)

- **消费方 façade**：新增稳定公开包 `org.liuzx.jce.api`（`SdfDevices` / `SdfDevice` / `SdfDeviceInfo` / `SdfCapabilities` / `SdfErrorCategory` / `SdfException`），消费方无需接触 JNA 类型即可 `exportSignPublicKey` / `signSm2` / `signSm2Digest` / `signRsa`；已发布到 Maven Central，`liuzx-svs` 契约测试由 BLOCKED 转为通过。
- **签名凭据安全**：JCE 签名口令从 `pom.xml` 移出，改由 `~/.m2/settings.xml` 的 `jce-signing` profile 注入；缺凭据时构建给出可诊断错误；密钥库口令已轮换为强口令（见 `doc/SIGNING-KEY-ROTATION.md`）。
- **可复现构建**：依赖 JAR 签名改为对 `target/lib/*.jar` 通用签名（升级依赖不再破坏 JCE 认证）；新增 `scripts/verify-signed-libs.sh`、`scripts/verify-release-artifacts.sh`、`scripts/clean-build-check.sh`。
- **测试基线**：`mvn test` 默认运行硬件无关单测；真机测试以 `@Tag("hardware")` 分组，用 `-Phardware-tests` 开启；新增 SPI 负路径测试。
- **CI**：新增 GitHub Actions（`.github/workflows/ci.yml`），在 push/PR 上编译并运行硬件无关单测。
- **PIN 不进入 argv**：冒烟测试 PIN 改为经 `LIUZX_SMOKE_PIN` 环境变量传递；压力测试移除位置参数口令。
- **冒烟打包默认脱敏**：`pack-smoke.sh` 默认只生成占位配置模板，`PACK_INCLUDE_CONF=1` 才包含真实设备配置。

### 1.1.4 (2026-09-17)

- **标准 SDF 设备打开**：始终先调用标准 `SDF_OpenDevice`（三家厂商均导出），仅在失败且配置了
  `liuzx.sdf.vendor-config.path` 时才探测路径扩展 `SDF_OpenDeviceWithPath` → `SDF_OpenDeviceEx`。
  数盾 / SanSec 不再因 `Error looking up function 'SDF_OpenDeviceEx'` 导致设备探测失败；DYSX 也走
  标准接口，厂商不再被特判。实现改为**运行时能力探测**，与厂商名解耦。
- **修正库回退开关**：`liuzx.sdf.library.fallback-enabled=true` 不再被显式
  `liuzx.sdf.library.path` 屏蔽，显式路径加载失败时仍可回退短名探测。
- **厂商扩展去硬依赖**：`SDF_Encrypt_Index` / `SDF_Decrypt_Index` 标记为废弃扩展，仅保留给按厂商
  能力门控的调用方（如 DYSX），其余场景统一使用标准 `SDF_Encrypt` / `SDF_Decrypt` + key handle 解析。
- **内部密钥公钥可导出**：内部 SM2 密钥的 X.509 公钥编码恢复，便于生成 CSR / 证书（私钥仍在硬件内）。
- **随包数盾 aarch64 库**：内置 profile 新增 `Shudun.platforms.linux.aarch64`，并随 JAR 分发
  `native/shudun/linux-aarch64/libsdhsmcrypto.so`（SHA-256 校验）。
- **会话管理遵从单设备句柄**：`SDFSessionManager` 全局只 `SDF_OpenDevice` 一次，所有会话共享同一
  device handle（数盾要求“一个应用只打开一次设备并全局使用”）；会话仍可多开，退出前统一关闭设备。
- **验收工具链**：新增 `scripts/sdf-smoke.sh`（非交互冒烟）、`pack-smoke.sh`（生成 aarch64/x86_64
  自包含测试包）、`install-to.sh`（分发到远端 m2）、`accept-kmc.sh` / `accept-ca.sh`（KMC/CA 集成探针）；
  数盾 aarch64 真机冒烟 14/14 PASS（见 `doc/SHUDUN-AARCH64-ACCEPTANCE.md`）。

### 1.1.3 (2026-08-29)

- **配置注入加固**：支持通过 `liuzx.sdf.profile.path` 注入外部厂商 profile，并校验路径、结构与 SHA-256；显式路径加载失败时默认不再静默回退。
- **多厂商 RSA 布局**：新增 `rsaKeyLayout`（`standard` / `packed`），同时兼容 DYSX 标准定长右对齐结构和数盾变长结构，修复 DYSX RSA 2048 外部密钥运算。
- **原生库加载与会话管理增强**：集中动态库选择与加载，支持 classpath 原生库安全提取复用、厂商 INI 独立配置及可配置会话池生命周期。
- **测试补充**：新增配置、库选择、RSA 布局和会话生命周期单元测试；DYSX 容器连接真实密码机完成 SM2/SM3/SM4/RSA 与硬件随机数验收。

### 1.1.2 (2026-08-07)

- **RSA 结构体合并**：删除 `RSArefPublicKeyEx` / `RSArefPrivateKeyEx`，统一为标准 `RSArefPublicKey`（m[512]/e[512]）与 `RSArefPrivateKey`（m/e/d[512] + CRT[256]），支持最大 4096 位。
- **修正数盾变长 RSA 布局适配**：数盾库将 RSA 结构体按变长布局（bits + m[kb] + e[kb] + d[kb] + prime[2][pb] + coef[pb]）读写，≤2048 位密钥各子区间在 JNA 结构内整体平移。外部加解密、外部密钥生成的 CRT 提取改为按结构体相对偏移定位，修复外部私钥运算失败（错误码 `0x0100000C`）。
- **外部 RSA 密钥支持设备签名**：软件构造 EMSA-PKCS1 v1.5 块，外部密钥走 `SDF_ExternalPrivateKeyOperation_RSA`；抽取 `RSAKeyConverter` 供加解密与签名共用转换逻辑。
- **demo 新增菜单 14**：外部密钥生成 + 签名/验签/加密/解密（2048/4096）。
- 移除 demo 中私钥十六进制日志（遵守安全约束）。
- 设备回归（HSM）覆盖内部签名、外部密钥生成、外部加解密往返和外部签名。

### 1.1.1 (2026-08-07)

- **RSA 内部密钥支持 4096 位**：通过外部公钥注入 + Ex 结构体实现，内部私钥不离开硬件。
- **修正数盾内部 SM2 加解密**：JNA 绑定修正，内部密钥 SM2 加密走内部路径，`read()` 同步结构体。
- **测试完善**：内部密钥测试参数化索引与 PIN，修正 SM3 测试向量。

### 1.1.0 (2026-08-07)

- **Provider 主名改为 `LiuZX`**，新增 `LegacyLiuZXProvider` 兼容旧名 `liuzx`。
- **会话池自愈**：HSM 会话失效后自动重建，覆盖 HSM 未就绪错误（`0x01000403`）。
- **修复运行时 JCE 认证失败**：签名 JCE 依赖 jar。
- 配置 Maven Central 发布流程，新增发布清单 `RELEASE.md`。
- 新增 GitHub Pages 项目介绍页。

### 1.0.0 (2026-08-05) — 初始发行

- 基础版本：SM2/SM3/SM4/RSA/ECDSA/EdDSA/DSA、内部/外部密钥、硬件随机数、SM2 密钥协商、多线程压力测试等核心能力。

---

## 🚀 构建与运行

### 1. 构建

项目以 Java 8 为编译目标，CI 使用 JDK 25 和 Maven。以下命令从仓库根目录执行。

**无硬件验证** 需要 JDK 和 Maven。首次构建需能下载 Maven 依赖。以下命令已在本地验证，无需连接密码机或配置签名凭据。

```bash
mvn -B -ntp test
java -cp target/classes org.liuzx.jce.demo.Main demo --help
```

**生成签名 JAR** 需要本地签名密钥库（默认 `keystore.jks`）和 Maven 签名配置。按 [RELEASE.md 第 3.1 节](RELEASE.md) 在 `~/.m2/settings.xml` 配置 `jce-signing`，并确保构建机能访问时间戳服务。不要将密钥库或口令提交到仓库。

```bash
mvn clean package -Pjce-signing
./run.sh demo --help
```

`package` 会签名主 JAR 和复制到 `target/lib/` 的依赖 JAR。`mvn test` 只编译和测试，不生成启动脚本所需的 JAR。签名打包、Windows 和下文的真机命令均为按配置核对的示例，需在对应环境中运行。

### 2. 运行演示程序

打包后，Linux / macOS 执行 `./run.sh`，Windows 执行 `run.bat`。不传参数时，[Main](src/main/java/org/liuzx/jce/demo/Main.java) 会提示选择语言和菜单项。传入 `demo` 可直接执行指定操作。

两个脚本都会将参数传给 Java 主类。需要设置 JVM 的 `-D` 属性时，请放在主类名前。下面以 Linux 数盾设备为例，先将库路径替换为本机路径并按厂商要求准备设备配置。

```bash
java -Dliuzx.sdf.vendor=Shudun \
  -Dliuzx.sdf.library.path=/usr/lib64/libsdhsmcrypto.so \
  -cp "target/liuzx-sdf-jce-1.1.7-SNAPSHOT.jar:target/lib/*" \
  org.liuzx.jce.demo.Main demo sm3
```

该命令会计算 `SM3("abc")` 并核对已知摘要。Windows 下类路径分隔符用 `;`，库路径改为对应的 DLL。

#### JCE 调用示例

[`JceUsageDemo`](src/main/java/org/liuzx/jce/demo/JceUsageDemo.java) 提供可单独运行的 Java 8 示例，随 `1.1.7-SNAPSHOT` 源码构建。
构建 JAR 后，通过 `run.sh` 或 `run.bat` 启动。算法演示需要能连接真实 SDF 密码设备，并在启动 JVM
前按下方「配置」一节指定厂商、动态库和厂商配置。帮助和参数校验无需连接设备。

```bash
./run.sh demo --help
# 已通过 JVM 配置指定设备和动态库后运行
./run.sh demo all
```

Windows 下使用 `run.bat demo --help` 或 `run.bat demo all`。也可以使用示例表中的子命令单独运行。

| 子命令 | 调用示例 |
| --- | --- |
| `all` | 依次演示外部 RSA、外部 SM2、SM3、SM4 ECB 和 CBC |
| `rsa-sign-internal <key-index>` | 读取已有 RSA 签名公钥，通过设备内私钥执行 `SHA256withRSA` 签名，再用公钥验签 |
| `sm2-sign-internal <key-index>` | 使用已有 SM2 签名密钥执行 `SM3withSM2` 签名和验签 |
| `rsa-external` | 生成临时 RSA-2048 密钥，演示 `SHA256withRSA` 签名验签和 `RSA/ECB/PKCS1Padding` 加解密 |
| `sm2-external` | 生成独立的临时签名和加密密钥对，演示 `SM3withSM2` 及 `Cipher.SM2` |
| `sm3` | 计算 `SM3("abc")` 并与已知摘要比较 |
| `sm4-ecb`、`sm4-cbc` | 生成临时 128 位 SM4 密钥并执行 PKCS5Padding 加解密，CBC 使用硬件生成的 16 字节 IV |
| `sm4-cfb`、`sm4-ofb`、`sm4-cbc-internal <key-index>` | 演示额外的 SM4 模式或使用已有设备内 SM4 密钥，需要相应厂商支持 |
| `random`、`hmac-sm3`、`sm4-mac` | 生成硬件随机数，或计算并核对 MAC，需要相应厂商支持 |
| `ecdsa`、`eddsa` | 使用临时外部密钥签名和验签，需要相应厂商支持 |

内部密钥索引用设备中已有的对应类型索引。RSA 示例依赖设备能够导出签名公钥，数盾的
RSA-4096 索引需通过 `RSAInternalKeyGenParameterSpec(int, RSAPublicKey)` 提供已有公钥。
如果签名密钥需要 PIN，可在 Bash 子 Shell 中隐藏输入并导出 `LIUZX_DEMO_PIN`。索引仍会出现在 Java 进程参数中，请在受控环境中运行。

```bash
(
  set +x
  read -r -s -p 'RSA signing key index: ' key_index
  printf '\n'
  read -r -s -p 'Key PIN: ' LIUZX_DEMO_PIN
  printf '\n'
  export LIUZX_DEMO_PIN
  ./run.sh demo rsa-sign-internal "$key_index"
)
```

Demo 校验签名和解密结果，不输出私钥、对称密钥或 PIN。
退出码 `0` 表示演示通过，`1` 表示操作失败，`2` 表示参数错误。
有设备时可用 `mvn test -Phardware-tests -Dtest=JceUsageDemoTest` 运行 Demo 测试。
若要纳入内部签名测试，另设 `LIUZX_DEMO_RSA_SIGN_INDEX` 或 `LIUZX_DEMO_SM2_SIGN_INDEX`。

### 3. 非交互冒烟测试

[`scripts/sdf-smoke.sh`](scripts/sdf-smoke.sh) 优先使用 `target/` 下最近生成的主 JAR。修改源码后先重新打包，避免测试到旧版本。`./scripts/sdf-smoke.sh --help` 可离线查看环境变量。

以下示例在 Linux 上运行。将路径替换为本机的数盾动态库和配置目录，确认厂商库可以读取设备配置。

```bash
export SMOKE_VENDOR=Shudun
export SMOKE_LIBRARY_PATH=/opt/hsm/lib/libsdhsmcrypto.so
export SMOKE_CONFIG_PATH=/opt/hsm/conf
./scripts/sdf-smoke.sh
```

**如何判断结果**

默认必需项为 Provider 注册、设备会话、硬件随机数、SM3、SM2 签名、SM4-CBC 和 RSA 签名。`overall: PASS` 表示这些必需项均通过。可选项未启用或执行出错都会显示 `[SKIP]`。如果业务依赖 SM4 MAC、RSA 加解密或内部密钥，请逐项确认对应行显示 `[PASS]`。

**定位设备通信问题**

沿用上面的环境变量，分别执行以下两次测试，比较 MAC 清理和 RSA 操作后的会话状态。

```bash
./scripts/sdf-smoke.sh --trace-sdf --probe-after-rsa
./scripts/sdf-smoke.sh --trace-sdf --probe-after-rsa --skip-sm4-mac
```

| 参数 | 行为 |
| --- | --- |
| `--trace-sdf` | 在标准错误中记录 SDF 函数名、返回码或异常类型，以及耗时（微秒）。跟踪器不打印调用参数和句柄值。 |
| `--probe-after-rsa` | 在 RSA 加解密用例之后读取设备信息，将 `session-after-rsa` 加入必需项。 |
| `--skip-sm4-mac` | 跳过可选的 SM4 MAC 用例，用于对照测试。 |

设备打开失败时，先查看 `SDF_OpenDevice` 的原始返回码、输出句柄是否为 NULL，以及是否有 `SDF_OpenSession` 返回码。成功时可从 `strategy=` 确认实际使用的接口。若只接受某种打开方式，可设置 `SMOKE_EXPECT_STRATEGY`，不匹配时脚本返回非零退出码。

**内部密钥检查**

按需设置 `SMOKE_SM2_SIGN_INDEX`、`SMOKE_RSA_SIGN_INDEX` 或 `SMOKE_SM4_KEY_INDEX`。当前脚本会将索引传给 JVM，测试输出也会显示索引，请在受控环境中运行。下面的 Bash 示例在子 Shell 中读取 PIN，结束后变量随子 Shell 退出而释放。

```bash
(
  set +x
  unset SMOKE_PIN
  read -r -s -p 'SM2 signing key index: ' SMOKE_SM2_SIGN_INDEX
  printf '\n'
  read -r -s -p 'Key PIN: ' LIUZX_SMOKE_PIN
  printf '\n'
  export SMOKE_SM2_SIGN_INDEX LIUZX_SMOKE_PIN
  ./scripts/sdf-smoke.sh
)
```

脚本也接受 `SMOKE_PIN`，设置后会覆盖 `LIUZX_SMOKE_PIN`。PIN 通过环境变量传递。不要把 PIN 或索引写死在命令或脚本中，共享输出前请先脱敏。

### 4. 打包到密码机主机运行

用 [`scripts/pack-smoke.sh`](scripts/pack-smoke.sh) 为目标 Linux 主机打包。先构建签名 JAR，再准备目标架构的动态库和存在的配置文件。脚本从 `HSM/` 查找厂商材料，也可以显式指定两个路径。

```bash
PACK_VENDOR=Shudun PACK_ARCH=aarch64 \
  PACK_LIBRARY_PATH=/opt/vendor/aarch64/libsdhsmcrypto.so \
  PACK_CONFIG_PATH=/opt/vendor/conf/sdhsm.ini \
  ./scripts/pack-smoke.sh
```

测试包包含主 JAR、Java 依赖、单独放在 `lib/` 的厂商动态库、配置模板和 `run-smoke.sh`。

产物在 `target/liuzx-sdf-jce-smoke-<vendor>-<arch>.tar.gz`。先从构建机传输测试包，再登录目标主机解包并编辑配置。

```bash
scp target/liuzx-sdf-jce-smoke-shudun-aarch64.tar.gz user@hsm-host:/tmp/
```

在目标主机执行以下命令。

```bash
tar -xzf /tmp/liuzx-sdf-jce-smoke-shudun-aarch64.tar.gz -C /opt
cd /opt/liuzx-sdf-jce-smoke-shudun-aarch64
# conf/<vendor>.ini 是脱敏模板，把 <HOST>/<PORT> 填为密码机地址
vi conf/sdhsm.ini
./run-smoke.sh --probe-after-rsa
```

`PACK_VENDOR` 支持 `Shudun`、`SanSec` 和 `Dysx`，`PACK_ARCH` 支持 `aarch64` 和 `x86_64`。默认生成占位模板，并复制找到的 `*.ini.example`。设置 `PACK_INCLUDE_CONF=1` 会复制真实配置，生成的包可能包含地址和凭据，不得外发或提交。

### 5. 测试与硬件分组

测试分为两组，用 JUnit 5 `@Tag` 区分：

- **硬件无关单元测试**（配置解析、库选择、错误分类、API 自动化、签名/发布门禁等）：
  默认执行。
- **真机测试**（`@Tag("hardware")`，需要真实 SDF 设备/库）：默认**排除**。

```bash
# 默认：只跑硬件无关单测（CI 同款）
mvn test

# 真机测试（需连接设备/厂商库）
mvn test -Phardware-tests
mvn test -Pshudun-it          # 仅 ShudunIT
```

> 新增任何需要真实设备的测试类，必须加 `@Tag("hardware")`，否则会破坏默认构建。

### 6. CI

GitHub Actions（`.github/workflows/ci.yml`）在 push（`main`）与 PR 上执行：

```bash
mvn -B -ntp test
```

即仅编译 + 硬件无关单测，**不执行签名/发布**，因此不需要任何签名凭据。本地可用同一命令复现
CI 结果；真机验证仍由人工在连接设备的环境用 `-Phardware-tests` 执行。

---

## ⚙️ 配置

### 1. SDF 动态库配置

`src/main/resources/sdf-config.json` 是随 JAR 发布的默认 profile。生产环境可通过
`-Dliuzx.sdf.profile.path=/etc/liuzx/sdf-profile.json` 注入外部 profile，无需重新打包 JAR。
外部 profile 必须是存在、可读的绝对路径。

```json
{
  "defaultVendor": "Dysx",
  "vendors": {
    "Dysx": {
      "platforms": {
        "linux": {
          "x86_64": {
            "path": "/opt/vendor/lib/libsdf.so",
            "sha256": "<64 位十六进制摘要>",
            "rsaKeyLayout": "standard"
          }
        }
      }
    }
  }
}
```

- **`defaultVendor`**：未指定 `liuzx.sdf.vendor` 时使用的厂商。
- **`vendors`**：按照 `[操作系统]/[CPU架构]` 配置库。值可以是路径字符串，也可以是含
  `path`、可选 `sha256` 和 `rsaKeyLayout` 的对象。
- **`rsaKeyLayout`**：默认 `standard`（标准定长字段右对齐）；厂商采用连续变长 RSA 结构时配置为
  `packed`。可用 `-Dliuzx.sdf.rsa-key-layout=...` 临时覆盖。
- 文件系统路径必须是绝对路径；选中后会检查存在性、普通文件类型和可读性。
- `classpath:` 仅用于随 JAR 分发的资源；配置 `sha256` 后会在加载前校验完整性。

**动态库路径和 RSA 布局分别选择。** 显式设置 `liuzx.sdf.library.path` 时直接使用该文件，跳过 profile 中的路径和 SHA-256 校验。否则，设置了 `liuzx.sdf.profile.path` 时使用外部 profile，未设置时使用[内置 profile](src/main/resources/sdf-config.json)。`liuzx.sdf.vendor` 覆盖当前 profile 的 `defaultVendor`，也影响 RSA 布局选择。

| 内置厂商名 | 平台 | RSA 布局 |
| --- | --- | --- |
| `Dysx`（默认） | Linux、Windows、macOS，具体架构见内置 profile | `standard` |
| `Shudun` | Linux x86_64 / aarch64、Windows x86_64 | `packed` |
| [`Hygon`](doc/HYGON-HG3X50.md) | Linux x86_64 | `packed` |

例如，将上面的 JSON 保存为 `/etc/liuzx/sdf-profile.json`，填入实际库路径和摘要后，使用该文件的默认厂商运行 SM3 示例。

```bash
java -Dliuzx.sdf.profile.path=/etc/liuzx/sdf-profile.json \
  -cp "target/liuzx-sdf-jce-1.1.7-SNAPSHOT.jar:target/lib/*" \
  org.liuzx.jce.demo.Main demo sm3
```

按短库名回退默认关闭。显式设置 `-Dliuzx.sdf.library.fallback-enabled=true` 后，指定路径加载失败时也可尝试回退。

**设备配置文件** 由厂商库读取。Provider 先调用 `SDF_OpenDevice`。只有标准调用失败且设置了 `liuzx.sdf.vendor-config.path`，才会依次尝试可用的 `SDF_OpenDeviceWithPath` 和 `SDF_OpenDeviceEx`。使用标准接口时，请按厂商要求将配置放在库能找到的位置。

| 厂商 | JVM 参数示例 |
| --- | --- |
| Dysx | `-Dliuzx.sdf.vendor-config.path=/etc/vendor/cacipher.ini` |
| 数盾 / SanSec | `-Dliuzx.sdf.vendor-config.path=/etc/hsm/conf` |

旧属性 `liuzx.sdf.config.path` 仍兼容，但已不推荐使用。

### 2. 日志配置 (`liuzx-jce.properties`)

该文件位于 `src/main/resources` 目录下，用于控制内置的日志系统。

```properties
# 全局启用或禁用日志
log.enabled=true

# 日志级别: DEBUG, INFO, WARN, ERROR
log.level=INFO

# 日志文件路径。支持 %d{yyyy-MM-dd} 格式进行每日轮转
log.file=liuzx-jce.log
```

---

## 💻 使用示例

### 通过 Maven 引入

在 `pom.xml` 中声明依赖即可，`jna`/`gson` 会自动传递解析，无需手动配置：

```xml
<dependency>
    <groupId>org.liuzx</groupId>
    <artifactId>liuzx-sdf-jce</artifactId>
    <version>1.1.6</version>
</dependency>
```

运行硬件密码运算时，先连接 SDF 密码设备，再通过 `-Dliuzx.sdf.library.path=<外部库绝对路径>`
或外部厂商 profile 选择动态库。若要使用不内嵌厂商库的本地开发版本，按[构建说明](#1-构建)配置签名并运行 `mvn clean install -Pjce-signing`，再将依赖版本设为 `1.1.7-SNAPSHOT`。

在您的Java项目中，可以像使用任何标准JCE Provider一样使用本库：

```java
import org.liuzx.jce.provider.LiuZXProvider;
import java.security.Security;
import java.security.Signature;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

public class Example {
    public static void main(String[] args) {
        try {
            // 1. 动态注册Provider（主名 "LiuZX"）
            Security.addProvider(new LiuZXProvider());
            // 如需兼容旧名称 "liuzx"，再注册一个兼容实例：
            // Security.addProvider(new LegacyLiuZXProvider());

            // 2. 通过指定Provider名称来获取服务
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("SM2", "LiuZX");
            kpg.initialize(256);
            KeyPair keyPair = kpg.generateKeyPair();

            // 3. 执行签名
            Signature signer = Signature.getInstance("SM3withSM2", "LiuZX");
            signer.initSign(keyPair.getPrivate());
            signer.update("Hello, World!".getBytes());
            byte[] signature = signer.sign();

            System.out.println("Signature generated successfully!");

        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
```

### 使用密码机内部 SM4 密钥

下面的片段接收应用传入的 `int keyIndex` 和 `byte[] plainBytes`。每次加密生成新的 16 字节 IV，解密时使用与密文对应的 IV。

```java
import org.liuzx.jce.provider.LiuZXProvider;
import org.liuzx.jce.provider.symmetric.SDFSM4Keys;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.security.SecureRandom;
import java.security.Security;

Security.addProvider(new LiuZXProvider());

byte[] iv = new byte[16];
SecureRandom.getInstance("SDF", "LiuZX").nextBytes(iv);
SecretKey key = SDFSM4Keys.internalKey(keyIndex);

Cipher cipher = Cipher.getInstance("SM4/CBC/PKCS5Padding", "LiuZX");
cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
byte[] encrypted = cipher.doFinal(plainBytes);

cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));
byte[] decrypted = cipher.doFinal(encrypted);
```

`SDFSM4InternalKey.getEncoded()` 不提供明文密钥。Provider 按厂商库能力通过 `SDF_GetSymmKeyHandle` 或 `SDF_ImportKEK` 获取会话中的密钥句柄。

### 使用 RSA 内部密钥签名

应用提供 `int keyIndex` 和 `char[] pin`。以下片段适用于设备能够导出签名公钥的场景。

```java
import org.liuzx.jce.provider.LiuZXProvider;
import org.liuzx.jce.provider.asymmetric.rsa.RSAInternalKeyGenParameterSpec;
import org.liuzx.jce.provider.asymmetric.rsa.SDFRSAPrivateKey;
import java.security.*;
import java.security.interfaces.RSAPublicKey;

Security.addProvider(new LiuZXProvider());

// 1. 加载设备中的 RSA 内部密钥引用
KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "LiuZX");
kpg.initialize(new RSAInternalKeyGenParameterSpec(keyIndex));
KeyPair keyPairRef = kpg.generateKeyPair();

// 2. 构建带密码的私钥对象
RSAPublicKey rsaPubKey = (RSAPublicKey) keyPairRef.getPublic();
PrivateKey privateKey = new SDFRSAPrivateKey(keyIndex, pin, rsaPubKey);

// 3. 使用硬件密钥签名
Signature signer = Signature.getInstance("SHA256withRSA", "LiuZX");
signer.initSign(privateKey);
signer.update("Hello, RSA!".getBytes());
byte[] signature = signer.sign();

// 4. 使用标准 Java 公钥验签
Signature verifier = Signature.getInstance("SHA256withRSA", "LiuZX");
verifier.initVerify(rsaPubKey);
verifier.update("Hello, RSA!".getBytes());
boolean ok = verifier.verify(signature);
```

### 使用 RSA 外部密钥加解密

以下片段假设应用已注册 `LiuZXProvider`。

```java
import javax.crypto.Cipher;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

// 1. 生成 RSA 外部密钥对
KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "LiuZX");
kpg.initialize(2048);
KeyPair keyPair = kpg.generateKeyPair();

// 2. 公钥加密
Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding", "LiuZX");
cipher.init(Cipher.ENCRYPT_MODE, keyPair.getPublic());
byte[] encrypted = cipher.doFinal("Hello, RSA!".getBytes());

// 3. 私钥解密
cipher.init(Cipher.DECRYPT_MODE, keyPair.getPrivate());
byte[] decrypted = cipher.doFinal(encrypted);
```
