# LiuZX SDF JCE Provider

📄 **项目介绍页**: [https://liuzhenxin.github.io/liuzx-sdf-jce/](https://liuzhenxin.github.io/liuzx-sdf-jce/)

这是一个基于 **GM/T 0018-2012《密码设备应用接口规范》** 实现的Java JCE Provider。项目旨在提供一个符合标准JCE架构的密码学服务提供者，以便Java应用程序可以通过标准API与支持SDF接口的密码设备（如加密机、UKey等）进行交互。

**注意**: 该项目的核心代码由AI辅助生成，并根据实际的硬件接口规范（`libsdf.h`）和调试结果进行了多次迭代和修正。

---

## ✨ 特性

- **符合JCE标准**: 可通过 `Security.addProvider()` 动态注册，并通过标准JCE API（`Signature`, `Cipher`, `KeyPairGenerator`等）进行调用。
- **国密算法 + RSA/ECDSA/EdDSA/DSA 全面支持**:
  - **SM2**: 内部/外部密钥对的签名、验签、加密、解密，以及 SM2 密钥协商（ECDH）。
  - **SM3**: 消息摘要计算（硬件实现）。
  - **SM4**: **ECB/CBC/CFB/OFB** 四种模式（PKCS5Padding / NoPadding）的加密与解密，支持硬件内部密钥（通过 `SDFSM4Keys.internalKey(index)` 使用），以及 SM4-MAC。
  - **RSA**: 内部/外部密钥对的签名（SHA1/SHA256/SHA512/MD5）、加密、解密。**`RSA/ECB/PKCS1Padding` 为标准 PKCS#1 v1.5 填充**，签名产物与标准 JCE 验签互通。
  - **ECDSA / EdDSA / DSA**: 内部密钥对的签名与验签（`SHA256withECDSA` / `EdDSA` / `SHA1withDSA`）。**注意：实测数盾 SDF 库不导出 `SDF_GenerateKeyPair_ECDSA/EDDSA/DSA` 等函数，这三个算法在数盾设备上不可用**；需使用导出这些函数的厂商库（如 Dysx）。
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

- **发布制品**：主 JAR 和源码 JAR 排除数盾动态库，使用外部库路径部署。

- **JCE 调用示例**：新增非交互 `demo` 子命令，按算法演示内部签名、外部签名和加解密、摘要、对称加解密及 MAC。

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
- 设备回归（HSM）：内部签名 idx21/idx11、外部密钥生成、外部加解密往返、外部签名均通过。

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

本项目使用Apache Maven进行构建。在项目根目录下执行以下命令：

```bash
mvn clean package
```

该命令会完成以下操作：
1. 编译所有Java源代码。
2. 将所有依赖项（如 JNA, Gson）复制到 `target/lib` 目录。
3. 将本项目打包成 `target/liuzx-sdf-jce-<version>.jar`。
4. **（重要）** 使用 `keystore.jks` 对主JAR包进行签名，以满足JCE Provider的安全要求。

### 2. 运行演示程序

项目提供了一个可交互的命令行演示程序 `org.liuzx.jce.demo.Main`。

- **Linux / macOS**:
  ```bash
  # 首次运行前，请确保脚本有执行权限
  chmod +x run.sh
  
  ./run.sh
  ```

- **Windows**:
  ```batch
  run.bat
  ```

程序启动后，您可以选择语言，然后根据菜单提示测试各项功能。

#### JCE 调用示例

[`JceUsageDemo`](src/main/java/org/liuzx/jce/demo/JceUsageDemo.java) 提供可单独运行的 Java 8 示例，随 `1.1.7-SNAPSHOT` 源码构建。
构建 JAR 后，通过 `run.sh` 或 `run.bat` 启动。算法演示需要能连接真实 SDF 密码设备，并在启动 JVM
前按下方「配置」一节指定厂商、动态库和厂商配置。帮助和参数校验无需连接设备。

```bash
mvn clean package -Pjce-signing
./run.sh demo --help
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
如果签名密钥需要 PIN，先在 Bash 中隐藏输入并导出 `LIUZX_DEMO_PIN`，用后清除。

```bash
read -r -p 'RSA signing key index: ' key_index
read -r -s -p 'Key PIN: ' LIUZX_DEMO_PIN
printf '\n'
export LIUZX_DEMO_PIN
./run.sh demo rsa-sign-internal "$key_index"
unset LIUZX_DEMO_PIN key_index
```

Demo 校验签名和解密结果，不输出私钥、对称密钥或 PIN。
退出码 `0` 表示演示通过，`1` 表示操作失败，`2` 表示参数错误。
有设备时可用 `mvn test -Phardware-tests -Dtest=JceUsageDemoTest` 运行 Demo 测试。
若要纳入内部签名测试，另设 `LIUZX_DEMO_RSA_SIGN_INDEX` 或 `LIUZX_DEMO_SM2_SIGN_INDEX`。

### 3. 非交互冒烟测试

`scripts/sdf-smoke.sh` 会针对连接的真实密码机跑一组固定用例（设备会话、硬件随机数、
SM3 标准向量、SM2/RSA 签名、SM4 加解密，以及可选的内部密钥），逐项打印
`[PASS]/[FAIL]/[SKIP]`，并显示实际生效的设备打开函数。退出码 `0` 表示全部必需项通过。

```bash
chmod +x scripts/sdf-smoke.sh

# 使用内置厂商库/HSM 材料自动选库（Linux）
SMOKE_VENDOR=Shudun ./scripts/sdf-smoke.sh

# 显式指定库与配置，并断言回退策略
SMOKE_VENDOR=SanSec \
SMOKE_LIBRARY_PATH=/opt/hsm/lib/libswsds.so \
SMOKE_CONFIG_PATH=/opt/hsm/conf \
# 标准调用失败时，可断言实际生效的回退函数
SMOKE_EXPECT_STRATEGY=SDF_OpenDeviceWithPath \
  ./scripts/sdf-smoke.sh

# 附带内部密钥校验
SMOKE_VENDOR=Dysx SMOKE_PIN=12345678 \
SMOKE_SM2_SIGN_INDEX=21 SMOKE_RSA_SIGN_INDEX=11 SMOKE_SM4_KEY_INDEX=1 \
  ./scripts/sdf-smoke.sh
```

常用变量：`SMOKE_VENDOR`、`SMOKE_LIBRARY_PATH`、`SMOKE_CONFIG_PATH`、
`SMOKE_EXPECT_STRATEGY`、`SMOKE_PIN`、`SMOKE_SM2_SIGN_INDEX`、`SMOKE_RSA_SIGN_INDEX`、
`SMOKE_SM4_KEY_INDEX`、`SMOKE_SKIP_BUILD=1`。

> 安全：`SMOKE_PIN` 由脚本 `export` 为 `LIUZX_SMOKE_PIN` 环境变量，**不会出现在 `java` 进程的
> 命令行参数中**（可直接用 `LIUZX_SMOKE_PIN=... ./scripts/sdf-smoke.sh`）。回归防护见
> `scripts/verify-no-secret-in-argv.sh`。

### 4. 打包到密码机主机运行

本机与密码机不是同一台（或不同架构）时，用 `scripts/pack-smoke.sh` 生成自包含测试包，
内含 JAR、JNA/Gson 依赖、单独放置的厂商原生库、**脱敏配置模板**和自动生成的
`run-smoke.sh`：

```bash
# 数盾 aarch64（原生库单独放在测试包的 lib/）
PACK_VENDOR=Shudun PACK_ARCH=aarch64 scripts/pack-smoke.sh

# SanSec aarch64（随包携带 libswsds.so）
PACK_VENDOR=SanSec PACK_ARCH=aarch64 scripts/pack-smoke.sh

# Dysx aarch64（HSM 材料中无该库，需显式提供）
PACK_VENDOR=Dysx PACK_ARCH=aarch64 PACK_LIBRARY_PATH=/path/libsdf.so scripts/pack-smoke.sh
```

产物在 `target/liuzx-sdf-jce-smoke-<vendor>-<arch>.tar.gz`。到目标主机解包后：

```bash
scp target/liuzx-sdf-jce-smoke-shudun-aarch64.tar.gz user@hsm-host:/tmp/
# 目标主机：
tar -xzf /tmp/liuzx-sdf-jce-smoke-shudun-aarch64.tar.gz -C /opt
cd /opt/liuzx-sdf-jce-smoke-shudun-aarch64
# conf/<vendor>.ini 是脱敏模板，把 <HOST>/<PORT> 填为密码机地址
vi conf/sdhsm.ini
SMOKE_SM4_KEY_INDEX=1 ./run-smoke.sh
```

默认产物**不含**真实设备配置（仅占位模板与 `*.ini.example`）。若确实需要随包携带真实配置，
用 `PACK_INCLUDE_CONF=1` 重新打包（会打印醒目警告，且该测试包不得外发）：

```bash
PACK_VENDOR=Shudun PACK_ARCH=aarch64 PACK_INCLUDE_CONF=1 scripts/pack-smoke.sh
```

变量：`PACK_VENDOR`、`PACK_ARCH`（`aarch64`/`x86_64`）、`PACK_LIBRARY_PATH`、
`PACK_CONFIG_PATH`、`PACK_INCLUDE_CONF`、`PACK_OUT_DIR`、`PACK_SKIP_BUILD=1`。

> 安全：默认打包产物只包含脱敏配置模板，不含真实设备配置；仅当 `PACK_INCLUDE_CONF=1`
> 时才复制真实配置（可能含凭据/IP），且不得外发或提交。`SMOKE_PIN` 经环境变量传入，
> 不出现在 `java` 进程参数中。
>
> 内部密钥压力测试的 PIN 同样不再作为命令行参数：使用交互输入或
> `LIUZX_STRESS_PIN=... ./run.sh stress <线程数> <时长> <密钥索引>`。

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

运行时可以通过系统属性覆盖默认厂商或动态库路径：

```bash
# 指定数盾动态库绝对路径，依赖由 -cp 指定
java -Dliuzx.sdf.vendor=Shudun \
  -Dliuzx.sdf.library.path=/usr/lib64/libsdhsmcrypto.so \
  -cp target/liuzx-sdf-jce-<version>.jar:target/lib/* \
  org.liuzx.jce.demo.Main

# 使用外部厂商 profile
java -Dliuzx.sdf.profile.path=/etc/liuzx/sdf-profile.json \
  -Dliuzx.sdf.vendor=Shudun \
  -cp target/liuzx-sdf-jce-<version>.jar:target/lib/* \
  org.liuzx.jce.demo.Main
```

动态库选择优先级为：`liuzx.sdf.library.path` → 外部 profile → 内置 profile。
`liuzx.sdf.vendor` 可覆盖 profile 的 `defaultVendor`。短名称回退默认关闭，可通过
`-Dliuzx.sdf.library.fallback-enabled=true` 启用（显式库路径不再屏蔽回退）。

从 1.1.7 起，发布的 JAR 不含数盾原生库。部署时通过 `liuzx.sdf.library.path` 或外部 profile
指定厂商库。源码中的 `src/main/resources/native/shudun/` 仍供本地测试验证 `classpath:` 加载和 SHA-256 校验。

厂商设备打开采用**标准优先、扩展补救**：先调用标准 `SDF_OpenDevice`；若失败且配置了
`liuzx.sdf.vendor-config.path`，再按能力探测 `SDF_OpenDeviceWithPath`（数盾 aarch64 / SanSec，
接收配置目录）与 `SDF_OpenDeviceEx`（DYSX，接收 INI 文件）。因此正常运行时生效的一律是标准
`SDF_OpenDevice`，配置路径只在标准调用失败后生效。配置路径属性同时接受文件和目录：

```bash
# DYSX: INI 文件
-Dliuzx.sdf.vendor-config.path=/etc/vendor/cacipher.ini

# 数盾 / SanSec: 包含 sdhsm.ini / swsds.ini 的配置目录
-Dliuzx.sdf.vendor-config.path=/etc/hsm/conf
```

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
或外部厂商 profile 选择动态库。若要使用不内嵌厂商库的本地开发版本，先运行 `mvn clean install`，再将依赖版本设为 `1.1.7-SNAPSHOT`。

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

如需兼容 `liuzx-nas` 中“密钥在密码机内部，只通过 keyIndex 使用”的 SM4/CBC/PKCS5Padding 场景，可以使用 `SDFSM4InternalKey`：

```java
import org.liuzx.jce.provider.LiuZXProvider;
import org.liuzx.jce.provider.symmetric.SDFSM4Keys;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import java.security.Security;

Security.addProvider(new LiuZXProvider());

byte[] iv = "axD8q65LvioMjbNG".getBytes("UTF-8");
SecretKey key = SDFSM4Keys.internalKey(1);

Cipher cipher = Cipher.getInstance("SM4/CBC/PKCS5Padding", "LiuZX");
cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
byte[] encrypted = cipher.doFinal(plainBytes);

cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(iv));
byte[] decrypted = cipher.doFinal(encrypted);
```

`SDFSM4InternalKey` 不返回 `getEncoded()` 明文密钥。Provider 初始化时会通过 SDF 内部 KEK 索引导入会话密钥句柄，然后调用 `SDF_Encrypt` / `SDF_Decrypt` 完成运算。

### 使用 RSA 内部密钥签名

通过 `RSAInternalKeyGenParameterSpec` 加载硬件中的 RSA 内部密钥，并使用 `SDFRSAPrivateKey` 进行签名运算：

```java
import org.liuzx.jce.provider.LiuZXProvider;
import org.liuzx.jce.provider.asymmetric.rsa.RSAInternalKeyGenParameterSpec;
import org.liuzx.jce.provider.asymmetric.rsa.SDFRSAPrivateKey;
import java.security.*;

Security.addProvider(new LiuZXProvider());

// 1. 加载硬件中的 RSA 内部密钥（例如索引为 1）
KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", "LiuZX");
kpg.initialize(new RSAInternalKeyGenParameterSpec(1));
KeyPair keyPairRef = kpg.generateKeyPair();

// 2. 构建带密码的私钥对象
RSAPublicKey rsaPubKey = (RSAPublicKey) keyPairRef.getPublic();
PrivateKey privateKey = new SDFRSAPrivateKey(1, password, rsaPubKey);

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
