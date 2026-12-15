# SIQT JCE 密钥生命周期与设备连接

**联调记录 · 2026-12-14 · JCE 1.1.7-SNAPSHOT · JDK 8u361 · Linux**

在复现故障的那次测试中，SM4 MAC 计算成功，随后销毁临时密钥时等待了 **3.272 秒**，返回 `0x01000003`（`SDR_COMMFAIL`，与设备通信失败）。后续 RSA 生成和重开会话也失败。最先观测到错误的是 `SDF_DestroyKey`。现有数据无法区分客户端动态库、网络链路和密码机服务端的责任。

## 1. 三种资源分别由谁释放

| 资源 | 创建与使用 | 生命周期结束 |
|---|---|---|
| 设备句柄 | 会话管理器首次初始化时调用 `SDF_OpenDevice`，池中会话共享 | 设备恢复或应用关闭时，由管理器调用 `SDF_CloseDevice` |
| 会话句柄 | `SDF_OpenSession` 创建。一次借用期间由当前操作独占 | `SDFSession.close()` 归还会话。坏会话被丢弃或应用关闭时，`destroy()` 调用 `SDF_CloseSession` |
| 临时密钥句柄 | `SDF_ImportKey` 将外部密钥导入当前会话，输出 `hKey` | 在同一会话调用 `SDF_DestroyKey(hSession, hKey)`，随后才能归还会话。通信失败时，设备是否已释放该资源未知 |

此外，JVM 中还有密钥字节。销毁设备句柄不会清除这些字节。设备内长期保存的索引密钥有独立的管理周期，本次没有创建、轮换或删除此类密钥。

## 2. 外部 SM4 密钥从生成到释放

本次走的是 `KeyGenerator.getInstance("SM4", "LiuZX")` 和 `Mac.getInstance("SM4MAC", "LiuZX")`。应用创建密钥对象后可以反复使用，设备上的临时句柄只服务于一次 `doFinal()`。

1. **生成。** `SM4KeyGenerator` 借会话，调用 `SDF_GenerateRandom` 取得 16 字节随机数。构造 `SM4SecretKey` 时复制字节，随后归还会话。此时还没有导入设备的临时密钥句柄。
2. **初始化。** `Mac.init(key)` 调用 `key.getEncoded()` 取得副本并保存在 `SDFMacSpi.keyBytes`。`update()` 只缓冲消息。此阶段无需持续占用会话。
3. **导入。** `doFinal()` 借一个会话，用该会话调用 `SDF_ImportKey`。生成随机数和导入可以发生在不同的借用周期。
4. **计算。** 使用同一 `hSession` 和 `hKey` 调用 `SDF_CalculateMAC`。本次算法号为 `0x00000410`，IV 为 16 字节全零，消息为 16 字节 ASCII 文本 `sdf-smoke-mac-16`。这是本次测试向量。
5. **释放。** 导入得到有效句柄后，无论计算成功还是失败都应尝试销毁一次。销毁返回通信失败时，不再用这个句柄重试。记录错误，标记会话失效，再交由池处理。
6. **结束使用。** 原版 `engineReset()` 只重置消息缓冲区。`doFinal()` 后 SPI 仍持有密钥副本，重新初始化会替换引用。原版没有显式擦除全部 JVM 副本，不能将对象失去引用等同于内存已清零。随附示例在导入后清零自己分配的字节数组。

### 各类密钥的差异

| 调用场景 | 入口和范围 |
|---|---|
| 外部 SM4 加解密 | CBC、ECB 每次 `doFinal()` 分别执行导入、加密或解密、销毁。加密和解密各有自己的临时句柄。原版 `SM4CipherSpi` 也未检查销毁返回码，前置检查通过仅说明往返结果正确。 |
| 内部 SM4 与 KEK 封装密钥 | 内部引用按库能力走 `SDF_GetSymmKeyHandle` 或 `SDF_ImportKEK`。封装密钥走 `SDF_ImportKeyWithKEK`。这里要区分会话句柄资源和设备中长期保存的密钥。该分支未在本次真机测试中验证。 |
| 外部 RSA | `SDF_GenerateKeyPair_RSA` 输出公私钥结构，后续由 Java 密钥对象持有。它没有复用前一个 MAC 的密钥句柄，受影响的是设备通信和会话。 |

## 3. 设备连接与会话复用

Java 通过 JNA 加载 SIQT 提供的动态库。连接地址、端口和底层网络协议由厂商库及其配置管理。JCE 代码只显式打开设备和会话，无法据此推断实际 TCP 连接条数。

| 项目 | 本次环境 |
|---|---|
| 运行目录 | `/opt/svr/jce/siqt-jce-1.1.7` |
| 动态库和配置 | `/etc/siqt/libSIQT_sdf.so`，配置目录 `/etc/siqt`，沿用 `cls.conf` |
| 兼容配置 | `vendor=Shudun` 沿用原 Demo，动态库由绝对路径指定为 SIQT |
| 会话池 | 启动参数指定 1 个会话。池借用等待默认 5000 ms，独立于原生接口通信耗时 |
| 打开设备 | 实测 `SDF_OpenDevice` 返回 0，输出设备句柄为 NULL。`SDF_OpenSession` 首次成功且会话句柄有效 |

**NULL 设备句柄兼容范围。** 仅在显式开启测试开关、禁用短库名回退且库文件名为 `libSIQT_sdf.so` 时，管理器才允许设备句柄为 NULL。Java 侧以 `Pointer.createConstant(0L)` 区分已打开状态，原生接口仍收到 NULL。会话句柄仍必须有效。该行为需由 SIQT 确认，其他库不要照搬。

### 应用获取连接

依赖 JCE 算法时，先在应用启动阶段注册一次 `Security.addProvider(new LiuZXProvider())`。下面直接使用管理器和 JNA，只读取设备信息，无需单独注册算法。

```java
SDFSessionManager manager = SDFSessionManager.getInstance();
try (SDFSession session = manager.borrowSession()) {
    DEVICEINFO.ByReference info = new DEVICEINFO.ByReference();
    int rv = session.readDeviceInfo(info);  // 内部已调用 checkResult
    if (rv != 0) {
        throw new SDFException("SDF_GetDeviceInfo", rv);
    }
} // 正常归还。失效会话由管理器处理。
```

应用完成所有请求后再执行 `manager.shutdown()`。它会关闭会话、清空池并关闭共享设备。不要在每次业务请求后调用它，也不要手工关闭借来的底层句柄。

### 管理器内部如何建立连接

以下是源码调用顺序的简化表示，省略了锁、错误分支和状态管理。完整实现见源码包的 `SDFDeviceOpener.java` 和 `SDFSessionManager.java`。

```text
SDFLibrary.getInstance() → Native.load(指定的 .so, SDFLibrary.class)
borrowSession() → ensureInitialized() → initializePool() → openSession()
  ├─ openDeviceIfNeeded() → 复用设备，或调用 SDFDeviceOpener.open()
  │    └─ SDF_OpenDevice → 失败且配置路径可用时，按库能力尝试 WithPath、Ex
  ├─ SDF_OpenSession(device, phSession) → 检查返回码和会话句柄
  └─ 从会话池取出一个健康会话

SDFSession.close() → returnSession()
  ├─ 健康 → 归还池
  └─ 通信失败 → discardSession() → SDF_CloseSession → replenishSession()
       └─ 若 OpenSession 报连接失效，待已借出的会话归还后重置设备并重试
```

一次 `openSession()` 最多尝试两次。补建会话不重放上一次的 MAC 或 RSA 业务请求。池中可用会话数为 0 时，不应把“已尝试重连”当成“已恢复”。

## 4. 真机证据与版本差异

三组简化探针分别运行于独立 JVM。省略前置算法操作、仅执行导入和销毁时正常。加入 MAC 后计算耗时 1.407 ms、销毁耗时 0.131 ms，后续 RSA 和设备信息查询也正常。新 JVM 再做简化对照同样通过。

随后用原包执行与 smoke 相同的前置检查，依次包含随机数、SM3、SM2 签名、SM4-CBC、RSA 签名、SM2 加解密和 SM4-ECB。跳过 MAC 时 RSA 加解密通过，耗时 525.493 ms。保留前置检查并逐项计时 MAC 路径时，得到下表。

| 调用 | 原始返回码 | 耗时 | 判读 |
|---|---|---:|---|
| `SDF_GenerateRandom` | `0x00000000` | 41.726 ms | 取得外部密钥字节 |
| `SDF_ImportKey` | `0x00000000` | 0.151 ms | 导入成功 |
| `SDF_CalculateMAC` | `0x00000000` | 0.198 ms | 计算成功 |
| `SDF_DestroyKey` | `0x01000003` | 3272.187 ms | 本次计时段内首个非零返回码 |
| `SDF_GenerateKeyPair_RSA` | `0x01000003` | 0.947 ms | 继续使用该会话时失败 |
| `SDF_OpenSession` | `0x01000003` | 未单独计时 | 两次失败，可用会话数为 0 |

计时探针刻意在销毁异常后继续一次 RSA 调用，以观察原版行为。随后立即运行原版 `./run-siqt.sh smoke`，在 `device-session` 阶段即失败。延时恢复状态没有得到确认。前置检查中的每一次销毁没有全部计时，无法断言故障始于某个具体指令或某个网络事件。

**原版。** `SDFMacSpi.engineDoFinal()` 的 `finally` 调用了销毁接口却未检查返回码。因此原始日志可能显示 MAC 通过，稍后才在 RSA 报错。原版将 RSA 加解密列为可选项，跳过它仍可能显示 `overall: PASS`。

**本地修复版。** 在销毁后执行 `session.checkResult(destroyRv)`，让通信失败的会话退出复用。若计算成功但销毁失败，抛出 `SDFException("SDF_DestroyKey", destroyRv)`。若两个接口都返回错误，优先保留计算错误。该修改只覆盖 MAC 的清理路径，未替换现场 JAR，尚无修复版真机结果。

**建议厂商核对。** 对照服务端日志确认销毁请求是否到达、设备是否已释放密钥、连接由哪端关闭，以及约 3.27 秒的等待是否对应库内超时或重试。核对当前库版本对 NULL 设备句柄和同会话连续导入、销毁的约定。简化组与完整组结果不同，单凭本次记录还无法确定唯一触发条件。

## 5. 示例与源码目录

- [SiqtConnection.java](SiqtConnection.java) 为独立 Java 8 示例。默认只读设备信息。显式传入 `--mac` 才会生成一次外部测试密钥并在同一会话内导入、计算和释放。若销毁失败，示例立即报错，不再发起 RSA。它不复刻全部前置检查。
- [SiqtConnectionTest.java](SiqtConnectionTest.java) 为离线测试，使用模拟库验证调用顺序。模拟错误码是预期输出，不连接密码机。
- ZIP 中的 `source/connection/` 包含连接及会话管理源码，`source/keys/` 包含密钥生成、SM4 加解密及原版 MAC 代码，`source/local-fix/` 包含修复版 MAC 和差异补丁。这些文件供审阅，编译示例时只需要已有的签名 JAR 和依赖。

### 编译与运行

将示例和测试两个 Java 文件放在同一目录。下列命令假定当前目录是示例所在目录，运行环境为 Linux、JDK 8，已安装原版 JCE。

```bash
BASE=/opt/svr/jce/siqt-jce-1.1.7
CP="$BASE/target/*:$BASE/target/lib/*"
javac -encoding UTF-8 -cp "$CP" SiqtConnection.java SiqtConnectionTest.java
java -cp ".:$CP" SiqtConnectionTest
```

以下为现场连接参考命令，参数沿用该次测试配置。默认不做 MAC 计算。

```bash
java -Dliuzx.sdf.vendor=Shudun \
  -Dliuzx.sdf.library.path=/etc/siqt/libSIQT_sdf.so \
  -Dliuzx.sdf.vendor-config.path=/etc/siqt \
  -Dliuzx.sdf.test.allow-null-device-handle=true \
  -Dliuzx.sdf.session.pool-size=1 \
  -cp ".:$CP" SiqtConnection
```

**验证范围。** 示例按 Java 8 目标分别使用原版、修复版 JAR 编译，两版各通过 4 个离线用例。上面的连接示例未单独在真机运行。第 4 节为此前原版 JAR 和临时计时探针的实测记录。文档和源码包不含厂商配置内容、密钥材料、PIN 或实际句柄值。
