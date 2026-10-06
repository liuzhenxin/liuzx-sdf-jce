# SVS Provider façade 实施记录

新增按 SM2/RSA 算法查询内部签名公钥、RSA SHA-256 摘要内部签名和明确的 RSA 摘要能力标志。能力集从 DEVICEINFO 查询，私钥运算仍在 SDF 内部执行，消息摘要编码在 Provider 边界封装。

验证：2026-10-06，`mvn -o test -Denforcer.skip=true -Dtest=org.liuzx.jce.api.*Test -DfailIfNoTests=false`，28 项，0 失败，3 项硬件测试跳过。新增两项摘要编码测试通过。此结果不能代替大有数信/海光设备公钥、访问权、会话、并发和签名互操作证据。

未发布：版本保持 1.1.6-SNAPSHOT 开发状态。SVS 尚消费已发布 1.1.5；新 façade 需完成两厂商硬件验收并独立安排正式制品发布后，才能更新消费者的固定正式版本。

## 2026-10-07 验收准备续执行

修正 RSA 摘要非法长度误报 signSm2Digest，操作名改为 signRsaDigest；新增产品 API 实际覆盖、关闭状态和摘要块独立 JDK 验签/篡改失败回归。

`mvn -o test -DskipTests=false`：105 项，0 失败、0 错误、3 项硬件分支跳过。`mvn -o package -DskipTests=true -Djce.tsa=` 构建签名开发候选成功（测试已单独执行）；主 JAR 和两个依赖 jarsigner 校验通过。开发候选禁用 TSA，因此无时间戳，签名链未作为可信发行链完成验证；没有 release/GPG/Central 发布证据，不可称正式发行制品。

候选：1.1.6-SNAPSHOT，SHA-256 272bc209dafe8914e04a32e027ffc7f316c67b50969e1fd0db9b31f4e94d7dd4。候选校验仅适用于上述构建；后续每次重建重新计算，不将摘要当作厂商 SDK 的批准值。

受控验收机 SSH 及 root 只读检查成功，Linux x86_64，具备 Docker/Java25 镜像，主机 OpenSSL 为 1.0.2。现有服务使用网络密码机客户端；未找到本地计划指定的 libsdf_m.so/sdfm.h 或海光 libhysdf.so。发现 libsdf_dy.so 和不同目录的 libsdf_crypto.so，其中 API 目录版本为 ARM aarch64，不能加载到此 x86_64 环境。未尝试替换库、安装驱动、访问私钥、创建或修改设备密钥。

仍需确认本地设备位置、受批准 SDK/配置、SM2/RSA 测试索引与访问 Secret 文件、海光执行机；之后完成双厂商硬件验收、带 TSA/GPG 的正式发布校验，再更新 SVS 固定正式依赖。历史网络设备记录不接受为本次双厂商本地硬件证据。

## 大有数信本地卡运行证据更新

2026-10-07 后续核查确认本地 PCI 设备已绑定驱动、设备节点存在；标准 SDF 主库 x86_64 libsdf_crypto.so 可使用，不以早期仅库名搜索的缺失判断排除设备。候选 1.1.6-SNAPSHOT 在独立 Java25 容器中（网络关闭、SDK 只读、单会话、无 fallback）完成设备打开、能力查询、公开签名密钥查询与重新打开；不映射设备节点的同配置负向对照返回 DEVICE_UNAVAILABLE。能力声明 SM2/RSA/SM3，但 SM2/RSA 索引 1–99 公钥查询均 KEY_NOT_FOUND，未进行任何私钥操作。需要已批准测试密钥及正式 SDK Profile 确认后继续签名验收。探针和脱敏复跑报告保存在 SVS deploy/doc，不将此基础结果替代两厂商正式验收或发布。
