# SVS Provider façade 实施记录

新增按 SM2/RSA 算法查询内部签名公钥、RSA SHA-256 摘要内部签名和明确的 RSA 摘要能力标志。能力集从 DEVICEINFO 查询，私钥运算仍在 SDF 内部执行，消息摘要编码在 Provider 边界封装。

验证：2026-10-06，`mvn -o test -Denforcer.skip=true -Dtest=org.liuzx.jce.api.*Test -DfailIfNoTests=false`，28 项，0 失败，3 项硬件测试跳过。新增两项摘要编码测试通过。此结果不能代替大有数信/海光设备公钥、访问权、会话、并发和签名互操作证据。

未发布：版本保持 1.1.6-SNAPSHOT 开发状态。SVS 尚消费已发布 1.1.5；新 façade 需完成两厂商硬件验收并独立安排正式制品发布后，才能更新消费者的固定正式版本。
