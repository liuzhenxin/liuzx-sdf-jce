# Phase 3: 可复现构建与依赖签名 (reproducible-build) — Research

**Researched:** 2026-09-25
**Domain:** Maven 打包签名泛化、发布产物可复现性
**Confidence:** HIGH

---

## 1. 现状与证据

### BUILD-02 — 依赖 JAR 签名硬编码文件名（HIGH，CONCERNS C5）

`pom.xml` 的 `maven-antrun-plugin` 逐个签名**带版本号的文件名**：

```xml
<signjar jar="${project.build.directory}/lib/jna-5.10.0.jar" .../>
<signjar jar="${project.build.directory}/lib/gson-2.9.0.jar" .../>
```

升级 JNA/Gson 后文件名变化 → 依赖 jar 不再被签名 → JCE `JarVerifier` 抛
`JCE cannot authenticate the provider LiuZX`（运行期、且离根因很远）。

### BUILD-04 — 发布可复现性（MEDIUM）

- `release.sh` 已脚本化：改版本 → package → `mvn clean deploy -Prelease,gpg-signing` → git 提交/tag → 回到下一 SNAPSHOT。
- 凭据已在 Phase 2 外置到 `settings.xml`（`jce-signing` + `gpg-signing`）。
- 缺口：
  1. 没有对“发布产物完整性”的自动校验（主 jar/-sources/-javadoc、各自 `.asc`、签名者一致性）。
  2. TSA 可通过 `jce.tsa` 覆盖，但失败时的诊断/重试语义未文档化（本次发布曾遇 TSA 瞬时失败）。
  3. 没有“干净环境复现”的可执行检查（例如在临时本地仓库中构建）。

## 2. 可复用的既有能力

- Phase 2 的 `jce.*` 属性与 `maven-enforcer-plugin` 缺凭据门禁。
- `maven-dependency-plugin:copy-dependencies` 已把所有运行时依赖放入 `target/lib`。
- `maven-jarsigner-plugin`（主 jar）与 ant `<signjar>`（依赖 jar）使用同一 keystore/alias。
- `release` profile 产出 `-sources.jar` / `-javadoc.jar` 并由 `maven-gpg-plugin` 签名。

## 3. 设计选项 — BUILD-02

| 选项 | 做法 | 评价 |
|---|---|---|
| A（推荐） | ant `<signjar>` 嵌套 `<fileset dir="target/lib" includes="*.jar"/>` | 一处配置覆盖所有依赖；与 `copy-dependencies` 天然对齐 |
| B | 每个依赖一个 `maven-jarsigner-plugin` execution | 仍与 artifactId/version 耦合 |
| C | 改为只签名主 jar（去掉依赖签名） | 不可行：JCE 会沿 Class-Path 校验依赖 jar |

采用 A。注意 `lazy="true"` 会跳过已签名 jar（重复构建友好）。

## 4. 设计选项 — BUILD-04

- 新增 `scripts/verify-release-artifacts.sh`：给定版本，校验
  1. 主 jar、`-sources.jar`、`-javadoc.jar` 存在；
  2. 每个 jar 有对应 `.asc`（GPG 签名）；
  3. 主 jar 与 `target/lib/*.jar` 全部 `jar 已验证` 且签名者一致；
  4. POM 为正式版本（非 SNAPSHOT）。
- 文档化“干净环境复现”步骤：`mvn -o -Dmaven.repo.local=<tmp> clean package`（离线可复现依赖树）+ 校验脚本。
- TSA 失败语义：`jce.tsa` 可覆盖；文档说明瞬时失败可重试，或换用其他 RFC 3161 服务。

## 5. 验证策略

| 需求 | 验证 |
|---|---|
| BUILD-02 | 临时把 JNA 版本改为 5.10.1（仅本地、不提交）后 `mvn package`，`target/lib` 下**所有** jar 均 `jar 已验证`；再还原 |
| BUILD-02 | `scripts/verify-signed-libs.sh` 断言 `target/lib` 中每个 jar 都已签名 |
| BUILD-04 | `scripts/verify-release-artifacts.sh 1.1.6` 在校验通过时退出 0；缺 `.asc` 时退出非 0 |
| BUILD-04 | 临时本地仓库中 `mvn -o clean package -DskipTests` 成功 |

## 6. 风险

- ant `<fileset>` 会把任何放入 `target/lib` 的 jar（含未预期的）一并签名——这正是期望行为，但需文档说明。
- 签名者一致性：若某依赖自带签名，重新签名会追加第二个签名者；JCE 要求 provider 及其依赖由**同一**签名者签名，需验证。
- `lazy="true"` 对已签名 jar 跳过：本地反复构建时不会重复签名；干净构建不受影响。

---

*Research complete. Ready for planning.*
