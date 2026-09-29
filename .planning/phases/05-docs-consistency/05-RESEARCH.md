# Phase 5: 文档与指导一致性 (docs-consistency) — Research

**Researched:** 2026-09-25
**Domain:** README 与代码事实对齐、多份 agent 指导文档去重/纠正、文件名语义
**Confidence:** HIGH

---

## 1. 现状与证据

### DOCS-01 — README 与代码事实漂移

| 位置 | 现状 | 事实 |
|---|---|---|
| `README.md:32` | `当前版本: 1.1.4（2026-09-17）` | 已发布 `1.1.5`；`pom.xml` 为 `1.1.6-SNAPSHOT` |
| `README.md:102` | 打包产物 `target/liuzx-sdf-jce-1.1.3.jar` | 版本随 pom 变化 |
| `README.md:277/282/288` | `-cp target/liuzx-sdf-jce-1.1.3.jar:target/lib/*` | 同上 |
| `README.md:342` | Maven 依赖示例 `<version>1.1.3</version>` | 最新发布 `1.1.5` |
| README 变更日志 | 最新条目为 1.1.4 | 缺 1.1.5（façade + 安全/构建/测试） |

### DOCS-02 — 三份指导文档互相矛盾

| 文件 | 角色 | 过时点 |
|---|---|---|
| `AGENTS.md`（首行实为 `# CODEBUDDY.md`） | CodeBuddy 指导 | 仍写 `putService()`/`populateServices()`、字符串式 `sdf-config.json`、缺 ECDSA/EdDSA/DSA、内部 SM4、packed RSA、Shudun；Provider 名写 `"liuzx"` |
| `CLAUDE.md` | Claude 指导 | Provider 名固定为 `"liuzx"`（1.1.0 起主名为 `LiuZX`）；称测试默认跳过 |
| `.feisuan/rules/project_rule.md` | 通用规范 | 「主框架 JDK 25」与 pom 的 `source/target 1.8` 矛盾；目录树为早期版本 |

### DOCS-03 — 根 `AGENTS.md` 语义冲突

仓库根 `AGENTS.md` 实际内容是 **CODEBUDDY.md**。工作区层面 `AGENTS.md` 另有含义，
工具/AI 容易误读。应改名以消除歧义。

## 2. 设计选项

### DOCS-02 / DOCS-03 文档治理

| 选项 | 做法 | 评价 |
|---|---|---|
| A（推荐） | `git mv AGENTS.md CODEBUDDY.md`；以 `CODEBUDDY.md` 为唯一详版；`CLAUDE.md` 精简为「与 CODEBUDDY 一致 + Claude 特有命令」；`.feisuan/rules/project_rule.md` 精简并修正 JDK/依赖/目录 | 单一事实源，减少漂移 |
| B | 三份各自更新为完整版 | 维护成本高、仍会漂移 |
| C | 删除其中两份 | 可能破坏既有工具链 |

采用 A，但保留每份文件的存在与用途。

### DOCS-01 版本号

| 选项 | 做法 | 评价 |
|---|---|---|
| A（推荐） | README 示例统一用 `target/liuzx-sdf-jce-<version>.jar` 占位；「当前版本」写最新发布 `1.1.5`；依赖示例写 `1.1.5` | 示例不再随版本漂移 |
| B | 示例写死 `1.1.5` | 下次发布又漂移 |

采用 A（占位 + 当前发布版本）。

## 3. 验证策略

| 需求 | 验证 |
|---|---|
| DOCS-01 | `grep -c "1.1.3" README.md` 为 0；README「当前版本」为 1.1.5；依赖示例为 1.1.5；存在 1.1.5 变更日志 |
| DOCS-02 | 三份文档不再声称 Provider 名为 `"liuzx"`；`.feisuan` 不再与 `1.8` 矛盾；算法/配置/目录描述与代码一致 |
| DOCS-03 | 根目录存在 `CODEBUDDY.md` 且不再有 `AGENTS.md` |

## 4. 风险

- 改名 `AGENTS.md` 后，原先依赖该文件名的工具/流程需知晓；在 `CODEBUDDY.md` 与 README 注明。
- 文档大量改写易引入新的不准确；以「可 grep 断言的事实」（名称/版本/算法/路径）为验收重点，不做无谓润色。

---

*Research complete. Ready for planning.*
