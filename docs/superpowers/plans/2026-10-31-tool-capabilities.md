# 第一项 工具能力与报告规范化实施计划

> 执行方式：本会话按 executing-plans 和 test-driven-development 实现。用户已经要求开始第一项；范围仅限本项，完成验收后交回讨论下一项。

**Goal:** 将版本及配置匹配的工具能力、实际运行状态、报告映射依据分别传递到候选观察与严格证据包。

**Architecture:** 新增可审计的三态能力 profile，未知类别默认 unknown。真实采集依据本地工具规则及固定调用配置生成 profile；ELSA 附录作为研究背景和工具组合依据，不把论文实验命中率转换成版本能力。规范化审计留在本地，模型只获得类别及三态结果。

**Spec:** `docs/superpowers/specs/2026-10-31-ppt-aligned-refactor-design.md` 第 1 项。

**Tech Stack:** Python 标准库，unittest，本地已安装的三个分析器；不添加运行依赖。

## 约束和执行记录

- 不修改候选归并条件，不新增漏洞发现规则，不修改冻结实验，不启动模型。
- 保留显式旧 supports 列表的既有配置语义；新真实采集使用三态 profile，未列类别未知。
- profile 必须匹配工具、版本、实际调用参数。能力与运行失败、已分析文件/路径范围独立。
- 本地资料：`research_assets/Appendix.pdf`；工具源码：已安装 Slither/Mythril 检测器与 SmartCheck JAR 规则。
- 当前目录无可用 Git 仓库，采用 `work/stage1-tool-evidence-20261031/before` 备份及哈希比较，不创建或改写 Git 元数据。
- 基线：410 项测试，4 项跳过，其余通过；完整日志存上述工作目录。

## Review Focus

- 版本或实际参数变化时旧 profile 不能仍宣布支持。
- 论文统计、类别映射或单次告警不能推导完整能力表。
- 超时前有效告警不能因运行失败或能力未知丢失。
- 能力来源、路径和原生报告自由文本不能进入严格模型证据。
- 原生类别到 SolidiFI 类别的非一一映射不能伪装成精确区分能力。

## Task 1 三态能力接口和消费者

Files: 新增 `contract_evidence/capabilities.py`、`tests/test_capabilities.py`；修改 `candidates.py`、`evidence_packet.py` 及对应测试。

Interfaces: `build_profile(tool, version, argv_template, claims)` 构造带来源的局部能力声明；`resolve_profile(run)` 返回匹配状态与类别三态；`align_candidates(record)` 消费匹配结果；严格 packet 仅投影安全枚举。

- [x] 先写版本不匹配、参数不匹配、缺类未知、显式不支持、超时仍保留告警、模型边界无自由文本等失败测试。
- [x] 实现 profile 与候选观察，保留来源供本地审计。
- [x] 验证三态进入 packet，并保守处理 SolidiFI 的歧义投影；单标签子集仍保持歧义。

## Task 2 真实工具 profile 与报告规范化

Files: 新增 `scripts/tool_capabilities.py`；修改 `analyzers.py`、`scripts/collect_elsa143.py` 及测试。

- [x] 用真实结构夹具固定采集时 profile 传递、原生类别/规则映射理由、未知及排除记录。
- [x] 依据已安装规则建立正向能力；不存在的映射保持未知。版本、规则文件哈希和调用模板保存在 profile。
- [x] 将采集、归一化、候选与模型边界连通；异常执行与能力分别保留。

## Task 3 本项验收

- [x] 运行相关回归和项目完整测试：部署环境 434/434 通过，无跳过。
- [x] CPU 实际采集一个最小合约：三工具 profile 匹配；Slither/SmartCheck 成功，Mythril 25 秒超时且范围未知；模型调用 0。
- [x] 冻结 143 份记录、429 次工具运行、4,000 条报告只读审计；原输入哈希不变。
- [x] 一次独立代码审阅；两个 Important 及原生相对导入/文本行追踪问题均红绿回归验证；清单和验收记录已更新。
