# 工具能力、运行状态与报告规范化

第一项实现对应模型图上层的工具能力与运行状态，不负责新增漏洞发现或候选归并。

2026-10-31 后续类别补充：已接入 SWC-109、SWC-128、tx.origin 的明确原生规则，修复 short_address 严格证据包通路。当前类别表、能力范围、历史标签问题及覆盖缺口见 [SmartBugs 类别验收](smartbugs-taxonomy.md)。下文的第一轮验收数字保留为当时快照。

## 参考依据

ELSA 的本地附录 `research_assets/Appendix.pdf` 展示了 Mythril、Slither、SmartCheck 的组合及各工具实验表现。其工具比较用于确定需要分别记录能力和行为；论文中的命中率、误报率不转换为当前安装版本的支持或不支持声明。论文入口：[ISSTA 2026 作者报告](https://conf.researchr.org/details/issta-2026/issta-2026-research-papers/131/Augmenting-Multi-Technique-Static-Analysis-with-Large-Language-Models-A-Neuro-Symbol)。

当前可执行依据来自本机工具：Slither 的已注册检测器及 ARGUMENT，Mythril 默认注册模块及原生 SWC 元数据，SmartCheck 实际 JAR 中的 XPath 规则。Slither 的规则含义另可核对[官方检测器文档](https://github.com/crytic/slither/wiki/Detector-Documentation)，SmartCheck 规则来源可核对[官方仓库](https://github.com/smartdec/smartcheck)。本地规则原文件、登记文件和版本元数据的路径及 SHA256 均进入 profile，供审计使用。

## 三个层次分别记录

| 层次 | 内容 | 不代表的结论 |
| --- | --- | --- |
| 能力 profile | 某版本、某调用配置下的类别 supported / unsupported / unknown，及其依据 | 不保证每份合约都能检出该类漏洞 |
| 运行状态与范围 | ok / timeout / failed 等，实际调用、可确认的文件范围 | 文件覆盖不等于所有路径覆盖；成功运行不等于安全 |
| 报告规范化 | 原生类别/规则、映射来源、原始报告摘要、文档/报告序号、保留或排除原因 | 工具报告本身不等于漏洞成立 |

新 profile 是部分能力表。未列类别为 unknown；类别映射、未报警、缺少规则记录、论文统计均不能产生 unsupported。显式不支持须有版本化明确说明或配置排除依据。当前自动库存只建立可核实的正向声明，其他类别未知。修改了尚不支持解析的检测器选择参数时，自动库存保持未知。

profile 绑定工具、实际版本元数据及调用模板。版本、工具或实际参数不匹配时全部回到未知，不回退到旧 supports 的肯定声明。真实采集保留失败前有效告警；工具超时即使具备能力，也不宣称已完成相关分析。

为兼容旧的显式配置接口，未提供 profile 的 `supports` 列表仍按旧接口视为调用方声明的完整列表；真实三工具采集改用部分 profile，`supports` 保持 null。新的配置应优先使用 profile。

## 当前本地可核实的部分库存

| 工具版本 | 可核实的 SWC 类别 | 说明 |
| --- | --- | --- |
| Slither 0.11.5 | 104、105、107、116、120 | 经已注册规则和已审查映射确认的 5 类，非完整能力清单 |
| Mythril 0.24.8 | 101、104、105、106、107、110、112、113、114、115、116、120、123、124、127、132 | 默认注册模块声明的 16 类；能力不保证限时执行完成 |
| SmartCheck npm 2.0.1 | 104、116 | 实际 JAR 中经已审查映射确认的 2 类，非完整能力清单 |

SWC-104 到 SolidiFI 两个原生类别不是一一映射。该宽类别的检测能力不能成为精确区分两个原生类别的能力声明，即使当前只选择其中一个标签，也保留 unknown。

## 输入、模型边界和审计

`contract_evidence.capabilities.build_profile(tool, version, argv_template, claims)` 产生 profile；`resolve_profile(run)` 检查匹配情况。`scripts.collect_elsa143.local_tool_specs()` 根据本地实际版本和规则自动接入，不从真值或历史模型预测推断能力。

每次新采集的 `tool_runs[].finding_audit` 记录解析与规范化期间每条原始输入的文档序号、报告序号、输出行、摘要及去向。合法报告的 `evidence[].normalization` 记录原生类别、detector、映射来源、目标类别筛选状态和原始位置。对于 JSON 文档，output_line 是文档起始行，input_index 定位该文档内的原始报告；JSONL 和 SmartCheck 文本记录实际起始行。无效 JSON 行记录为不可解析输出，不冒充一条已识别的漏洞报告。

这些溯源信息只在本地使用。模型证据包只接收类别和三态枚举，不携带原始工具说明、路径、版本命令文本、profile 来源或源码。空候选、未知能力和沉默均不能据此判断安全。

历史冻结输入没有新 normalization 字段时明确记录 legacy_missing。只读验收可以在内存副本中匹配已有版本和调用参数，不能把现在的解析或能力信息改写为过去已保存的记录。

## 验收与范围

本项验收见 `work/stage1-tool-evidence-20261031/acceptance.txt`。完整模型的 Precision、Recall、F1 和成本变化需要后续阶段实验；本项未做新的模型推理。旧源码输入路径的恢复说明仍按旧 supports 接口解释，当前不恢复或扩展该路径。
