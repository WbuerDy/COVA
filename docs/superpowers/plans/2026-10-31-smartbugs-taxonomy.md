# SmartBugs 类别与 SWC 对齐实施清单

> **For agentic workers:** Use executing-plans for inline execution; review the completed change with requesting-code-review.

**Goal:** 按用户要求补齐 SmartBugs 类别语义，接入 SWC-109、SWC-128 和独立短地址标签。

**Architecture:** 将原生规则映射集中定义，能力表仍以已安装、已启用规则为依据。SmartBugs 大类到 SWC 为语义对应表，不执行一对多候选扩增，不自动用真值决定报告类别。benchmark_other 仅保留历史兼容。

**Tech Stack:** Python 标准库、unittest；本机 Slither 0.11.5、Mythril 0.24.8、SmartCheck 2.0.1。

**Spec:** docs/superpowers/specs/2026-10-31-ppt-aligned-refactor-design.md，当前用户补充要求。

## 约束与验收

- 不新增漏洞发现规则，不重启模型或实验；只做 CPU 静态验收。
- 模型只收到结构化证据。类别支持不代表工具能检出，更不代表候选成立。
- 保留旧数据和指标；标签修订只生成本地审计建议，不覆盖真值。
- 短地址无专用 SWC 时使用现有 short_address；无原生规则则如实报告覆盖缺口。
- 拒绝服务需区分 SWC-113 与 SWC-128；不能把所有循环/高 Gas 警告都认作 SWC-128。

## 当前一项的实施步骤

- [x] 写失败回归：新类别贯通报告、候选、证据包；短地址不泄漏源码；无报告不生成候选。
- [x] 统一工具映射与类别定义，Slither uninitialized-storage → SWC-109，SmartCheck SOLIDITY_GAS_LIMIT_IN_LOOPS → SWC-128；补充明确的 tx.origin → SWC-115。
- [x] 运行 CPU 原生正反样例，记录真实能力、告警和空白；核对原始 SmartBugs 标注及历史标签。
- [x] 生成大类/SWC/工具对应文档、独立新版 labels 配置、标签审计表。
- [x] 完成测试与独立审查，明确已支持项和仍缺规则的短地址项。

## Review Focus

短地址标签与任意字符串隔离；无规则不声明支持；未初始化状态变量不混入存储指针；普通优化告警不映射 DoS；旧 benchmark_other 不按真值或文件名自动拆分。

## 实施记录

新增 8 项回归；首次专项测试暴露短地址 allowlist 拒绝及新规则 unknown，修复后 14 项专项通过。首次完整测试出现旧默认标签数量 9→11 的兼容性失败，已恢复全局默认，改为显式新版标签配置；最终完整测试 442/442 通过。四个原生正反样例通过，模型调用 0。生产代码独立审查无问题；文档、配置、143 份哈希及六项标签建议的独立复核亦无问题。

范围仍在第 1 项。short_address 完成的是类别通路，专用原生检测规则尚待确认；SWC-128 数组清空形式的覆盖也未完成。访问控制旧标签需逐例复核，未生成新的正式数据集真值。
