# 62 份错误分析与证据修复实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 逐份解释最新 143 份实验中的 62 个标签错误，修复可复现的证据提取和补证范围缺陷，并保留真实验证结果。

**Architecture:** 沿用 evidence-only、固定模型和现有标签策略。源码事实进入候选核验，真值仅用于离线评价。修复改变事实或允许的缺口，不替模型指定最终标签。

**Tech Stack:** Python、unittest、Solidity AST、jsonschema、XGrammar、现有 Qwen2.5-14B 服务。

**Spec:** 本次用户要求“找到最新的实验结果，分析错误，62份合约的错误原因，并修改代码继续调整”；最新冻结实验 `experiment_results/smartbugs143-loss-witness-14b96k-20261102-145531`。

## Global Constraints

- 保留旧实验及输入；所有新结果写入新目录。
- 不从 truth、样本 ID、文件名推导预测，不修改 benchmark 标签凑准确率。
- 无报告类别和不一致标签单列；不把弃判改成安全。
- 当前 Git 元数据不可用，保存修改前后哈希及 diff 代替提交。
- 已获用户修改代码和继续调整授权，直接执行修复；模型服务访问按沙箱要求申请网络权限。

## Review Focus

- 时间依赖的提前退出、require 与后续效果；无关分支/函数和循环 break 不外溢。
- 未知保护也必须绑定真正相关函数；调用者、修饰器、授权 setter 仍保留。
- SWC-104 的失败假设不能抹去后续回滚或未解析的真实保护。
- 类型转换与内建哈希要保留参数及不确定表达式，不能用名称臆造语义。
- JSON Schema、原生语法约束和解析器对合法与非法回复保持一致。

### Task 1: 逐项审计

- [x] 合并三个独立只读调查，确保 62 个 ID 无遗漏或重复。
- [x] 每项保留真值、预测、候选、事实/源码依据、根因和后续措施，生成 JSON 与 CSV 报告。

### Task 2: 证据修复

Files: `contract_evidence/evidence_loss.py`, `evidence_grounded.py`, `evidence_grounding.py`; 若真实表达式复现成立，再最小修改 `evidence_packet.py`。

- [x] 添加真实编译器回归测试：时间 guard 后提前 return/throw/require 控制后续付款，记录原实现失败。
- [x] 在 `clock_effects(facts)` 中保守保留同函数、相容分支的继续执行依赖，仍为可能依赖而非损失证明。
- [x] 添加无关函数保护/缺口的协议测试，未知保护与确定保护使用相同作用域，保留合法风险缺口。
- [x] 复现并修复 bytesN 转换和 sha3 内建投影；只识别编译器确认的内建。
- [x] 运行受影响测试、JSON/语法/解析器验证及全量 unittest。

### Task 3: 实验验证与交付

- [x] 对全部143份重建证据，统计受影响的边界及62份错误的修复覆盖；此回放不计为新准确率。
- [ ] 冻结代码、输入和配置，使用原模型对受影响错误及正反控制进行实际推理，记录调用、Token、回退与收益。
- [ ] 完成一次独立代码审查，处理重要发现，整理真实结论及未解决问题。

## 执行记录

- 62份逐例审计在 `work/error-analysis-20261103/all62.csv` / `all62.json`，五组数量精确对账。
- 并行会话的normalization与保护范围修复保留并合并审查。
- 最终代码847项测试通过；143份包/schema重建通过。
- runtime补证容量修复扩大原计划的已验证范围；初始单候选超窗(c023)仍未解决。
- 独立审查发现的补证版本提交时机与partial-AST sha3误识别均经RED/GREEN修复。
- 22份冻结的真实模型验证进行中；完成前不据此宣称全量准确率改善。
