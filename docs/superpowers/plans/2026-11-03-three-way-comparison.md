# 三方完整报告实验 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 修复可复现的证据问题，并得到本方法、ELSA-OneShot-WI3、Direct-Report 的同条件完整报告对比。

**Architecture:** 保留既有证据推理，新增两个独立基线入口；共用来源、预算账本、完整报告评测。持久化监督器冻结实验后串行执行，禁止覆盖或自动重试。

**Tech Stack:** Python 标准库、现有 jsonschema/transformers/vLLM、既有本地模型。

**Spec:** docs/superpowers/specs/2026-11-03-three-way-comparison-design.md

## Global Constraints

- 使用相同 143 份输入与标签、Qwen2.5-14B、98304/4096/1048576、temperature=0、server seed=42。
- 完整报告评分与全成本；全部失败保留，原始实验不修改。
- 所有实现遵循先观察失败测试再修复；无 .git，使用 work/three-way-20261103/before-manifest.json 比较。
- 主实验不得基于本次真值选择 ELSA 工具或权重。

## Review Focus

- 配置外合法 SWC 不得丢失，同时九类 macro 分母不变。
- 模型失败、截断、未知 usage 和启动中断均保留已发生费用。
- 源码/标签/作者工具路径不能通过 filename 或 metadata 泄漏真值。
- 原加权决策的浮点与平票行为保持；中间投票不得冒充最终报告。
- 全局遗漏与局部实际缺失区分；不把无新增事实当成安全证明。

### Task 1: 完整源码直接报告

Files: 新增 contract_evidence/direct_report.py、tests/test_direct_report.py；历史 direct_baseline.py 保持兼容。

Interfaces: analyze_direct_report(record, tokenizer, model, api_base, total_budget=1048576, context_window=98304, max_output_tokens=4096, timeout=1200, transport=None, labels=None, dry_run=False, on_progress=None) -> result；project_direct_report(row) -> report。

- [x] 写并运行多发现、重复类别、空报告、真值隔离、真实预算、unknown usage、截断和 pending 先落盘等失败测试。
- [x] 只投影 source_material，单请求 schema findings 含 category/evidence/location/reason；所有发现保留独立 ID，失败不伪造已接受发现。
- [x] 运行专项测试与既有 direct/evaluation 测试，保存日志。

### Task 2: ELSA 主论文三工具配置适配

Files: 新增 contract_evidence/elsa_baseline.py（必要时独立 elsa_prompts.py）、tests/test_elsa_baseline.py；作者原始源码保持在 work/three-way-20261103/elsa-audit/author-509c987。

Interfaces: analyze_elsa_report(record, tokenizer, model, api_base, ...与direct相同预算回调..., tool_reports, author_assets) -> result，顶层 findings 和完整 ledger。

- [x] 用作者纯决策函数对照测试投票、空结果、字典序与浮点平票，以及三个输入工具身份。
- [x] 固定三工具 .3/.2/.1 和作者提示/投票上限；所有结构压缩与分类调用走有上限的持久化账本。
- [x] 测试完整源码、无成本未知压缩复用、合法额外 SWC 保留、失败计费及无真值输入。
- [x] 保存逐项适配来源、差异、源码哈希和测试记录。

### Task 3: 结构性错误修复

Files: evidence_reasoning.py/context.py 等以根因复现定位为准；各修复独立 tests。

Interfaces: 原证据协议和运行入口不变，不添加真值条件、不强制最终 verdict。

- [x] 复现完整函数被全包遗漏污染的 control_flow gap；先加局部缺失/其他函数遗漏的正反例。
- [x] 修复编译器已确认 builtin 在表达式与依赖图的矛盾；保留用户自定义同名函数及未确认 legacy ref 的 unknown。
- [x] 专项测试后，对新增漏检、已恢复真值、真实共存和安全对照做配对验证；拒绝不通过的变体并单列费用。v1/v2拒绝，v3通过；19份中18条完整轨迹重放一致复用，c021重新请求，保留全部开发费用。

### Task 4: 统一评分与冻结运行

Files: report_evaluation.py、tests/test_report_evaluation.py、新 scripts/run_three_way_experiment.py 及 tests/test_three_way_experiment.py。

Interfaces: evaluate_reports(records, reports, labels, *, additional_labels=())；额外类别参与 buckets/micro，macro_labels 保持 labels 中的九类。运行器 prepare/start/worker/status 使用新路径，自动保存各臂 report.json 和 comparison.json。

- [x] 测试额外类别/失败/缺报告的统一计分和九类 macro；保持默认调用兼容。
- [x] 实现不可覆盖、输入/设置/源码哈希、pending账本与完整费用校验；三种结果分别投影后用同一 evaluator。
- [x] 全套886项测试、实际direct/ELSA请求、143份结构约束预检查、独立代码审查。
- [x] 冻结并启动全部 3×143 运行；核查首份真实响应与费用。2026-11-03 14:42 UTC启动，目录 three-way143-14b96k-20261103-v3。
- [x] 配置完成后的自动指标、逐例/逐类对照及分析，守候进程不调用模型。
- [ ] 监测完整429份完成，核查最终账本、结果及自动分析。
- [ ] 写三方逐类效果、错误变化、成本与所有协议差异，记录开发用量。

### Task 5: 用户追加的代码清理

- [x] AST 与动态入口审计，区分当前传递依赖和历史入口。
- [x] 删除 6 个无当前调用的旧脚本及 6 个专属测试，共 2,964 行；更新重建入口及历史计划说明。
- [x] 保留仍被当前流程调用的公共函数，原实验冻结源码与结果保持可复算。
- [x] 最终活动 Python 文件 146→144、行数净减少521；删除旧文件总计2964行，全套886项通过。
