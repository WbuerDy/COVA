# 候选级联合裁决 Implementation Plan

> **For agentic workers:** Use the dispatching-parallel-agents workflow for the independent candidate and context modules, with test-driven development and a whole-change review.

**Goal:** 使代码与导师汇报及模型图一致：能力感知候选、共享安全上下文、总预算补证、单标签或未完成结果。

**Architecture:** 保留已有索引和五种离线对照；新增独立的候选、共享上下文、运行控制模块，由 CLI 串联。工具与模型是边界依赖，单元测试使用真实本地源码及可控响应；生产只接受真实分词器。

**Tech Stack:** Python >=3.10；标准库核心；本地 transformers tokenizer；兼容 chat completions 的显式模型端点。

**Spec:** `ELSA_研究动机与两项创新_导师汇报.md` 第四节与 `模型图.pptx` 第 1 页。

## Global Constraints

- 不按票数、固定权重或工具沉默判断安全；失败前的有效告警保留。
- 不可靠位置或不同触发条件不强行归并；源码与依赖按文件和快照追溯。
- 源码保护条件必须保留顺序、范围及不确定性；摘要不把前提当作已执行检查。
- 每次调用计入完整输入与输出；补证、重试、最终分类共享总预算，未知用量立即停止。
- 不截断关键条件来满足窗口；使用完整候选分组，无法容纳则未完成。
- 原始数据、本地模型与环境保留。旧实验/重复压缩数据及日志归档到 `/tmp` 并留下清单。
- 当前沙箱 `.git` 为空只读目录；直接编辑共享工作区，无法提交或创建 worktree；修改前源码已备份。

## Review Focus

- 运行超时同时存在可定位告警：保留告警且状态不变成正常。
- 同一个调用的不同漏洞类型/触发条件：不能合并成一个假设。
- 继承和依赖文件中的同名 modifier：保留来源并将歧义记入缺口。
- 模型省略候选、伪造引用或要求无关补证：不得进入最终分类。
- 未知用量、截断、服务端超限及最终分类预留：停止且不给类别。

## 接口约定

输入沿用 `source/evidence`；新增 `filename`（默认 `contract.sol`）、`dependencies: {文件名: 源码}`、`tool_runs`。证据 `file` 默认主文件，snapshot_id 必须匹配对应源码。工具运行对象为 `id/tool/status/supports/scope`；supports 为显式类别列表，scope 可为 `{files:[...]}`，不完整能力与范围不自行推定。

`candidates.align_candidates(record) -> dict` 返回：
- `files: {path: {source, snapshot_id, index, integrated}}`
- `candidates: [{id, category, file, anchor_ids, record_ids, alignment, trigger, state_variables}]`
- `risk_evidence: [{id, source, category, polarity, claim, file, anchor_ids, location_status, diagnostics}]`
- `tool_runs`, `tool_matrix: {candidate_id: [工具观察对象]}`, `diagnostics`。

`context.build_shared_context(aligned) -> dict` 返回：
- `code: [{id,file,start,end,lines,text}]`（同一个源码区间唯一）
- `guards`, `summaries`, `state_relations`（均含 id 和源码引用，保留保守状态）
- `bindings: {candidate_id: {code_ids,guard_ids,summary_ids,state_relation_ids}}`
- `missing: [{id,candidate_id,kind,detail,...}]`，`limitations`。

`context.select_context(context, candidate_ids, extra_code_ids=()) -> dict` 返回完整绑定子集，额外代码 ID 必须来自同一个上下文目录。

`workflow.analyze(record, tokenizer, model, api_base, total_budget, context_window, max_output_tokens=1024, max_rounds=2, timeout=120, transport=None, labels=None, dry_run=False, on_progress=None) -> dict` 返回候选、共享上下文、逐次调用账本、核验记录、prediction 或明确的 incomplete/failed 状态；落盘使用回调记录每次调用前的 pending 状态。

## Tasks

- [x] 1. `candidates.py` / `analyzers.py` 与测试：工具能力/状态规范化，保守候选对齐；显式配置的多工具命令收集，不运行 shell，保留部分告警。先测超时、沉默、类别/位置歧义，再实现。
- [x] 2. `context.py` 与测试：完整函数/修饰符、依赖来源、库的条件化摘要、状态读写关系、缺口与绑定。先测嵌套 modifier 顺序、库前提和多文件歧义，再实现。
- [x] 3. `workflow.py` 与测试：全输入 token 检查、候选分组、核验/补证 JSON 验证、最终分类预留、超时和未知用量停机、无漏洞类别。先测预算边界和未完成路径，再实现。
- [x] 4. CLI/examples/schema/evaluation：新增 collect/inspect/analyze 入口；支持可配置标签与 no_target；保留旧对照，防止跨协议比较；README 说明方法映射和运行命令。
- [x] 5. 清理、全量回归、真实本地分词器 dry-run、独立代码审查；记录实测结果和未运行的外部实验。

验证命令：`python3 -B -m unittest discover -s tests -q`；所有测试通过后运行 CLI 示例，dry-run 必须为零模型调用。不以本地功能测试宣称准确率提升。

## Progress

- Baseline: 37 tests passed. 源码备份：`/tmp/elsa-before-joint-20261029.tar.gz`。
- Pre-flight: Task 1 → 2 使用上述 aligned 接口；Task 2 → 3 使用 select_context；Task 3 → 4 使用 analyze；接口字段固定，新增字段允许。

- 2026-10-29: 113 regression tests pass; independent review findings fixed and re-reviewed. Added auditable 143-record import after user requested a real 7B experiment. Code/data/config frozen under experiment_results/joint-7b-143-20261029.

- 额外实验任务：本地 7B 服务已启动，143 份批次已进入真实推理；结果与自动汇总脚本在 experiment_results/joint-7b-143-20261029，运行期间不修改冻结算法。
