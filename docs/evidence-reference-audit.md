# 可判定性参考与配对诊断

目标是减少在授权源码/上下文内本可正确判断的未决，保留真正缺少决定性依据的未知。范围沿用 `smartbugs-elsa-legacy-union-v1` 的九个评测家族和已登记原生机制。

`scripts/audits/audit_evidence_reference.py` 是离线工具，不参与推理、训练或补证排序。它核查文件、引用、目标身份及审查记录的一致性，不能证明审查结论、审查者身份、项目独立性或泛化质量。输出始终保留 `eligible_for_full_run=false` 和 `semantic_truth_verified=false`。

## 使用

```bash
.venv-train/bin/python -B scripts/audits/audit_evidence_reference.py \
  --reference work/decidability-reference-20261115/inventory/review-queue.json \
  --output work/new-reference-audit.json
```

配对诊断同时提供 `--baseline baseline.json --current current.json`。输出路径必须不存在。`--root` 默认仓库根目录，限定素材文件的相对路径；不能通过绝对路径、`..` 或符号链接读取根目录外文件。命令记录输入文件哈希，并重新检查参考中的源文件和审查文件哈希。

## 参考结构

顶层固定为 `schema=evidence-reference-v1`、`family_policy`、`sources`、`artifacts`、`cases`、`links`。源文件与离线审查材料使用独立列表，每项为 `{id, path, sha256}`；路径相对于根目录，摘要针对实际文件字节。

每个 case 必须具有以下字段：

- `id`、`category`：预先固定的目标身份和原生机制。历史混合 `benchmark_other` 不能代替具体机制。
- `materials`：授权源文件 ID；`operations`：`{id, source_id, start_byte, end_byte}` 列表，使用 UTF-8 字节半开区间；`assumptions`：明确的环境前提。
- `project_key`（可空）、`lineage_keys`、`split`：声明的项目/谱系和 train/development/confirmation/excluded/unassigned。声明不等于独立性验证。
- `world_truth`：supported/refuted/null；`decidability`：resolvable/genuinely_insufficient/unreviewed；`review_artifact_id`：已完成外部审查的记录 ID，可空。

未定位、未审定的原始标注可以保留空 operations 和 null truth；不能因此推断为安全或真正不足。审查草稿、源代码观察和条件性分析放在单独的提案文件中，不填入已审定参考字段。

`scope_digest(case, sources)` 只绑定目标 ID、机制、授权源码、操作和假设，排除答案与审查信息。修改源码、操作或假设必须重新审查，不能沿用旧记录。

审查记录是 UTF-8 JSON，固定字段为 `schema=evidence-reference-review-v1`、`case_id`、`scope_sha256`、`world_truth`、`decidability`、`reviewer`、`generator`（可空）、`output_blind=true`、`method`（source_review/execution_trace/mixed）、`rationale`、`premises`、`operation_ids`、`missing_premises`、`alternatives`。

审查者与生成者的声明身份必须不同。非空世界真值必须有前提和目标操作依据；否定论证必须覆盖全部目标操作。可判定参考不能带未解决的决定性前提。真正不足必须明确缺失前提，并分别说明可能支持与否定的补全（`{verdict, explanation}`）。工具只检查这些记录的结构与绑定，不通过文字或元数据自动验证论证正确。

项目连通组结合声明的项目/谱系、目标源文件相同字节摘要及显式 links。显式关系为 `{left, right, kind, artifact_id}`，kind 可为 fork/repair_pair/near_clone/shared_component/derived_from。传递闭包跨越已分配集合会报告冲突；没有发现冲突不等于排除了近克隆、共享组件或项目别名。

## 诊断口径

预测文件是 `{case_id, scope_sha256, verdict}` 列表，verdict 为 supported/refuted/insufficient/unfinished。它应来自已通过正常运行校验的判定及事先冻结的目标匹配。缺失行记 unfinished 并报告协议缺口；新 ID、重复或摘要不匹配直接报错。不能借助本工具反过来生成模型答案。

配对分母是独立声明为可判定、且基线仍不足/未完成的全部固定目标。正确支持/否定才获得解决信用；错误强判不计改善。另报全部基线未决的描述性解决率、可判定集剩余不足和未完成、真正不足的保留及无依据确定判定、原正确结论保持率和完整迁移。

P/R/F1 对全部预定目标计分，真实正例上的弃权与漏跑仍为漏报，负例弃权不作为明确正确否定。世界金标不齐时不提供完整目标集 P/R/F1；零分母记 not_applicable。每族和九族 macro-F1 单独报告，缺少可计算类别时不填满分。

这里的匹配单位是 **固定的源码目标案例**，不是完整合约报告：模型额外告警、候选生成与真实漏洞位置匹配仍需要独立的端到端评测。本工具不会把目标子集分数宣称为整个数据集或新项目的性能。

原始审计源码可能包含 SWC/漏洞标签注释。当前队列仅供审查；未来模型输入必须经过单独的标注泄漏检查，并保留中性化版本与原始操作位置的可核对映射。不得直接把审计报告、答案、修复说明或参考包放进确认集输入。
