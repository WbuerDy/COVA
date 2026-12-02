# 多视图判定与分歧补核

## 按源码操作复核发布结果（2026-11-20）

在前序核验结束后，将类别、源码快照、操作和后果重新对齐。对只获候选投票和静态告警支持的提议，检查相应操作是否有可定位的因果见证。对尚未发布的候选，检查独立源码观察能否与簇内依赖或另一项源码核验指向同一操作。同一行存在并列操作时，仅有行号不足以确定它们相符。每个类别都独立核验，可保留多类或输出空报告。逐份报告在 `refinement` 中记录新增和撤回的类别。

通用发布入口接受现有阶段产物，生成前验证输入哈希、源码快照与上游回执。用 `--output` 生成报告，用 `--verify-run` 在不调用模型的情况下逐份复核。两个冻结数据集的路径和运行命令见[全量复现实验](../work/evidence-refinement-20261120/README.md)。[发布入口](../scripts/experiments/refine_witnessed_report.py)

## 上一版多视图方法与对照

候选阶段提供每份合约待核验的家族清单。严格原生簇核验要求每个见证都有可绑定的 AST 操作和依赖关系。在 SmartBugs 冻结集上，143 个标注中只有 117 个具备这样的操作。为了让其余候选也有源码审查机会，报告保留证据来源，分别记录原生簇见证、完整源码的观察和静态工具的位置。[原生簇核验与覆盖上限](cluster-contract-audit.md)

### 三种观察

1. 14B 读取去注释的源码和候选家族，输出按依据强弱排序的家族。取首项作为这个视图对主要缺陷的意见，空列表允许弃权。
2. 同一个 14B 另读编号源码，独立写下首要失效机制、行号与家族。源码行号必须能解析到封存的源码快照。两种模型观察来自不同提示，使用同一权重，错误可能相关。
3. 对每种家族，统计确实报告过它的不同静态分析器。单工具的重复警告只算一次。支持来源最多的家族均可获得这一票，零来源时静态视图弃权。源码规则与模型提议保留其原有来源。

任一家族获得至少两种视图支持即构成共识。没有共识的合约，模型提出的不同家族进入分歧清单。在“含分歧的报告”中这些项均列出，保留 `agreement` 和 `disputed` 两个字段，供对照。任一工具引用仅证明警告所指的位置。

### 用独立的证据处理分歧

另一轮 14B 从完整源码、实际工具位置、可解析守卫和候选定义提出暂定首诊。这个首诊可以为空。随后将所有候选同时交给模型，与首诊逐项比较。额外材料标明具体来源，例如已核实的存储局部引用、读写关系或环境值的用途。模型可推翻首诊、接受多个独立类别，也可输出空报告。每个正证需说明机制和后果，并引用同一份源码的实际行。未解析的原生工具证据不能借此取得原生簇身份。[源码补证导出](../scripts/experiments/export_family_supplements.py) · [差异质证](../contract_evidence/evidence/model/differential_review.py)

有引文的报告采用两个入选条件。有共识的类别需有快照匹配的源码首诊引文或静态工具位置。无共识的类别只有在独立差异质证中有操作、机制和后果见证，且与模型提议相符，才能进入正式报告。其余分歧保留为待定。同一行代码可以被两个家族合理引用，但属于同一根因的模糊归类不会被当作独立证据。

两个模型各提出一个首诊，单靠这三种视图每份报告最多两类。开启 `--include-independent` 时，还会检查清单中其余家族。差异质证明确认定独立缺陷、且另一次原生簇核验在同一具体操作上也给出支持的家族可以加入，因此完整算法容许三个及以上的类别。[多视图投票与引文](../contract_evidence/evidence/model/multiview_report.py) · [正式报告的证据规则](../contract_evidence/evidence/model/corroborated_report.py)

对多视图提议另有逐类见证对照，每个被提议的家族都接受一次真实 14B 复核。核验器保存对约束的解释及操作和后果的实际源码片段，并标明原生作用域、全源码补证或证据不足。这项结果单独计分。[逐类见证核验](../contract_evidence/evidence/model/candidate_verification.py)

最终发布的每个类别至少有一条完整因果见证。逐类审查在同一个可识别的源码片段给出反证时，相关正证退出，可保留其他位置的独立正证。对于双模型提议的额外独立类别，还要核对两个不同静态工具的原始报告、精确 AST 操作，以及被比较的首诊是否真的在基础报告中。这套规则与运行中的合约 ID、类别标注和分数无关。在本次 32 个额外提议中，只有 c083 的一项获得同一操作上的两种工具佐证。其余 6 项缺少已发布的比较首诊，5 项无法确认相同 AST 操作，20 项缺少两种精确定位的工具来源。[独立发现发布规则](../contract_evidence/evidence/model/independent_release.py)

### 复现

先用 `inspect --cluster-ledger` 导出新数据的候选和材料。封存实验沿用冻结的输入、源码和原生簇账本。以下变量展示了本轮使用的路径。

```bash
py=.venv-vllm/bin/python
model=.models/Qwen2.5-14B-Instruct
old=work/transfer-judgment-20261118
cluster=work/cluster-contract-audit-20261118
diff=work/differential-review-20261118
views=work/elsa80-diagnostics-20261118/fresh
export CUDA_HOME="$PWD/.venv-vllm/lib/python3.12/site-packages/nvidia/cu13"
export VLLM_USE_FLASHINFER_SAMPLER=0
```

143 份差异质证使用封存的第一版 `family-supplements.json`。后续导出的 v2 增加了时间和弱随机性的材料，下面的实测指标对应第一版。新推理的输出路径应指向新目录。差异质证和逐类核验支持将 `--output` 换成 `--verify-run` 重建原始提示并校验结果。多视图入口的 `--mode verify` 从实际 token 回执重建报告。

```bash
$py -B scripts/experiments/run_multiview_report.py --mode run \
  --input "$old/smartbugs-input.json" --sources "$old/source-records.json" \
  --cluster-run "$cluster/inference" --model "$model" --output "$views"
$py -B scripts/experiments/run_differential_review.py --stage lead \
  --input "$old/smartbugs-input.json" --ledgers "$cluster/ledgers.json" \
  --max-tokens 256 --model "$model" --output "$diff/working-diagnosis"
$py -B scripts/experiments/run_differential_review.py --stage report \
  --input "$old/smartbugs-input.json" --primary "$diff/working-diagnosis/reports.json" \
  --supplement "$diff/family-supplements.json" --max-tokens 1536 --model "$model" --output "$diff/full-report"
$py -B scripts/experiments/run_candidate_verification.py \
  --input "$old/smartbugs-input.json" --ledgers "$cluster/ledgers.json" \
  --proposals "$views/reports.json" --model "$model" --output "$diff/candidate-verification"
common=(--input "$old/smartbugs-input.json" --multiview "$views/reports.json" \
  --differential "$diff/full-report/reports.json" --verified "$diff/candidate-verification/reports.json")
$py -B scripts/experiments/resolve_multiview_report.py "${common[@]}" --output "$diff/witnessed"
$py -B scripts/experiments/resolve_multiview_report.py "${common[@]}" \
  --include-independent --output "$diff/witnessed-independent"
$py -B scripts/experiments/publish_independent_findings.py --input "$old/smartbugs-input.json" \
  --stage1 work/candidate-positive-recall-20261118/category-shortlist-final/candidates.json \
  --base-run "$diff/witnessed" --expanded-run "$diff/witnessed-independent" \
  --differential-run "$diff/full-report" --cluster-run "$cluster/inference" --output "$diff/witnessed-release"
$py -B "$diff/evaluate_projection.py" "$diff/witnessed-release"
```

阈值、分歧处理和各对照的定义分别记录在对应迭代的实验约定中。早期方案选择使用过同一 SmartBugs 开发集和旧模型回执，泛化能力需要独立测试。[实验约定](../work/differential-review-20261118/design.md) · [ELSA 计分口径](elsa-paper-evaluation.md)

### 143 份 SmartBugs 开发集合约的结果

最终版在同一份完整报告上检验双 80% 门槛。候选覆盖为 143/143（429 个组合）。额外组合指已有标注之外的报告类别。

| 方法 | 命中标注合约 | 报告组合 | 额外组合 | ELSA 精确率 | ELSA 召回率 | ELSA F1 |
|---|---:|---:|---:|---:|---:|---:|
| 冻结旧版 | 132 | 256 | 124 | 39.39% | 82.54% | 53.33% |
| 严格原生簇报告 | 52 | 99 | 47 | 53.85% | 23.53% | 32.75% |
| 全候选差异质证 | 121 | 361 | 240 | 19.83% | 52.17% | 28.74% |
| 三视图，含全部分歧 | 121 | 162 | 41 | 90.08% | 83.21% | 86.51% |
| 有引文的共识与经差异质证的分歧 | 120 | 161 | 41 | 90.83% | 82.58% | 86.51% |
| 只采用逐类正证 | 94 | 123 | 29 | 93.62% | 64.23% | 76.19% |
| 宽松独立扩展，所有类别须有因果见证 | 122 | 190 | 68 | 69.67% | 80.19% | 74.56% |
| 最终发布，所有类别须有因果见证 | 118 | 159 | 41 | 88.98% | 80.77% | 84.68% |

最终 TP/FP/FN 为 105/13/25。其中 TP 要求只有正确类别。按全部合约－类别组合计算，micro 精确率为 74.21%，micro 召回率为 82.52%，micro F1 为 78.15%。两个口径采用不同的统计单位。

旧报告有 80 份命中标注且多报的合约，最终有 56 份变为完全匹配，11 份仍命中且有额外类别，13 份失去标注类别。原有 132 个标注命中保住 116 个，找回旧漏报 2 个。输出家族数的分布为0 类 4 份、1 类 119 份、2 类 20 份。

全量过程新增 734 次真实 Qwen2.5-14B-Instruct 推理。多视图占 286 次，工具辅助首诊及完整差异审查各 143 次，逐提议见证复核 162 次。原生簇阶段复用另有完整回执的先前实验。所有报告投影都在相同的 143 份上离线评分。

| 标注家族 | 命中 / 标注 | 额外报告 |
|---|---:|---:|
| unchecked_low_level_calls | 49 / 53 | 6 |
| reentrancy | 26 / 30 | 1 |
| access_control | 13 / 18 | 11 |
| arithmetic | 13 / 15 | 3 |
| bad_randomness | 7 / 8 | 4 |
| denial_of_service | 3 / 6 | 4 |
| time_manipulation | 4 / 5 | 6 |
| front_running | 2 / 4 | 2 |
| uninitialized_storage | 1 / 3 | 0 |
| short_addresses | 0 / 1 | 0 |
| SWC-110 | 0 / 0 | 4 |

逐合约的见证、引用和独立扩展的决策理由见[最终报告](../work/differential-review-20261118/witnessed-release/reports.json)。[全量指标](../work/differential-review-20261118/witnessed-release/contract-metrics.json) · [迭代记录](../work/differential-review-20261118/experiment-results.json)
