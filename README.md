# ELSA：合约候选与证据核验

本项目面向 Solidity 合约，将静态工具告警与可选的小模型候选对齐到源码操作，再由大模型结合程序事实、保护条件和按需补证进行逐候选核验。保留未决、失败和调用成本，输出经核验支持的发现供评测。

**首次使用请从[实验复现与代码导读（REMADE.md）](REMADE.md)开始。** 可先用一份合约查看候选，再用发布包离线重建四集报告、核对主表。

三个数据集与 ELSA 论文及本地适配版的比较、两项方法贡献和模型角色入口见[结果、创新与代码仓库](docs/elsa-comparison-and-repository.md)。各模块的职责见[代码目录](docs/code-structure.md)。

## 当前实验状态

2026-11-28，固定 `proposals-revised` 为当前对照版本。SmartBugs、SolidiFI（含 TOD）、SE-Case 和 SE-Audit 共 693 份合约，均使用相同的发布规则和 ELSA 合约级评分。该版本在比较历史分数后选定。[四集主表](docs/four-dataset-evaluation-plan.md#论文主表) · [评分、发布代码和报告哈希](work/proposals-revised/main-table-elsa.json)

2026-12-01，四集已完成本地 14B 的作者方法集成和源码直测。两项对照使用同一批合约，集成实验另列三工具完整成功子集的分数。[集成全量结果](work/elsa-cot-wi3-14b-20261128/ensemble-fresh-results.md) · [源码直测](work/direct-14b-t1-four-20261201/results.md)

11 月 20–24 日的逐轮开发结果、模型消融与 DAppSCAN 试验已归入[历史实验记录](docs/experiment-history.md)。

<a id="category-shortlist-v1"></a>

### 候选类别固定版 v1（2026-11-18）

证据选择使用 `category_candidates`。在固定的 143 份合约和已封存的模型候选池上，v1 保留 429 个“合约－类别”组合，平均每份 3.00 类，143 份均覆盖已有标注。运行 `inspect` 时通过 `--candidate-pool-dir` 指向 `work/neural-recall90-20261117/experiment-v3/pools/sft_recovery`。同批输入仅用工具报告和源码规则时覆盖 140 份。[逐合约名单](work/candidate-positive-recall-20261118/category-shortlist-final/candidates.json) · [指标](work/candidate-positive-recall-20261118/category-shortlist-final/metrics.json)

[版本归档](releases/category-shortlist-v1.tar.gz)包含当时的源码、封存输入、模型候选池、标注和结果。下列命令在独立目录中回放，逐字节核对候选文件，并核对全部指标字段。

```bash
sha256sum -c releases/category-shortlist-v1.sha256 &&
replay_dir=$(mktemp -d) &&
tar -xzf releases/category-shortlist-v1.tar.gz -C "$replay_dir" &&
(
  cd "$replay_dir" &&
  python3 -I -B scripts/experiments/evaluate_category_candidates.py --shortlist --output replay &&
  cmp replay/candidates.json work/candidate-positive-recall-20261118/category-shortlist-final/candidates.json &&
  python3 -c 'import json, pathlib, sys; a, b = (json.loads(pathlib.Path(p).read_bytes()) for p in sys.argv[1:]); sys.exit(a != b)' \
    replay/metrics.json work/candidate-positive-recall-20261118/category-shortlist-final/metrics.json
)
```

### SmartBugs 候选后的 14B 核验

新增的闭环核验入口支持从冻结候选直接派单，也能逐项质证已有 14B 报告。每次接受类别均保存同簇的操作、失效机制与后果引用。[创新点二的算法、命令与开发集验证](docs/cluster-contract-audit.md)

14B 先读完整源码，写出操作、后果和行号，再用对齐到源码位置的证据核实每条观察并归类。独立的首选判断和完整候选排序可以提出补充类别。逐类核验先检查源码和编译器关系，对仍有分歧的首选类别再核对源码摘录。最终报告保留所有得到支持的类别，其他原始候选保存在 `unconfirmed`。

冻结的发布基线在同一批 143 份 SmartBugs 合约和 429 个候选组合上，实际调用本地 Qwen2.5-14B-Instruct 625 次。下表按 ELSA 合约级口径计分。额外类别按每份合约已有标注统计。[逐合约评分](work/transfer-judgment-20261118/smartbugs-release-metrics.json) · [源码审查及引用](work/transfer-judgment-20261118/smartbugs-end-to-end/reports.json) · [最终判断](work/transfer-judgment-20261118/smartbugs-release/reports.json)

| 14B 核验方式 | 命中标注的合约 | 额外类别组合 | 精确率 | 召回率 | F1 |
|---|---:|---:|---:|---:|---:|
| 直接读取源码与候选 | 126/143 | 170 | 20.63% | 60.47% | 30.77% |
| 上一版逐类摘录核验 | 128/143 | 152 | 37.50% | 76.19% | 50.26% |
| 源码观察、独立排序与分歧复核 | 132/143 | 124 | 39.39% | 82.54% | 53.33% |

本轮在同一开发集上比较了多种提示和判定方式。最终有 52 份完全匹配，80 份命中标注并带有额外类别，11 份漏掉标注。跨数据集表现仍待验证。

下列命令在仓库的本地 vLLM 环境中运行冻结的 SmartBugs 输入，两个输出路径均须为新目录。

```bash
export VLLM_USE_FLASHINFER_SAMPLER=0
export CUDA_HOME="$PWD/.venv-vllm/lib/python3.12/site-packages/nvidia/cu13"
review_data=work/transfer-judgment-20261118
.venv-vllm/bin/python -B scripts/experiments/run_factual_review.py \
  --input "$review_data/smartbugs-input.json" --model .models/Qwen2.5-14B-Instruct \
  --output work/smartbugs-factual-rerun
.venv-vllm/bin/python -B scripts/experiments/confirm_ranked_candidates.py \
  --input "$review_data/smartbugs-input.json" --records "$review_data/source-records.json" \
  --source-review work/smartbugs-factual-rerun --model .models/Qwen2.5-14B-Instruct \
  --output work/smartbugs-final-rerun
```

其他数据可用 `python -m contract_evidence inspect --records records.json --judgment-cards --output review-input.json` 生成材料，将同一份 `records.json` 传给排序入口。类别释义可用 `--judgment-definitions` 提供。核验器检查源码快照，每轮保存模型版本、提示摘要、原始回答和引用。标注仅在离线评分时使用。

### 历史实验

SmartBugs 20 份试跑与小模型补证训练的完整过程、停止原因和产物索引见[历史实验记录](docs/experiment-history.md)。

## 已实现的处理流程

1. **采集与来源记录**：读取完整源码、依赖、工具运行状态与原始告警；工具失败、超时和未映射报告保留在审计材料中。
2. **候选生成与对齐**：将工具字节范围、行列或具有完整来源绑定的 PC 映射到 AST 与函数，按具体 Sink 或有见证的依赖关系归簇；保留类别专属核验视图、多工具分歧及结构盲区。
3. **构建程序证据**：定位具体操作、函数、修饰符、状态与调用关系；按可验证前提提取检查、算术和失败路径等事实。
4. **联合核验与补证**：候选共享上下文并按容量分组；`grounded_evidence_v2` 模式使用带标识的结构化证据，按具体缺口补充本地事实。
5. **保留结果并评测**：分别记录 `supported/refuted/insufficient`、未完成状态、原始回复和账本；完整报告评测使用全部有效支持发现。

证据核验模式中的完整源码保留在本地构建与审计阶段；通用 `analyze` 命令另提供源码联合核验流程。小模型输出始终是待核验假设，生成文字不会直接变成已证明的事实。

## 代码与资料布局

| 路径 | 用途 |
| --- | --- |
| [contract_evidence/](contract_evidence/) | 候选、源码索引、程序关系、证据协议、推理与评测实现 |
| [scripts/](scripts/) | 静态准备、模型训练/候选预测、实验冻结与离线评测入口 |
| [tests/](tests/) | 单元及集成回归；固定资料位于 `tests/fixtures/` |
| [examples/](examples/) | 通用 CLI 输入、标签及协议示例 |
| [datasets/](datasets/) | 原始及准备后的数据；评测标签与模型输入分离 |
| [ELSA-main/](ELSA-main/) | 保留的作者实现与基线模板 |
| [research_assets/](research_assets/) | 论文、上游资料及研究依据 |
| [docs/](docs/) | 方法、协议和评测说明 |
| [releases/](releases/) | 带校验和的候选回放包和四集主表回放包 |
| [work/](work/) | 实验报告、运行协议、冻结输入、回执与评分 |
| [experiment_results/](experiment_results/) | 旧实验输出和运行日志 |
| `.models/`、`.venv-*/`、`.local-runtime/` | 本地模型、隔离环境与静态工具 |

核心入口为 `python -m contract_evidence`；安装后的命令名为 `contract-evidence`。`execution.py` 保留同一 CLI 的兼容入口。

当前[语义锚点候选对齐](docs/semantic-anchor-alignment.md)默认使用可配置的3跳依赖范围，输出 CONSENSUS、CONFLICT、BLIND_SPOT 等元数据及后续核验路由计划。SmartBugs 验证限定候选定位、归簇和证据合理性，复用已有工具报告，不启动整体漏洞判定或模型实验。

源码按职责划分为17个功能子包；脚本分为数据、静态分析、工具后端、训练、实验、审计和运行管理7组，测试按对应功能分类。目录归属和当前命令见[代码结构](docs/code-structure.md)。重复实现的合并与原文件备份见[清理清单](docs/cleanup-manifest.json)。历史协议保留各自行为，旧导入名通过集中兼容机制访问同一份实现。

## 本地检查与零调用示例

从仓库根目录使用现有 `.venv-train`。以下测试与帮助命令不调用模型；部分集成测试需要已安装的本地 Solidity 编译器和固定测试资料。

```bash
CUDA_VISIBLE_DEVICES='' PYTHONDONTWRITEBYTECODE=1 .venv-train/bin/python -B -m unittest discover -s tests -t . -q
.venv-train/bin/python -B -m contract_evidence --help
.venv-train/bin/python -B scripts/experiments/run_small_large_evidence.py --help
.venv-train/bin/python -B scripts/experiments/run_smartbugs_evidence.py --help
.venv-train/bin/python -B scripts/audits/evaluate_supported_reports.py --help
```

通用 CLI 可先构建候选与共享源码上下文，无需模型服务：

```bash
.venv-train/bin/python -B -m contract_evidence inspect \
  --records examples/joint_contract.json \
  --output work/readme-inspection.json
```

使用已有本地分词器检查示例的单次容量及累计预算，仅生成计划：

```bash
.venv-train/bin/python -B -m contract_evidence analyze \
  --records examples/joint_contract.json \
  --tokenizer .models/Qwen2.5-14B-Instruct \
  --model Qwen2.5-14B-Instruct \
  --total-budget 65536 --context-window 98304 --max-output-tokens 4096 \
  --dry-run --output work/readme-demo-plan
```

输出文件或目录须使用新路径，已有结果不覆盖。`--dry-run` 读取分词器并准备输入，不加载推理权重或发送模型请求；CLI 不自动启动服务。

## 专用入口与输入约定

| 入口 | 行为 |
| --- | --- |
| `collect` / `inspect` / `analyze` | 显式工具采集、候选检查、通用联合核验 |
| `prepare` / `predict` / `evaluate` / `compare` | 预算化输入准备、单次预测及标签评测接口 |
| `scripts/analysis/prepare_compiler_ast.py` | 使用本地编译器准备来源绑定的 AST |
| `scripts/training/predict_small_candidate.py` | 使用指定本地基础模型/适配器生成候选，属于实际模型运行 |
| `scripts/training/train_small_candidate.py` | 显式启动本地 LoRA 训练 |
| `scripts/training/prepare_evidence_rl.py --task-mode packet` | 核验准入、源码绑定、许可及既有暴露后，冻结源证据包任务到新目录；static/completion保留为辅助或历史入口 |
| `scripts/training/train_evidence_completion.py` | 支持完整示范SFT或继承既有adapter，采样真实多步检索轨迹执行GRPO；支持匹配SFT control和CPU `--dry-run` |
| `scripts/experiments/run_small_large_evidence.py` | 校验已生成的小模型工件，合并候选并调用证据核验器；支持 `--dry-run` |
| `scripts/experiments/run_smartbugs_evidence.py` | 冻结输入、代码、配置和账本，执行登记的证据实验 |
| `scripts/audits/evaluate_supported_reports.py` | 对兼容的冻结实验离线评测，不调用模型 |
| `scripts/audits/validate_candidate_alignment.py` | 使用已有 SmartBugs 源码与工具报告验证候选对齐和标注位置覆盖，不调用模型或重新运行分析器 |

小模型协同入口需提供 `--record`、`--prediction`、精确模型/分词器身份及新输出路径；微调工件还需匹配的 adapter。`--dry-run` 保留此前已发生的小模型成本，不产生新的核验调用。详见[小模型训练与协同](docs/small-model-training.md)。

示例输入见 [joint_contract.json](examples/joint_contract.json)。主字段为 `id/source`，可附带 `filename/dependencies/compiler_ast/evidence/tool_runs/upstream_cost`。`truth` 仅供评测，不进入提示。

告警通过文件名、UTF-8 源码哈希和操作位置绑定；显式摘录使用字符区间 `[start,end)`，必须逐字匹配。无法定位的候选保留诊断，不凭类别猜测位置。工具能力与覆盖范围未声明时保持未知。

## 证据、预算与评测边界

- `supported` 需要匹配该候选主张的风险依据；`refuted` 需要适用于对应操作及前提的保护依据；`insufficient` 表示缺少决定性依据，不是安全标签。
- 工具沉默、未报类别、检查语句或锁的存在都不能单独证明安全；源码局部性质、部署路径可达性和历史损失属于不同主张范围。
- 编译器/求解器证据只覆盖已建模的有限关系。任意路径、动态分派、复杂别名、汇编及完整可利用性不在一般证明范围内。
- `--context-window` 约束单次完整输入与输出预留；`--total-budget` 约束每份样本累计成本。协同流程另保留已发生的小模型成本，不伪装成零成本静态输入。
- 请求发送前写入 pending 账本。中断、未知用量、截断或身份不匹配保留失败状态；未知调用不自动重试，失败样本不从评测分母删除。
- 完整支持报告与失败视为空报告的保守口径分开统计；历史主类别选择与完整发现报告不能混为同一指标。
- SmartBugs 143 份已用于多轮开发分析，应视为开发回归。源码范围审查及本地对照不是独立 gold，也不能自动产生“可消除证据不足”分数。

九类家族映射与 `benchmark_other` 的含义见[SmartBugs 分类规范](docs/smartbugs-taxonomy.md)；合约级 P/R/F1 与论文复现边界见[报告评测说明](docs/elsa-paper-evaluation.md)。

## 方法文档

- [工具能力与报告规范](docs/tool-capabilities.md)、[候选对齐](docs/candidate-alignment-stage3.md)、[程序事实](docs/program-facts-stage2.md)
- [因果证据推理](docs/causal-evidence-reasoning.md)、[定向证据复查](docs/selective-evidence-rechecks.md)、[重入主张协议](docs/reentry-claim-protocol.md)
- [静态确认与来源](docs/reference-static-confirmation.md)、[算术确认](docs/native-arithmetic-confirmation.md)、[重入确认](docs/native-reentry-confirmation.md)
- [可判定性参考审计](docs/evidence-reference-audit.md)：离线一致性审计，不认证语义真值或项目独立性

研究资料、作者源码、模型与数据继续保留。旧实验清理及小份源码备份的位置以[清理清单](docs/cleanup-manifest.json)为准。
