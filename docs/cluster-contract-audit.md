# 创新点二 · 基于对齐簇作用域与操作—后果契约的闭环核验

创新点一给出合约的候选类别。创新点二保留这份清单，逐类回答两个问题：已有结论引用的是哪个操作？被初判遗漏的候选，是否有独立审查所需的程序证据？审查单位为同一源码快照中的「类别、原生对齐簇、AST 操作」。每个类别可以有多个簇，任一簇取得完整见证即可进入严格报告。

### 1. 用同一份簇账本检查引用、派发补核

从 `semantic_alignment.groups` 取原生簇 ID。工具报告通过原始位置和类别归属绑定，源码规则和模型提议通过相同 AST 位置或已解析的有向依赖路径绑定。候选池中的条目需要回溯到原生簇。每个绑定都保留来源，簇中其他家族的工具结果不能充当本家族的换证锚。已解析的简单状态槽读写可以扩大取证范围。读写同一存储声明本身不能确定不同调用的执行顺序。候选与原生 sink 本来就是同一节点时，记录零跳路径。

每个候选只在其簇内检索。作用域包括已经核验的位置、可达 sink 的所属函数、限定跳数内的依赖节点及已解析的跨函数关联位置。作用域用于定位。要支持因果结论，还要将引用绑定到具体操作、相应的编译器守卫或依赖路径。来自不同簇的两段代码不能拼成一个见证。跨文件位置用文件别名和同一快照的全局行表定位。

- 对已有报告逐条处理初判引用。其操作与后果的行号须同时落在至少一个对应簇内。关系解析不全时单独记录未绑定。即使原引用失效，类别仍有机会通过另一个真实工具锚核验。
- 对尚未报告的候选，逐个满足「本类可绑定的 AST sink 与路径」的簇派单。调度无需初判映射或 Top-1 排名。缺簇、缺 sink 的候选仍留在账本中，可区分无工单与模型审查后未支持。

### 2. 每次接受结论都保存操作—后果见证

14B 收到该簇的编号源码、类别定义、提议操作、已解析关系、可用守卫以及相应的初判观察。模型选择操作并给出失效机制与安全后果，分别引用源码。程序核对操作身份、行号、源码与连接关系，并把引文及关系保存在报告中。对访问控制，模型需说明哪个主体能执行哪项本应受限的操作。对运算、调用结果和顺序类问题，则检查相应的错误计算、处理逻辑或依赖后果。若操作带有已知守卫，模型需绑定其中与所述后果最相关的条件，并解释谓词约束的主体或操作数、保护是否有效。只复述操作源码、认定守卫有效或自认无法判断其作用的回答不能确认类别。若该操作没有已解析的守卫，仍可按实际源码核验其内在计算或依赖后果。类别语义是否成立仍是模型判断。

例如，c001 中 L19 的函数名观察不能凭借 L94 的日志写入支持越权结论。c143 的 L30 条件和 L31 转账可以关联。冻结依赖图没有 L30 到 L31 的原生控制边，编译器语法上下文另行确认了前置检查。两行关联只解决引文位置，模型还需说明该条件对该操作究竟提供了什么保护。

### 3. 原引用失效后回到工具锚换证

当初审没有支持某类时，按候选关联的、尚未完成独立质证的工具 sink 分别复核。每张换证工单只提供一个锚及其所属簇，重新判定操作、机制和后果。通过时以新见证出具结论，并保留原引用的审查记录。来源仅为模型提议的锚可以触发初审，不能取得工具锚身份。对已被明确反驳的同一操作避免重复派单。

最终输出 `retained`、`rejected`、`pending`。严格报告只读 `retained`。所有可用工具锚审完且无可采信见证的类别可被驳回，引用关系缺失、工单执行失败或证据不足的类别保留为待定。后两种均不计入严格报告。每类的初始工单、换证工单及判断可从 `candidate_ledger` 回查。同簇内的多条观察可以共用一张工单。`source_notes` 记录与所选操作有结构联系的原观察。真正用于出具结论的是该工单返回的操作、机制与后果见证。

### 冻结候选的证据覆盖

在 143 份开发集合约中，全部 429 个候选进入账本。371 个候选能绑定原生簇，307 个候选具有可用于初审的操作，223 个候选有本类别独立工具报告所支持的操作。按已有标注离线核对，11 个标注类别缺少可绑定簇，另 15 个有簇但没有合格操作。这包括全部 8 个 `bad_randomness` 以及 3 个 `uninitialized_storage` 标注。每份合约恰有一个标注，严格报告的标注覆盖率上限为 117/143。即使对这 117 份都只报告正确类别，ELSA 召回率上限也只有 81.82%，低于基线 82.54%。[簇账本](../work/cluster-contract-audit-20261118/ledgers.json) · [冻结标注类别覆盖](../work/candidate-positive-recall-20261118/category-set-audit/coverage.json)

### 运行与复核

对正常的 Stage 1 输入，可以直接从候选开始运行。若已封存候选池，在 `inspect` 命令中传入对应的 `--candidate-pool-dir`。

```bash
.venv-vllm/bin/python -B -m contract_evidence inspect \
  --records records.json --cluster-ledger --output review-input.json
.venv-vllm/bin/python -B scripts/experiments/run_cluster_audit.py \
  --input review-input.json --model .models/Qwen2.5-14B-Instruct --output work/cluster-review
```

使用 OpenCode Go 时，`--opencode-go` 选择 `gpt-5.6-luna`，从已有候选和簇账本开始核验。实跑读取 `~/.config/elsa/opencode-go.key`，回放用落盘回执重建请求、核对用量并复算报告。

```bash
python3 -B scripts/experiments/run_cluster_audit.py \
  --input review-input.json --opencode-go --output work/cluster-review-gpt5
python3 -B scripts/experiments/run_cluster_audit.py \
  --input review-input.json --opencode-go --verify-run work/cluster-review-gpt5
```

复核已有初判时，同时传入 `--source-review` 和 `--ranked-review`。本次冻结的 SmartBugs 输入另存了原生簇账本，运行如下。输出目录需是新路径。将 `--output` 换为 `--verify-run` 并指向已有结果，可用本地分词器重建提示、解析原始回复并核对最终报告。

```bash
export VLLM_USE_FLASHINFER_SAMPLER=0
export CUDA_HOME="$PWD/.venv-vllm/lib/python3.12/site-packages/nvidia/cu13"
old=work/transfer-judgment-20261118
audit=work/cluster-contract-audit-20261118
.venv-vllm/bin/python -B "$audit/prepare.py"
.venv-vllm/bin/python -B scripts/experiments/run_cluster_audit.py \
  --input "$old/smartbugs-input.json" --ledgers "$audit/ledgers.json" \
  --source-review "$old/smartbugs-end-to-end" --ranked-review "$old/smartbugs-release" \
  --model .models/Qwen2.5-14B-Instruct --output "$audit/inference"
.venv-vllm/bin/python -B "$audit/score.py" --run "$audit/inference" --output "$audit/metrics.json"
```

推理只使用冻结候选、源码、结构证据以及可选的旧审查结果。评测另行读取标注，逐合约比较命中、新增和丢失，并分别报告 ELSA 合约指标及逐类别组合 micro 指标。历史 23 组越界、24 组引用不成立以及 10 个未获靶向补核的漏报使用旧诊断预先圈定，存在交集。每组的派单数与最终命中数需分别计算。[评测口径](elsa-paper-evaluation.md) · [冻结实验约定](../work/cluster-contract-audit-20261118/protocol-design.json)

### SmartBugs 开发集回归结果

使用完全相同的 143 份源码、429 个候选、旧报告、模型权重和初始派单计划，分别运行三版提示协议。前两轮保存了当次源码和原始回执。每轮都从冻结输入和回执离线重建工单与报告。表中的调用数为在基线之后新增的真实调用次数。迁移对照沿用最终轮回执，将旧报告中的待定类别暂时保留。

| 方案 | 新增 14B 调用 | 合约 TP/FP/FN | 命中标注 | 额外组合 | ELSA 精确率 | ELSA 召回率 | ELSA F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 冻结旧版 | — | 52/80/11 | 132 | 124 | 39.39% | 82.54% | 53.33% |
| 首次簇级核验 | 552 | 28/57/58 | 85 | 136 | 32.94% | 32.56% | 32.75% |
| 增加守卫字段 | 535 | 8/2/133 | 10 | 4 | 80.00% | 5.67% | 10.60% |
| 明确字段语义与顺序，严格报告 | 515 | 28/24/91 | 52 | 47 | 53.85% | 23.53% | 32.75% |
| 同轮迁移对照 | 复用同轮 | 42/91/10 | 133 | 146 | 31.58% | 80.77% | 45.41% |

最终严格报告保留了原有命中的 50/132，恢复旧漏报 2/11，新增丢失 82 个标注。相对旧报告移去 107 个额外组合，同时新报 30 个额外组合。迁移对照中有 180 个结果来自旧报告中的待定项，其中 81 个命中标注。标注仅用于离线计分。

- 旧诊断的 23 组越界引用在新原生作用域内均没有得到绑定，其中 4 组能明确判为越界，19 组因簇不全而无法定位。换证之后这些类别的最终分布为20 个待定，3 个驳回。
- 旧版未获审查的 10 个标注类别中，4 个获得共 8 张初核工单，最终有 2 个进入严格报告。
- 旧版 24 个原引用失效的类别中有 3 个标注，本轮都获得了初核。可用的独立工具锚点见于 c136 和 c143。严格报告最终分布为2 个确认，1 个待定。

逐合约报告及各类误差归因见[最终评分](../work/cluster-contract-audit-20261118/metrics.json)、[工单与回执索引](../work/cluster-contract-audit-20261118/inference/attempts.json)和[最终报告](../work/cluster-contract-audit-20261118/inference/reports.json)。前两轮结果分别见[首次协议](../work/cluster-contract-audit-20261118/metrics-first.json)和[守卫字段协议](../work/cluster-contract-audit-20261118/metrics-guard.json)。同一开发集已参与协议诊断，跨数据集效果仍待独立验证。

### 逐机制配对消融

在同一批 143 份 SmartBugs 记录上，分别关闭观察入簇时的作用域检查、非首选候选唤醒、原生操作—后果正证校验和簇内换证。每一项同时报告原生簇分支的结果，以及与其它证据融合后的最终 ELSA 指标。候选类别压缩、操作类型匹配和位置绑定的消融也使用同一批记录。[两项创新的消融结果与逐合约数据](../work/component-ablation-20261119/README.md)
