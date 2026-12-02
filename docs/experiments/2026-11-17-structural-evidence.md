# 保持候选集合不变的结构化源码证据

本实验为已冻结的候选增加独立的源码上下文层。函数签名、modifier 调用、可证明的全局初始化依赖及满足条件的闭括号，可以帮助解释候选涉及的代码位置；这些材料不增加漏洞假设、静态票数、依赖图边或漏洞裁决。

历史父实验是 `work/neural-recall90-20261117/experiment-v3`。其严格 `atomic-statement-v1` 覆盖为 **201/221**；这是父实验结果，不是本实验的新测量。新的结构证据覆盖必须单独报告，不能替换或改名为这一历史指标。固定评估保留全部可映射位点和未映射位点，不因新增上下文删减分母。

本轮完成了 143 份合约、五组共 715 份结果的生成、独立源码重建和封存，随后读取标注评分。固定分母为 221 个可映射位点，另 1 个无法映射的位点单独保留。

| 实验组 | 保留的候选条目 | 严格原子语句覆盖（原口径） | 结构证据覆盖 | 诊断范围覆盖（含闭括号） |
| --- | ---: | ---: | ---: | ---: |
| 三工具原始候选 | 2,687 | 142/221（64.25%） | 151/221（68.33%） | 152/221（68.78%） |
| 单轮微调提议 | 3,618 | 168/221（76.02%） | 183/221（82.81%） | 185/221（83.71%） |
| 多提议解码 | 5,247 | 187/221（84.62%） | 203/221（91.86%） | 205/221（92.76%） |
| 源码分页 | 6,899 | 195/221（88.24%） | 212/221（95.93%） | 214/221（96.83%） |
| 覆盖缺口补充（最终组） | 7,250 | 201/221（90.95%） | 218/221（98.64%） | 220/221（99.55%） |

三列的范围定义不同。原口径五组计数均与父实验完全相同，没有因补充上下文产生新的原子锚点；98.64% 是结构证据覆盖，99.55% 还包含仅用于诊断的闭括号，二者均不能写成新增漏洞召回率或检测精度。每个候选与 SWC 假设均引用原有冻结对象，新增假设数为 0。

最终组新增的 17 个结构证据覆盖位点来自 16 个函数或修饰器头部，以及 1 个有实际读取依赖的全局初始化声明。诊断口径另外覆盖 2 个闭括号位点。剩余未覆盖的声明缺少可证明的使用依赖，保留为未覆盖，不通过整合约范围补齐。

验证结果为完整回归 2,645 项、0 失败、0 错误、3 项原有夹具缺失跳过；全部 2,560 项旧测试保留。完整候选身份审计覆盖全部 715 份结果，原始 4,000 条报告、3,933 个 native ID、2,687 个原生簇及 502 个静态 SWC/工具关联保持一致。独立 TP/FP 裁决尚不完整，数值 precision 仍为不可用；完整候选集合相同是本轮保持原有声明的依据。

原始结果为 `work/semantic-evidence-20261117/experiment-v1/evaluation.json`，对应候选保持审计为 `work/semantic-evidence-20261117/independent-candidate-preservation.json`，测试记录为 `work/semantic-evidence-20261117/full-suite.json`。后文记录实现、复现方式和解释边界。

## 模块与数据流

| 文件 | 职责 |
| --- | --- |
| `contract_evidence/source/structural_context.py` | 验证完整源码与编译 AST；提取实际入选操作的函数签名、已解析 modifier 调用及受限闭括号上下文；提供共享身份和关联辅助函数 |
| `contract_evidence/source/initializer_context.py` | 从实际入选操作向后证明状态变量声明及初始化表达式的引用路径，保留写入屏障和初始化时序限制 |
| `contract_evidence/collection/structural_evidence.py` | 生成独立 overlay，并从原始输入重新构建证据以验证投影、角色、关联、证明及覆盖范围 |
| `contract_evidence/evaluations/candidate_precision.py` | 审计完整候选池是否保持一致；提供独立裁决下的 TP/FP/U 统计及精度准入门槛 |
| `scripts/experiments/run_structural_evidence_audit.py` | 执行分阶段封存、父实验验证、所有实验臂的统一提取、独立重放及最后的标注评估 |

五个实验臂为 `native`、`sft_primary`、`sft_diverse`、`sft_paged`、`sft_recovery`。前四个池按明确的归属表引用父实验 `experiment-v2/pools`，最后一个引用 `experiment-v3/pools`；原始源码与 native 输入来自 `experiment-v2`。新实验目录不复制或改写这些父候选池。

控制器先验证父实验的封闭源码快照及产物摘要，再以 `-I -B` 子进程执行归档的父验证器。当前新增模块不会被拿来冒充旧实验当时的实现。两个实际执行的归档源码根均拒绝未封存的缓存字节码：`-B` 只禁止写入 `.pyc`，本身不能阻止加载已有缓存。

阶段顺序为：

```text
prepare
  → freeze-policy 与 generate（两者都须完成）
  → finalize：独立重放全部实验臂，封存源码、身份审计和覆盖几何
  → evaluate：再次独立验证，随后才打开标注
```

外部源码对照及代码策略应先冻结，再生成基准 overlay。`freeze-policy` 不读取基准标注，也不调用模型。`generate` 和独立重放默认使用八个 CPU 进程，按固定实验臂与记录顺序收集结果；并行完成顺序不会改变产物顺序。

## 三个指标

所有指标都要求标注位置的**全部已映射代码 token**落在对应范围并集中；仅一个 token 相交不足以命中。字符串、标点及闭括号也按原有映射规则处理。未映射位点独立保留。

| 评估键 | 策略 ID | 可使用的范围 |
| --- | --- | --- |
| `atomic` | `atomic-v1`，底层策略仍为 `atomic-statement-v1` | 原始完整原子语句并集，范围与父实验严格相同 |
| `typed` | `typed-structural-evidence-v1` | 原子并集，加独立验证的 `function_signature`、`modifier_invocation`、`global_initializer` |
| `envelope` | `diagnostic-evidence-envelope-v1` | typed 并集，再加诊断性质的 `closing_delimiter_context` |

`typed` 不接受闭括号角色；`envelope` 不把闭括号升级为可执行操作、因果关系或新漏洞假设。提取策略另有独立 ID：`structural-evidence-extraction-v1`。控制器检查完整策略定义及允许角色，防止通过修改名称或角色列表混用指标。

四种上下文的准入条件如下：

- `function_signature`：必须有实际入选操作，其 AST 祖先链属于具体函数。范围从函数定义起点到编译器绑定的函数体左括号，包含该括号，不扩展到整个函数体。仅有一个函数声明不足以产生证据。
- `modifier_invocation`：保留实际调用顺序、解析后的声明 ID 及占位语句信息。未解析或有歧义的调用保留诊断，不推断调用对象，也不覆盖整个 modifier 函数体。
- `global_initializer`：要求真实声明 ID 与从入选操作出发的正向引用证据。只写、局部同名变量、事件参数、getter 的 selector/address 元数据等不当作状态读取；无法证明的路径明确不可用。可变状态的初始化值能否跨交易或未知写入持续有效，始终标为未证明。
- `closing_delimiter_context`：只取编译器绑定 Block 的实际末尾括号，并要求该块全部可执行内容已被原始 atomic 并集覆盖，包括嵌套的可执行叶节点。它只提供诊断上下文。

## Overlay 与公开 API

```python
from contract_evidence.collection.structural_evidence import (
    build_structural_evidence,
    validate_structural_evidence,
)

overlay = build_structural_evidence(record, native, pool, atomic)
check = validate_structural_evidence(record, native, pool, atomic, overlay)
assert check['valid'], check['issues']
assert check['ranges']['atomic'] == atomic['spans']
# check['ranges']['typed'] 和 ['envelope'] 是另外命名的证据范围。
```

生成器不会修改上述四个输入。验证器从完整原始源码与编译器绑定重新构建期望结果；只重新计算 overlay 的完整性摘要，不能让伪造的范围、父关联、证明或角色通过验证。

Overlay 的 schema 为 `structural-evidence-overlay-v1`，主要字段如下：

| 字段 | 内容与约束 |
| --- | --- |
| `policy` | 提取策略、独立的 typed/envelope 指标 ID、允许角色及策略摘要 |
| `source_identities` | 每个源码文件的快照和完整编译身份，覆盖依赖及编译输入绑定 |
| `parent_binding` | 原始 pool、native、atomic 三个完整对象的规范内容摘要 |
| `selected_origins_sha256`、`selected_origin_count` | 合法入选操作及其精确父关联的身份清单 |
| `items` | 独立的结构上下文记录 |
| `unavailable` | 不足以准入证据的明确原因，不猜测源码范围 |
| `preservation` | 完整候选集合保持审计，以及数值精度未认证的标记 |
| `integrity_sha256` | 除自身字段之外的规范 overlay 摘要 |

例如，既有候选的实际操作位于 `function update(uint n) public {` 所属函数中时，可以产生 `function_signature` 项。下面仅展示该项的部分字段；尖括号内容是身份占位符，不是可提交的实验记录，完整记录必须另含编译器验证的坐标和证明：

```json
{
  "id": "context:<规范身份摘要>",
  "role": "function_signature",
  "file": "contract.sol",
  "snapshot_id": "<完整源码快照>",
  "associations": [
    {"entry_id": "<原有候选 ID>", "anchor_id": "<该候选实际锚点 ID>"}
  ],
  "context_only": true,
  "static_vote": false,
  "hypothesis_added": false
}
```

每项的 `ast_binding` 保留实际 AST 节点的 `ast_node_id`、`kind`、原始 `start/end` 及 `compilation_id`；`projection` 另外记录投影的 `start/end` 与引用文本摘要。两种范围不能混为一谈：函数签名投影较窄，不会篡改原始 `FunctionDefinition` 的完整范围。内部投影使用半开 Python 字符区间，UTF-8 坐标按现有源码辅助函数规范化。

`scope` 记录所属声明类型和 AST ID。`proofs` 保留真实祖先、引用或闭括号条件，每份证明只绑定其实际的 `associations`。兼容字段 `parent_entry_ids`、`parent_anchor_ids` 不替代精确的二元关联，不能据此取交叉乘积。

上下文 ID 只由角色、文件、快照、原始 AST 绑定、投影和 scope 的规范内容决定；聚合证明与父关联不参与该 ID。规范 JSON 使用 UTF-8、排序键、紧凑分隔符、`ensure_ascii=False` 及 `allow_nan=False`。相同投影去重后，全部实际关联及关联范围内的证明仍被保留。

控制器还提供适合外部并行编排的 API：

```python
from scripts.experiments import run_structural_evidence_audit as audit

config = audit.read(root / 'config.json')  # root 已由 prepare 封存。
record, native, pool, atomic = audit.case_inputs(root, identifier, arm, config=config)
case = audit.generate_case(record, native, pool, atomic)
```

`case_inputs` 只读取明确归属的源码、native、父池及原始 atomic 产物；调用方先验证阶段，再派发独立任务。`generate_case` 返回 `overlay`、独立 `validation` 和 `counts`，不接收 truth、标注或遗漏分析。外部编排写出的 case 同样必须由 `finalize` 独立重放，不能跳过准入。

## 复现命令

以下命令从仓库根执行，使用已有编译输入及冻结模型产物。它们不安装依赖、不运行分析器、不加载模型，也不训练或改变模型参数。环境要求与已有 `.venv-train` 保持一致。

外部对照构建脚本为 `work/semantic-evidence-20261117/run_external_controls.py`。它读取已经冻结的外部源码、native 结果及旧候选池，生成实际的源码验证和完整候选集合保持 guard。首次运行命令为：

```bash
CUDA_VISIBLE_DEVICES='' PYTHONDONTWRITEBYTECODE=1 HF_HUB_OFFLINE=1 \
HF_DATASETS_OFFLINE=1 TRANSFORMERS_OFFLINE=1 \
.venv-train/bin/python -B work/semantic-evidence-20261117/run_external_controls.py
```

其输出 `work/semantic-evidence-20261117/external-controls` 是不可覆盖的冻结目录。已有目录时直接引用其中的 `policy.json`；在保留同一冻结输入的全新工作副本中，才从头运行上述构建脚本。guard 绑定外部数据清单、活动代码摘要、实际外部产物、父策略及原有模型身份；它声明的是源码和候选保持验证，不是 TP/FP 精度认证。

用一个**尚不存在**的输出目录复现实验：

```bash
export CUDA_VISIBLE_DEVICES=''
export PYTHONDONTWRITEBYTECODE=1
export HF_HUB_OFFLINE=1
export HF_DATASETS_OFFLINE=1
export TRANSFORMERS_OFFLINE=1
AUDIT_ROOT=work/semantic-evidence-20261117/experiment-reproduction

.venv-train/bin/python -B -m scripts.experiments.run_structural_evidence_audit prepare \
  --parent work/neural-recall90-20261117/experiment-v3 \
  --output "$AUDIT_ROOT" --expected-count 143

.venv-train/bin/python -B -m scripts.experiments.run_structural_evidence_audit freeze-policy \
  --root "$AUDIT_ROOT" \
  --policy work/semantic-evidence-20261117/external-controls/policy.json

.venv-train/bin/python -B -m scripts.experiments.run_structural_evidence_audit generate \
  --root "$AUDIT_ROOT" --workers 8

.venv-train/bin/python -B -m scripts.experiments.run_structural_evidence_audit finalize \
  --root "$AUDIT_ROOT" --workers 8

.venv-train/bin/python -B -m scripts.experiments.run_structural_evidence_audit evaluate \
  --root "$AUDIT_ROOT" --workers 8 \
  --annotations datasets/prepared-full-20261030/smartbugs_curated/manifest.json \
  --expected-mapped 221 --expected-unmapped 1
```

实际本轮输出根为 `work/semantic-evidence-20261117/experiment-v1`。已存在的阶段产物和 seal 均拒绝覆盖；重复执行生成或评估须使用新的输出根。父归档、外部策略、输入及活动代码一旦变化，控制器会拒绝继续沿用旧封存。

需要单独检查冻结目录时，可以运行：

```bash
.venv-train/bin/python -B -m scripts.experiments.run_structural_evidence_audit validate \
  --root work/semantic-evidence-20261117/experiment-v1 --workers 8
```

`evaluate` 自带同样的独立验证，因此完整复现命令无需额外重复一次 `validate`。源码重放可能较慢；进程数可调整，但源码规则、角色及指标不随进程数变化。

主要输出包括 `config.json`、`parent-references.json`、`overlays/<arm>/<id>.json`、`geometry/<arm>/<id>.json`、`source-provenance.json`、`identity-audit.json` 及 `candidate-summary.json`。各阶段具有独立 seal。只有通过全部来源、完整候选身份和几何重建检查后，才允许生成 `evaluation.json`。

## 保证与限制

完整候选池审计比较规范化后的全部内容，而不只比较计数或几个选定字段。列表顺序及全部来源字段都属于保持要求；原有模型响应、假设、主锚点、native 分组、静态票数和路由均由冻结父产物及其摘要约束。新增 overlay 不能成为一个新的 SWC 提议或投票来源。

这一保证说明本层没有通过增加候选声明引入新的假阳性声明，并不证明旧候选本来都正确，也不证明下游系统会怎样使用新增上下文。AST 父子关系只证明作用域归属；初始化引用只证明受限的源码依赖。它们不自动建立执行时因果链、跨交易存储状态或工具共识。

数值 precision 需要对完整、独立定义的质量单元作 TP/FP 裁决。`scoped_precision` 按源码及编译身份、SWC、原子范围或明确原因组规范化质量单元；多个页面或 AST 变体不应重复计数。缺少裁决的单位为 **U**，不将“未标注”视为 FP，也不借位置命中推导 TP。

本实验的外部 guard 和源码编译器测试不能补足这些独立标签。因此控制器始终报告 `precision.available=false`、`precision.precision=null`、`numeric_precision_certified=false`。`typed` 或 `envelope` 覆盖增加，只能解释为更完整的证据位置支持；不能解释为新漏洞发现、分类权重改进、端到端检测准确率提高或数值精度已经保持。

实现约束与设计依据见 [结构证据设计](../superpowers/specs/2026-11-17-precision-preserving-structure-design.md) 和 [实施计划](../superpowers/plans/2026-11-17-precision-preserving-structure.md)。
