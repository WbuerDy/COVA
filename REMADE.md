# 从一份合约到四集主表

这个仓库研究一个具体问题：工具或小模型提出某份 Solidity 合约可能存在某类漏洞后，哪些候选能在同一份源码上找到足够的证据，进入最终报告？第一次读代码，可以先看一份合约怎样产生候选。要核对论文主表，可以直接跳到下面的四集离线回放。

## 用一份合约看懂候选

从仓库根目录运行。通用 CLI 声明支持 Python 3.10 及以上。这个示例只需 Python 标准库，输入已带工具记录，无需安装分析器、模型或 GPU 依赖。[环境声明](pyproject.toml) · [示例输入](examples/joint_contract.json)

```bash
demo_dir=$(mktemp -d)
python3 -B -m contract_evidence inspect \
  --records examples/joint_contract.json --output "$demo_dir/inspection.json"
python3 - "$demo_dir/inspection.json" <<'PY'
import json, sys
from pathlib import Path

row, = json.loads(Path(sys.argv[1]).read_bytes())
print(row["id"], [c["family"] for c in row["category_candidates"]])
print([(run["tool"], run["status"]) for run in row["tool_runs"]])
PY
```

终端应显示 `{"calls":0,"samples":1}`，随后是合约 `guarded-withdrawal-demo` 和候选家族 `reentrancy`。打开输入可看到主文件 `Vault.sol`、依赖 `Guard.sol` 和一条带源码快照的告警。输出保留了 Mythril 的 `timeout`，也保留了 Slither 告警与候选的关联。到这一步只能说明“重入值得核验”。

### 顺着数据读代码

| 想弄清的问题 | 从哪里读 | 重点看什么 |
| --- | --- | --- |
| 一条记录怎样进入程序？ | [CLI](contract_evidence/__main__.py) → [联合命令分发](contract_evidence/runtime/joint_cli.py) | 找到 `run_command` 的 `inspect` 分支，对照上面的 JSON 看输入和输出。 |
| 多个告警怎样变成候选？ | [候选对齐](contract_evidence/collection/candidates.py) → [家族候选](contract_evidence/collection/category_candidates.py) | 从 `align_candidates` 跟踪文件、位置、快照和工具状态。可选的小模型候选池也在这一阶段并入。 |
| 大模型读到什么证据？ | [共享源码上下文](contract_evidence/source/context.py) · [家族核验材料](contract_evidence/evidence/model/family_judgment.py) | 对照源码操作、依赖与保护条件，查看家族卡片怎样引用同一快照上的程序事实。 |
| 哪些判断进入四集主表？ | 解包后的 `work/proposals-revised/proposal_corroboration.py` | `refine_proposals` 接收材料、投票、工作诊断、事实和原报告。它检查引用，把有对应证据的家族写入 `findings`，其键与 `retained` 一致。 |
| 怎样从报告得到分数？ | [合约级评分器](contract_evidence/evaluations/report_evaluation.py) · [指标定义](docs/elsa-paper-evaluation.md) | 先看发布家族集合，再看与该合约标注集合的关系。源码定位还有单独的评分步骤。 |

`contract_evidence/` 是当前实现，`scripts/` 是按用途分组的运行入口，`ELSA-main/` 收录作者基线。复查具体一轮实验时，应使用该轮冻结的发布规则。完整模块索引和历次开发实验各有入口。[代码目录](docs/code-structure.md) · [历史实验](docs/experiment-history.md)

## 离线重建四集报告，核对主表

主表固定于 2026-11-28，方法名为 `proposals-revised`。四集共 693 份合约，使用同一发布规则。它是在比较历史结果后选定的版本。回放从已封存的模型回执和静态证据开始，无需重新推理。使用 **CPython 3.14.4** 可复现以下命令；本机的 3.12.15 会在冻结脚本的 AST 表示哈希检查处停止。

普通检出默认忽略 `work/`。发布包补齐该目录下回放所需的 194 个文件，包括历史回执、发布器、编译证据与对照输出。下面在临时目录组合发布包、当前源码和自建数据，已有实验目录可以保留。命令使用 Bash、GNU `sha256sum` 和 `tar`。[四集回放包](releases/proposals-revised-replay.tar.gz) · [整包摘要](releases/proposals-revised-replay.sha256) · [逐文件清单](releases/proposals-revised-replay-files.sha256)

```bash
(
  set -eu
  repo_dir="$PWD"
  replay_dir=$(mktemp -d)
  echo "回放目录 $replay_dir"
  python3 --version
  sha256sum -c releases/proposals-revised-replay.sha256
  mkdir "$replay_dir/datasets"
  cp -R contract_evidence "$replay_dir/"
  cp -R datasets/nine-family-contracts-2026-v1 "$replay_dir/datasets/"
  tar -xzf releases/proposals-revised-replay.tar.gz -C "$replay_dir"

  cd "$replay_dir"
  sha256sum --quiet -c "$repo_dir/releases/proposals-revised-replay-files.sha256"
  frozen=work/proposals-revised
  python3 -B "$frozen/verify.py"
  python3 -B "$frozen/replay_self.py" --out-dir replay-self
  for file in reports.json prediction-seal.json scores.json; do
    cmp "replay-self/$file" "$frozen/self/$file"
  done
)
```

公开两集的 `verify.py` 在内存中重建报告，与历史预测哈希逐字节核对，并交叉检查两份归档评分。输出应有 `smartbugs 143 7e802bd6…` 和 `solidifi 350 5f245dc5…`。自建两集的 `replay_self.py` 先封存 200 份预测，再读取标注重新评分，输出 `SE-Case` 和 `SE-Audit` 两行。最后三个 `cmp` 成功时无输出。回放目录中的 `work/proposals-revised/main-table-elsa.json` 给出四行原始数值和发布文件哈希。

| 数据集 | 样本范围 | TP / FP / FN | 精确率 | 召回率 | F1 |
| --- | --- | ---: | ---: | ---: | ---: |
| SmartBugs | 作者工件对应的 143 份 | 115 / 4 / 24 | 96.64% | 82.73% | 89.15% |
| SolidiFI | 350 份注入变体，含 50 份 TOD | 251 / 15 / 84 | 94.36% | 74.93% | 83.53% |
| SE-Case | 自建公开案例 115 份，119 个已标合约–家族对 | 86 / 2 / 27 | 97.73% | 76.11% | 85.57% |
| SE-Audit | 真实审计 85 份，99 个已标合约–家族对 | 4 / 0 / 81 | 100.00% | 4.71% | 8.99% |

**读数时先认准分母。** 主表每份合约只进一个计数桶：预测家族与标注完全匹配计 TP，覆盖全部标注且多报计 FP，漏掉任一已标家族计 FN。因此 SE-Audit 的 100% 精确率对应 4 份完全匹配、0 份覆盖全部且多报，另外 81 份均有遗漏。严格操作行定位另以合约–家族对为分母，SE-Case 命中 83/119，SE-Audit 命中 1/99。逐条已知家族、预测家族及定位结果见回放输出 `replay-self/scores.json` 的 `rows`。SolidiFI 去除 TOD 的 300 份可比子集单列在 `public-scores.json`。SmartBugs 用于多轮开发，SE-Audit 也参与过错误诊断。[四集设计、样本来源与适用范围](docs/four-dataset-evaluation-plan.md) · [自建数据卡](datasets/nine-family-contracts-2026-v1/README.md)

## 对照实验与模型成本

截至 2026-12-01，两项 14B 对照均使用同一批 693 份合约。下表列全量合约级 F1，顺序与主表一致。原始结果链接指向完整实验工作区中的归档。

| 方法 | 输入与协议 | SmartBugs | SolidiFI | SE-Case | SE-Audit |
| --- | --- | ---: | ---: | ---: | ---: |
| ELSA CoT + 三工具集成 | Qwen2.5-14B-Instruct 分工具形成共识，Mythril、Slither、SmartCheck 权重分别为 0.3、0.2、0.1 | 78.30% | 81.15% | 65.50% | 8.99% |
| Direct 14B | 每份合约一次完整去注释主源码输入，直接输出家族集合，温度 1、种子 42 | 34.68% | 3.37% | 42.47% | 2.33% |

ELSA 集成另列三工具完整成功子集，例如 SE-Audit 只有 2/85 份完整成功，比较全量时使用表中的 85 份分母。成本表分别记录本方法的 3B 轮次、14B 调用和 ELSA 的 14B 调用；3B 输出 token 为含 EOS 的重新编码计数。离线回放新增调用为零，原实验开销见相应列。[ELSA 集成全量与成功子集](work/elsa-cot-wi3-14b-20261128/ensemble-fresh-results.md) · [独立静态工具结果](work/elsa-cot-wi3-14b-20261128/static-fresh-results.md) · [直测协议](work/direct-14b-t1-four-20261201/protocol.json) · [直测结果](work/direct-14b-t1-four-20261201/results.md) · [逐集成本](work/proposals-revised-vs-elsa14b-cost.csv)

若要重新生成模型回答，需要相应的模型权重、推理环境、冻结输入和独立输出目录。SmartBugs 历史 14B 实验在首页给出了从冻结输入运行源码审查和排序核验的两条命令；3B 候选训练和适配器另有协议。若只关心 Stage 1 候选，首页还提供独立的 `category-shortlist-v1` 发布包和回放命令，预期为 143 份合约、429 个候选家族组合。[SmartBugs 14B 运行步骤](README.md#smartbugs-候选后的-14b-核验) · [候选固定版回放](README.md#category-shortlist-v1) · [小模型训练与协同](docs/small-model-training.md)
