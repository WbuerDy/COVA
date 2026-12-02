# 与 ELSA 的结果比较、方法贡献及代码入口

截至 2026-11-21。本文把 ELSA 作者的发表结果、本地 ELSA 适配实验和本方法的开发集结果分别列出。下文的“本方法”指本工作区的 `contract_evidence` 实现。

## 三个数据集能比较到哪一层

表内依次为合约级精确率、召回率和 F1，单位均为百分比。ELSA 的 P/R 取作者附录表 15，F1 取表 9(b–d) 对应配置，保留原表小数精度。我们的 SmartBugs、SolidiFI 采用第五轮复核发布，DAppSCAN 采用第六轮默认正文。后续 DAppSCAN 多标签结果另列。[作者附录](../research_assets/Appendix.pdf) · [作者会议演示稿](../work/elsa-paper-evaluation-20261103/author-slides.pdf) · [两集逐项评分](../work/dappscan-recall-20261121/evaluation/regression.json) · [DAppSCAN 逐项评分](../work/dappscan-local-review-20261121/principal/evaluation/final.verified.json)

| 数据集 | ELSA 发表配置 | ELSA 发表 P / R / F1 | 我们的家族 P / R / F1 | 我们的原生类别 P / R / F1 |
| --- | --- | ---: | ---: | ---: |
| SmartBugs，143 份 | One-Shot + Optimal Selection | 97 / 47 / 63 | 92.44 / 82.09 / 86.96 | 本轮只发布家族评分 |
| SolidiFI，排除 TOD 的 300 份 | CoT + Optimal Selection | 100 / 88 / 94 | 91.30 / 91.30 / 91.30 | 93.30 / 57.99 / 71.52 |
| SolidiFI，含 TOD 的 350 份 | 作者主表采用 300 份 | — | 91.30 / 77.30 / 83.72 | 93.30 / 49.41 / 64.60 |
| DAppSCAN，公开子集 59 份 | CoT + Optimal Selection | 40 / 8 / 13 | 100.00 / 27.12 / 42.67 | 100.00 / 23.73 / 38.36 |

- **SmartBugs。** 我们完全匹配 110/143，召回率高于论文表值，精确率较低。当前 429 个候选覆盖全部 143 份标注，24 份最终漏报均发生在后续核验。作者公开目录与 SmartBugs 官方清单在 SWC-104/107 上分别有 53/30 和 52/31 的区别，比较时还要注明所用清单与家族映射。[样本身份核验](elsa-paper-evaluation.md) · [发布清单](../work/dappscan-recall-20261121/smartbugs/reports.json)
- **SolidiFI。** 作者表 9 的 CoT + OS 在 300 份上完全匹配 88%，即 264 份。本方法的家族口径为 252 份，精确率下降使 F1 低于论文值。严格区分原生注入类别后仅 167 份完全匹配，例如单独报告访问控制家族无法区分 SWC-105 和 SWC-115。350 份全量新增的 50 份 TOD 均漏报，其中 29 份在候选阶段已缺类，21 份在后续核验中丢失。[类别定义与母合约范围](../work/solidifi-transfer-20261119/evaluation/README.md) · [第五轮候选](../work/dappscan-recall-20261121/solidifi/candidates.json) · [第五轮报告](../work/dappscan-recall-20261121/solidifi/reports.json)
- **DAppSCAN。** 作者表 9(d) 的 TP/FP/FN 百分比按 59 份反推为 4/6/49。演示稿却列 106 份，公开子集可核对到 59 份源码、106 个位置标记。原作者逐项对应关系未核实。本方法初次从 SolidiFI 冻结迁移到这 59 份时家族 F1 只有 3.33%。经过多轮开发集适配才达到 42.67%。16 份完全匹配全部来自单家族合约。53 个发布家族中有 23 个匹配标注，逐组合精确率为 43.40%。合约精确率 100% 仅表示“全部找齐”的 16 份恰好也无多报。[子集来源](../work/dappscan-transfer/preparation/README.md) · [首次迁移](../work/dappscan-transfer/README.md) · [默认正文及组合统计](../work/dappscan-local-review-20261121/README.md)

ELSA 主实验采用 GPT-3.5-turbo-0125 和温度 1，本方法使用本地 Qwen2.5 系列模型。作者报告的是其类别与集成策略，我们同时列出家族和可取得的严格原生结果。合约级计分按完整集合分桶，检出全部标注且无额外标签计 TP，找齐且多报计 FP，有任何漏类计 FN。表中召回率为 TP/(TP+FN)。找到全部标注的样本比例另按 (TP+FP)/N 计算。论文表值仅供跨实验参照。[会议论文与演示](https://conf.researchr.org/details/issta-2026/issta-2026-research-papers/131/Augmenting-Multi-Technique-Static-Analysis-with-Large-Language-Models-A-Neuro-Symbol) · [评分定义与出处](elsa-paper-evaluation.md)

## 同批 SmartBugs 的本地比较

历史三方实验在相同的 58 份源码、原始工具输入、Qwen2.5-14B、零温度及每合约预算上比较。ELSA 适配为三工具 One-Shot + Weighted Integration，作者在 SmartBugs 主表选用 Optimal Selection。58 份是完成顺序的前缀，只覆盖 SWC-104 的 40 份和 SWC-107 的 18 份。ELSA 作业停在 63 份完成，本表使用三方已封存评分的共同 58 份。[冻结与停止记录](elsa-paper-evaluation.md) · [逐合约报告](../work/three-way-analysis-20261104/matched58-reports.json)

| 同期方法，58 份 | 完全匹配 / 找齐但多报 / 漏类 | 合约 F1 | 至少检出标注的合约 | 标准类别 micro-F1 |
| --- | ---: | ---: | ---: | ---: |
| ELSA 本地三工具适配 | 37 / 0 / 21 | 77.89% | 37/58 | 66.07% |
| 我们当时的版本 | 31 / 22 / 5 | 69.66% | 53/58 | 70.67% |
| 14B 直接报告 | 8 / 48 / 2 | 24.24% | 56/58 | 56.57% |

同期本方法多检出 16 份标注，同时有 22 份检出后多报。ELSA 适配每份最多选一个类别，在这批单标签合约上更容易获得完全匹配。两个指标给出不同排序。该组旧实验与最新全量发布的版本、样本范围均不同。[方法配置与投票审计](../work/three-way-analysis-20261104/elsa-audit/summary.json) · [同期分析](../work/three-way-analysis-20261104/analysis.txt)

**用最新版重评相同 58 份。** 对齐两次输入的源码摘要后，取出第五轮报告与 ELSA 的历史输出逐份配对。58 条记录有 57 个不同源码快照。最新版为 **51/4/3**，合约 P/R/F1 为 **92.73% / 94.44% / 93.58%**。ELSA 适配为 **37/0/21**，合约 P/R/F1 为 **100% / 63.79% / 77.89%**。两者均完全匹配 34 份，仅最新版完全匹配 17 份，仅 ELSA 完全匹配 3 份，两者均未完全匹配 4 份。按标注家族看，最新版与 ELSA 分别命中 39/40 与 35/40 个未检查调用，以及 16/18 与 2/18 个重入。最新版累计使用后续开发轮次的模型回执和规则，因而这项同样本回顾比较只能回答哪套已保存报告更接近现有标注。跨版本的计算成本和对新合约的效果仍待同条件实验。[最新版报告](../work/dappscan-recall-20261121/smartbugs/reports.json) · [历史输出](../work/three-way-analysis-20261104/matched58-reports.json) · [ELSA 输入审计](../work/three-way-20261103/elsa-audit/audit.json)

在仓库根目录运行以下 Python 代码，可离线复算这张配对表。第一项布尔值表示最新版是否完全匹配，第二项对应 ELSA。

```python
import json
from collections import Counter
from hashlib import sha256
from pathlib import Path

def read(path):
    return json.loads(Path(path).read_bytes())

historical = read("work/three-way-analysis-20261104/matched58-reports.json")["elsa"]["per_sample"]
latest = {r["id"]: r for r in read("work/dappscan-recall-20261121/smartbugs/reports.json")}
audit = read("work/three-way-20261103/elsa-audit/audit.json")
elsa_sources = {r["id"]: r["source_sha256"] for r in audit["samples"]}
sources = {r["id"]: r["source"] for r in read("work/transfer-judgment-20261118/source-records.json")}
family = {"SWC-104": "unchecked_low_level_calls", "SWC-107": "reentrancy"}
paired = Counter()
for old in historical:
    sample = old["id"]
    new = latest[sample]
    digest = sha256(sources[sample].encode()).hexdigest()
    assert new["snapshots"] == [digest] and elsa_sources[sample] == digest
    expected = {family[label] for label in old["truth_categories"]}
    paired[set(new["retained"]) == expected, old["bucket"] == "TP"] += 1
assert sum(paired.values()) == len({r["id"] for r in historical}) == 58
print(paired)
```

## 有实验依据的两项方法贡献

**一、将候选类别绑定到源码操作，并保留各来源的身份。** ELSA 已经用语言模型解释静态分析结果并按权重融合或选择分析器。本方法让静态告警、源码规则与 3B 提名共同生成候选，再用源码快照、编译器 AST 操作和依赖关系检查类别可挂载的位置。3B 提名保留模型来源，不增加静态工具票数。在 SmartBugs 上，完整方案交付 429 个候选、覆盖 143/143。仅静态工具覆盖 126/143，移除 3B 后为 140/143。去掉工具告警到 AST 操作的绑定，两组候选类别逐份相同，但原生工具操作范围与标注行相交的数量从 133/221 降至 0/221。这个端点直接测量位置绑定，未给各候选变体分别重跑后续 14B。[候选与位置消融](../work/component-ablation-20261119/stage1/README.md) · [源码锚点方法与相关工作](semantic-anchor-alignment.md)

**二、围绕同一源码操作核验每个提议，并保留多标签和未决证据。** 系统让模型说明操作、可能后果和相关保护条件，再把引文绑定到对应操作。不同来源的观察可以补回漏项或撤回证据不足的类别。多个有依据的类别可同时发布。固定候选的 11 月 19 日对照中，关闭全候选差异质证后，SmartBugs 与 SolidiFI 300 家族 F1 分别从 84.68、85.93 降至 80.83、75.78。关闭逐提议核验后为 80.33、82.35。只发布三个视图的首轮提议却分别达到 86.51、87.85，说明当时的证据门槛也会错拒真阳性。11 月 20 日以归档证据重新核对同一操作，整套发布规则让两集 F1 升至 87.84、92.47。这一整套改动的增益不能归给单条规则。多视图使用相同 14B 权重。[SmartBugs 消融](../work/component-ablation-20261119/README.md) · [SolidiFI 消融](../work/solidifi-transfer-20261119/evaluation/results/README.md) · [操作复核配对实验](../work/evidence-refinement-20261120/README.md)

**多标签定位是第二项贡献的专门验证。** 在 17 份双家族 DAppSCAN 开发合约上，加入已核验补充后，默认正文基线的原生类别与行同时命中从 5/34 增至 13/34，两类均定位从 0/17 增至 2/17。以旧完整报告作基线，单加时间位置核验则从 13/34、1/17 增至 14/34、2/17。两份成功案例中，一份的两个标注在同一条版本指令。把所有补充发现并入正文，单家族完全匹配会从 16/42 降到 11/42。人工清单覆盖的 17/34 含待核实提名，单独计分。没有同口径的 ELSA 原生类别与行交集，当前定位增益只与本方法自身基线比较。[多标签消融及强基线](../work/dappscan-multilabel-20261121/README.md) · [人工清单的覆盖分解](../work/dappscan-multilabel-20261121/evidence-view/review-coverage.json)

## 仓库与模型角色入口

| 要查看的对象 | 作用 | 入口 |
| --- | --- | --- |
| ELSA 作者的公开实现 | One-Shot、CoT、加权集成及最优选择。引用作者时使用冻结提交 `509c987365502cee53764e552e14e42575cc7316` | [作者 GitHub](https://github.com/Anonymize-gitcode/ELSA) · [固定版本说明](https://raw.githubusercontent.com/Anonymize-gitcode/ELSA/509c987365502cee53764e552e14e42575cc7316/README.md) · [本地 ELSA 入口](../ELSA-main/execution.py) |
| 本地 ELSA 基线适配 | 重建三工具投票、封存提示和回答、跟踪预算 | [适配实现](../contract_evidence/baselines/elsa_baseline.py) · [与作者代码的对应关系](../work/three-way-20261103/elsa-audit/adapter-spec.json) |
| 本方法入口与 3B 候选 | 通用命令 `python -m contract_evidence`。负责读取记录、构造候选并绑定工具来源 | [命令入口](../contract_evidence/__main__.py) · [3B 提名](../contract_evidence/collection/neural_candidates.py) · [类别候选](../contract_evidence/collection/category_candidates.py) |
| 14B 观察、质证、核验 | 对齐簇内的操作与引文，保留支持、反证及未决记录 | [多视图入口](../scripts/experiments/run_multiview_report.py) · [差异质证](../scripts/experiments/run_differential_review.py) · [簇内核验与运行说明](cluster-contract-audit.md) |
| 发布和独立计分 | 根据已有证据复核、发布报告，用冻结标注独立计算指标 | [同一操作复核](../contract_evidence/evidence/model/proposal_corroboration.py) · [补回候选](../contract_evidence/evidence/model/independent_recovery.py) · [合约及类别评分](../contract_evidence/evaluations/report_evaluation.py) |
| DAppSCAN 单份证据视图 | 输入同一快照的源码材料、候选、主报告和历史审查包，输出已核验与待复核的定位 | [单份入口](../work/dappscan-multilabel-20261121/evidence_view.py) · [输入格式与复现命令](../work/dappscan-multilabel-20261121/README.md) |
| 外部代理架构参考 GPTLens | 作者显式区分审计者与批评者角色。本地保留参考源码，三集成绩来自上列本方法入口 | [GPTLens 作者仓库](https://github.com/git-disl/GPTLens) · [本地说明](../research_assets/upstream/GPTLens/README.md) |

当前工作区的根目录没有 Git 元数据，没有可从此目录核实的本方法远端地址。上表以本地实现作为本方法的代码入口。仓库目录和执行职责可继续按模块查阅。[代码目录索引](code-structure.md)
