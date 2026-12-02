# 代码目录与入口

从一份输入跟读到候选、发布和评分，见[实验复现与代码导读](../REMADE.md)。下表用于按职责查找实现。

| 源码目录 | 职责 |
| --- | --- |
| `contract_evidence/common/` | 通用结构、分类与仓库路径 |
| `contract_evidence/source/` | 源码索引、函数、条件与上下文 |
| `contract_evidence/compiler/` | 编译器 AST、引用、路径与存储事实 |
| `contract_evidence/confirmations/` | 静态、算术和重入确认的进程适配 |
| `contract_evidence/collection/` | 工具采集、能力声明、候选对齐与合并 |
| `contract_evidence/evidence/model/` | 证据包、分组、编码与归一化 |
| `contract_evidence/evidence/protocol/` | 证据协议、步骤与响应约束 |
| `contract_evidence/evidence/runtime/` | 证据选择、推理、补证与诊断 |
| `contract_evidence/verification/core/` | 来源绑定、语义、因果与依赖核验 |
| `contract_evidence/verification/arithmetic/` | 算术范围、见证与后置条件 |
| `contract_evidence/verification/execution/` | 失败路径、条件完成、调用保护与重入主张 |
| `contract_evidence/verification/effects/` | 权限、支付、值流、损失与随机性 |
| `contract_evidence/runtime/` | 通用 CLI、工作流与模型调用协调 |
| `contract_evidence/learning/` | 多步补证环境、奖励、SFT 与 RL 训练 |
| `contract_evidence/data/` | 公共语料、小模型数据与监督样本准备 |
| `contract_evidence/evaluations/` | 回归、报告和证据参考评测 |
| `contract_evidence/baselines/` | 直接推理及 ELSA 基线 |

`scripts/` 同样按用途分类：`data/` 准备数据，`analysis/` 准备静态事实，`workers/` 运行工具后端，`training/` 训练与预测，`experiments/` 冻结及执行实验，`audits/` 离线审计，`runtime/` 管理运行进程。例如：

```bash
.venv-train/bin/python -B scripts/training/prepare_evidence_rl.py --help
.venv-train/bin/python -B scripts/training/train_evidence_completion.py --help
.venv-train/bin/python -B scripts/experiments/run_smartbugs_evidence.py --help
.venv-train/bin/python -B scripts/audits/evaluate_supported_reports.py --help
```

通用入口继续使用 `python -m contract_evidence` 或 `contract-evidence`。新代码使用分类后的完整导入路径，例如 `contract_evidence.learning.evidence_completion`。包根目录的集中兼容机制延迟解析旧模块名，并返回同一个实际模块，供已有配置和分析程序使用；新增实现不放回旧路径。

测试按对应功能分类，公共构造函数放在 `tests/support/`，固定资料继续放在 `tests/fixtures/`。从仓库根目录运行：

```bash
CUDA_VISIBLE_DEVICES='' PYTHONDONTWRITEBYTECODE=1 .venv-train/bin/python -B -m unittest discover -s tests -t . -q
```

复现实验时使用该实验记录中的冻结入口。SmartBugs 和 SolidiFI 的发布版、v7 的 Stage 2 运行说明和 200 份自建合约的回放说明各自记录了所需的输入和命令。[11/20 发布版](../work/evidence-refinement-20261120/README.md) · [v7 核验](../work/static-v7-paired-main/STAGE2.md) · [自建合约](../work/nine-family-contracts-2026-v1-run/MODEL-RUN.md)

旧版训练试跑、停止记录及对应产物见[历史实验记录](experiment-history.md)。
