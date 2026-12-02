# 大小模型协同候选生成：文献与模型选型

本次 500 条样本的实际训练、78 条留出对照及 3 例协同结果见 [最终运行报告](../work/small-model-candidates-20261112/execution-report.md)。

原始调研日期：2026-11-12（训练启动前）。本文保留当时的选型依据；后续已实现训练与协同入口并启动修正后的训练。实现与使用说明见 [small-model-training.md](small-model-training.md)，实际训练、留出评估和限量协同结果以 `work/small-model-candidates-20261112/` 下最终运行报告为准，不能由选型调研推断效果。

用户最新方向：使用其他公开数据微调几 B 级小模型，在候选阶段补充静态工具的遗漏；大模型继续核验候选。候选诊断改动保留，并在协同接入中修复历史校验边界；不再沿旧计划扩展。

## 建议组合

- 首轮小模型：Qwen2.5-Coder-3B-Instruct，先进行定位候选的 SFT，采用 LoRA 或显存受限时的 QLoRA。
- 同预算对照：Qwen3-4B-Instruct-2507。它是 4B 的非思考模型，适合测试短结构化输出；这不是其漏洞检测优于 3B 的已验证结论。
- 大模型：首轮固定当前 Qwen2.5-14B-Instruct 的核验设置，避免同时更换大小模型造成归因困难；27B 的影响另作对照。
- 8B 参考：若预算允许，加 Llama-3.1-8B-Instruct 作为与智能合约微调论文衔接的容量参考。

官方型号依据：[Qwen2.5-Coder-3B-Instruct](https://huggingface.co/Qwen/Qwen2.5-Coder-3B-Instruct)、[Qwen3-4B-Instruct-2507](https://huggingface.co/Qwen/Qwen3-4B-Instruct-2507)。3B 首选是基于任务范围、资源与可比较性的工程判断，不是文献已证明的最优组合。[PEFT 官方量化微调说明](https://huggingface.co/docs/peft/main/developer_guides/quantization)解释了量化基座配合 LoRA 的实现方式。

## 顶会论文实际采用的配置

| 工作 | 出处 | 实际模型与协作方式 | 对本项目的意义 |
| --- | --- | --- | --- |
| iAudit | ICSE 2025 Research Track | CodeLlama-13B 的 LoRA Detector/Reasoner；Mixtral-8×7B-Instruct 做 Ranker/Critic | 最接近专用检测模型与更强复核模型分工，但没有验证 3B 候选补充方案 |
| Smart-LLaMA-DPO | ISSTA 2025 | Llama-3.1-8B 为目标模型；Qwen2.5-72B-Instruct 和 Mistral-Large-Instruct-2407-123B 生成初始解释，经人工审查，再进行 CPT/SFT/DPO | 支持大模型辅助构建训练数据；属于训练阶段协作，不能描述成在线大小模型级联 |
| RouteLLM | ICLR 2025 | 主实验路由 GPT-4-1106-preview 与 Mixtral-8×7B；迁移实验含 Llama-3.1-8B/70B | 借鉴质量与成本联合评价；它做通用请求路由，不直接验证 Solidity 候选生成 |

来源：[iAudit 会议信息](https://conf.researchr.org/details/icse-2025/icse-2025-research-track/33/Combining-Fine-Tuning-and-LLM-based-Agents-for-Intuitive-Smart-Contract-Auditing-with)、[iAudit 正文 III-A/III-C](https://arxiv.org/html/2403.16073v3)、[Smart-LLaMA-DPO 作者论文，§3.2.1](https://yangli8953.github.io/issta2025-ae-paper11.pdf)、[RouteLLM 正式论文](https://proceedings.iclr.cc/paper_files/paper/2025/file/5503a7c69d48a2f86fc00b3dc09de686-Paper-Conference.pdf)。

另有 2025 年预印本《An Initial Exploration of Fine-tuning Small Language Models for Smart Contract Reentrancy Vulnerability Detection》比较 Llama-3.2-3B 与 Qwen2.5-Coder-3B。它仅覆盖重入、训练数据主要为合成样本、测试集只有 120 份，且未在本次核查中确认顶会主会发表，故仅用于支持小规模试验，不作为最优模型或多类别泛化的依据。[论文](https://arxiv.org/abs/2505.19059)

## 公开训练数据选择

| 优先级 | 数据 | 已核实信息 | 使用决定 |
| --- | --- | --- | --- |
| 1 | FORGE / FORGE-Curated | 原 FORGE 为 ICSE 2026 工作，公开 81,390 个 Solidity 文件、27,497 项发现；后续 Curated 提供源码与发现配对 | 先审计 Curated 的可定位条目，再按需要扩充原数据 |
| 2 | Smart-LLaMA-DPO 的 SFT 子集 | ISSTA 2025 工件包含检测、解释及定位数据，同时提供 DPO 数据 | 复用已审查的 SFT 样本；首轮不必复刻完整 CPT/DPO |
| 3 | iAudit 数据 | 论文报告总计 1,734 个正样本、1,810 个负样本，按训练/验证/测试分开 | 补充函数级逻辑问题；论文部分负样本和解释由模型辅助产生，不能当作全部人工真值 |
| 备选 | 完整 DAppSCAN-SOURCE | TSE 2024：682 个项目、39,904 个 Solidity 文件、1,618 项 SWC 弱点 | 补充与本系统类别相符的样本；排除本仓库已有 DAppSCAN 评测项目及克隆 |

来源：[FORGE 官方仓库](https://github.com/shenyimings/FORGE-Artifacts)、[FORGE-Curated 官方仓库](https://github.com/shenyimings/FORGE-Curated)、[Smart-LLaMA-DPO 论文所链接的工件](https://zenodo.org/records/15200616)、[iAudit 官方工件入口](https://sites.google.com/view/iaudittool/home)、[DAppSCAN 作者机构论文页面](https://ink.library.smu.edu.sg/sis_research/8971/)、[DAppSCAN 官方仓库](https://github.com/InPlusLab/DAppSCAN)。

FORGE-Curated 的当前 README 列出 622 个 VFP，其中 306 个为中/高/严重等级；这不是数万条已验证训练样本。其定位由 LLM 提取、人工核验仍在进行；源码需要匹配被审计的 commit，部分项目使用接近的历史提交。只将源码版本和位置匹配成功的条目用于监督定位。Hugging Face 镜像声明文件不全，应以官方 GitHub 仓库为准。[仓库说明](https://github.com/shenyimings/FORGE-Curated)、[镜像说明](https://huggingface.co/datasets/Seuilping/FORGE-Curated)

Smart-LLaMA-DPO 的数据来源包含 SmartBugs，因此不能直接将其完整 SFT 数据用于训练后再评测本项目 143 份。新数据集也可能与彼此及现有项目重叠。必须先按项目、提交、标准化源码和近似克隆去重，再分训练/验证/测试；修复前后版本与重命名变体属于同一组。原 143 份已被多轮开发分析，应继续视为开发回归，另留独立项目作为最终测试。[数据来源，§4.2](https://yangli8953.github.io/issta2025-ae-paper11.pdf)

没有告警、没有审计发现的代码保持未标注，不能批量转成安全样本。负例应针对具体机制，采用经验证的修复代码、明确人工反例。CWE 到本系统 SWC/机制类别只接受明确映射，不能给所有 CWE 强行分配九类标签。

## 训练和接入目标

小模型输入为去掉答案泄漏信息的源码窗口、必要的函数/状态关系，可选工具已有候选摘要。输出有限个候选，每个包含候选类别、源码锚点/行范围、短问题描述和待核验前提。训练监督必须同时覆盖位置与类别；仅有合约级标签的样本不直接伪造函数级定位。

初版固定大模型与工具设置：

1. 静态工具与小模型分别产生候选。
2. 在源码快照上验证小模型引用并合并去重，原工具候选保留。
3. 使用现有证据提取器构造候选事实。
4. 大模型执行 supported/refuted/insufficient 核验和定向补证。

小模型输出是待验证假设，不能直接写成证据事实；低置信度也不能删除工具告警。候选补充直接针对覆盖缺口，已有候选的语义或外部依赖缺口仍要单独解决。

现已新增明确的协同入口及小模型调用来源与成本账本，详见实现说明。现有 analyze_evidence 要求 upstream_cost 为已知零，不应把小模型调用伪装成零成本静态工具。应使用明确的新协同入口/协议，保存模型 revision、adapter 哈希、输入/输出、锚点校验结果和全部调用用量。

## 最小实验矩阵

- A：现有静态工具/规则候选 → 固定大模型核验。
- B：A + 未微调 3B 候选。
- C：A + 微调 3B 候选。
- D：A + 相同数据与输出预算微调 4B 候选。

各组使用相同核验模型、候选上限和评测口径，同时报告预算截断损失。主要比较：固定候选预算下的漏洞位置召回、工具漏报的新增覆盖、新增候选被确认比例、最终 P/R/F1、insufficient 率，以及模型调用/Token/耗时。分类准确率不足以衡量候选阶段；同样，增加候选数带来的召回变化不能单独归因于微调。

## 本机核查

原始训练前核查（2026-11-12）检查到一张 RTX A6000，49140 MiB，当时总占用 47186 MiB；14B 服务配置占用显存比例为 0.97。当时尚未停止服务或启动训练。此后已安排专用 GPU 时段并启动修正后的训练；服务操作、实际训练状态、留出评估和协同运行观察以最终运行报告为准。训练所需显存与序列长度、批次、优化器有关，不承诺未观测的时长或收益。
