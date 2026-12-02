# 从已有工作复用静态核验：SmartBugs 精度修复的第一步

2026-11-01。本轮不启动新的大模型实验；143 份和后续数据集队列保持停止。

目标是修复“证据已说明失败会回滚，模型却输出存在漏洞”的判断矛盾。借鉴成熟方法的职责划分，直接调用可复现的程序分析实现，并保留我们的候选联合核验、共享安全上下文和只向模型输入证据的边界。此模块是精度修复的第一项，不代表全部类别的语义验收通过。

## 核对过的原始资料与取舍

| 工作 | 核对的实现/资料 | 本项目采用的内容 | 需要避免的直接迁移 |
| --- | --- | --- | --- |
| GPTScan | [论文 §4.4](https://arxiv.org/html/2308.03314v3#S4.SS4)、[官方代码](https://github.com/GPTScan/GPTScan/tree/29a174773bd526c32ab7d6a8c78a63870330ccc7/src)，尤其 static_check.py / falcon_adapter.py / analyze_pipeline.py | 语义识别与静态确认分工；绑定实际操作后核验数据流、比较关系和执行路径 | 支持的十类业务逻辑漏洞不等于 SmartBugs 类别。公开代码中仍有同一行赋值、字符串包含、文本顺序等启发式；不能当作严格执行证明。onlyOwner 等名字不能直接证明权限安全 |
| ELSA | [官方会议页面](https://conf.researchr.org/details/issta-2026/issta-2026-research-papers/131/Augmenting-Multi-Technique-Static-Analysis-with-Large-Language-Models-A-Neuro-Symbol)，本地 research_assets/Appendix.pdf 第 3 页 Figure 1 | 候选分析后继续核验执行语义；把分析约束与语义判断结合 | 原提示包含源码。本项目改为匿名证据、前提和核验事实；本次未找到经过作者来源确认的公开代码仓库，不声称已复用 ELSA 原代码 |
| GPTLens | [论文](https://arxiv.org/abs/2310.01152)、[作者代码](https://github.com/git-disl/GPTLens/tree/08d97e5226c9ec42d7bf64433acd2943ab803cd4/src)，prompts.py / run_critic.py / run_rank.py | 后续可对有争议的候选增加针对性反驳步骤 | 评分不是程序执行证明；多轮审计会增加调用成本。本轮没有引入默认额外模型调用 |
| Slither | [官方项目](https://github.com/crytic/slither)，已安装 slither-analyzer 0.11.5 | **实际复用** Solidity 编译接入、CFG、SlithIR、is_dependent 数据依赖 API | unchecked-lowlevel 探测器检查结果是否被使用，不能证明其被正确检查。读过返回值、存在依赖、未报警，都不能推出安全 |

GPTScan 固定提交为 `29a174773bd526c32ab7d6a8c78a63870330ccc7`，GPTLens 为 `08d97e5226c9ec42d7bf64433acd2943ab803cd4`。上游副本保存在 research_assets/upstream，仅用于源码核对，没有运行其模型调用入口。

许可来源也已记录：GPTScan 的 License 为 AGPL-3.0，Slither 安装包元数据及许可证为 AGPL-3.0；本次 GPTLens 提交未发现许可证文件，因此未复制其代码。当前实现调用已安装的 Slither，在本项目中没有粘贴上游实现或重新标注上游代码许可。保留依赖原许可；进程隔离用于环境与证据边界，不作为免除许可义务的依据。

## 新的数据路径

```text
本地合约 + 显式 solc 路径
    ↓ Slither 编译 / CFG / IR
绑定低级调用：假设该调用已经执行，并返回 false
    ↓ 有界遍历所有后续 CFG 分支
all_failure_paths_revert / not_proven / unknown
    ↓ 源码哈希 + 核验器哈希 + 调用字节区间精确匹配
匿名操作事实 O… 的 failure_check + 报告的直接定位证据
    ↓ 候选卡片中的 blocking_proofs + 输出一致性校验
模型仍做其余语义判断，不能违背已经建立的该条条件执行事实
```

只有报告自身的坐标直接指向该调用，且候选中的每份报告都满足这一条件，操作证明才可成为候选的强制反驳依据。旧定位器的同函数/同块兜底关联仅用于上下文，不能获得证明权限；真实调用的核验事实仍保留。

`not_proven` 仅表示未证明所有失败路径回滚；它不证明可利用漏洞。`unknown` 表示不支持的操作/控制流、预算或分析缺口。没有 native artifact 的旧记录不会获得强制反驳结论。原先基于词法事实/源码顺序的自写核验器已归档到 work/smartbugs-precision-20261101/lexical-prototype，撤销其强制判定权限。

本轮实际支持：公开/外部函数中的单个精确定位低级调用、布尔局部赋值和取反/等值检查、旧编译器布尔返回、较新编译器元组成功位、require/assert/revert、真实分支和提前返回。未知分支两侧都必须回滚才给出证明。引用的 `is_dependent` 结果仅记录在本地审计，不单独用于判定。

限制：循环、辅助函数、modifier 连续执行、存储别名写入、内联汇编以及未建模 IR 返回未知；跨文件输入需要完整依赖快照绑定，当前不提供证明。此切片尚未实现算术边界证明、重入锁、跨函数 CEI、授权和其他 SmartBugs 类别的静态确认。不能由这一条验证推断整个合约安全。哈希检查防止旧数据混用与损坏，不认证恶意伪造的本地产物。

## 使用与复现

先产生一份新的本地记录，原始输入不覆盖。没有模型请求，也不改变全局 solc 版本：

```bash
.venv-vllm/bin/python scripts/analysis/prepare_static_confirmation.py input-record.json enriched-record.json \
  --solc .local-runtime/solcx/solc-v0.4.26
```

`input-record.json` 是包含 source 的单份 evidence record；`--solc` 必须与该源码兼容。生成记录仍包含源码，**仅用于本地分析**。只有 `prepare_evidence(...)["packet"]` 可发给模型；源码、文件名、哈希、编译器日志和见证节点区间保留在 audit。后续生产批次需先显式生成并冻结这些记录；未自动批量修改 143 份历史输入。

`contract_evidence/confirmations/static_confirmation.py` 负责进程超时、产物校验和匿名事实映射；`scripts/workers/slither_failure_worker.py` 调用 Slither；`contract_evidence/verification/core/evidence_semantics.py` 只消费精确操作上的 native 结论；packet 白名单、上下文补充和版本重放继续约束模型边界。worker 与推理代码一起计算冻结哈希，且产物记录编译器/worker 哈希与 Slither 版本。

验收命令：

```bash
.venv-vllm/bin/python -m unittest discover -s tests -t . -p test_static_confirmation.py
.venv-vllm/bin/python -m unittest discover -s tests -t . -p test_evidence_semantics.py
.venv-vllm/bin/python -m unittest discover -s tests -t .
```

测试使用实际 Slither 0.11.5 与本地 solc 0.4.24/0.5.17，覆盖正确保护、反向/覆盖/可绕过保护、未知语义、源码变化、错位区间、失效 worker、重复产物、Unicode 字节定位及输出隐私。另以实际 14B tokenizer 编译输出 schema，不请求推理。

## 后续逐项验收顺序

1. 完成此调用返回值核验器及反例审查，再扩展函数摘要与 modifier 连续执行。
2. 算术：固定操作数身份、编译器版本与实际路径上的界限，优先替代仅凭文字推理的保护判断。
3. 重入：同一状态/锁、真实读写顺序与跨函数路径，不能只看名称或源码前后。
4. 授权：入口身份约束、modifier 实际绑定和权限状态可写性。
5. 对上述模块分别验收安全/漏洞/未知样例，再冻结模型对照测试，最后进行数据集评估。

借鉴的方法与工具属于基础能力；论文中应明确归因。我们的创新贡献仍限定为 PPT 中的候选联合核验与共享安全上下文；证据压缩是实现改进，贡献需由相应消融实验验证。尚无新模型结果，不把本轮编译器单元测试当作 SmartBugs 精确率、准确率或 F1 的提升。
