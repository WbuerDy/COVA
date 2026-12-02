# 历史实验记录

[返回仓库首页](../README.md)

## 11 月 20–24 日的开发实验

2026-11-24，在同一份 200 合约候选队列上，510 个家族全部进入 GPT‑5 逐类核验，程序确认的局部反证可触发其他 AST 主操作的换证。家族召回率从 38.99% 升至 48.62%，精确率从 60.71% 降至 49.07%。真实审计家族命中从 12/99 升至 19/99，发布操作行命中仍为 3/99。[全量结果、准入与换证消融](../work/silent-3b-audit-sft-v2/stage2-all-families/RESULTS.md)

2026-11-23，使用外部公开审计的 46 个正窗和 10 个困难负窗完成探索性 3B LoRA 微调。相同输入下，原始 3B 与微调模型的自建集 Stage 1 严格定位分别为 108/218 和 107/218。该轮实验使用原始 3B 接 GPT‑5，200 份合约的家族 micro F1 为 47.49%，真实审计子集的操作行命中为 3/99。[训练数据与来源](../datasets/silent-3b-external-audits-v2/README.md) · [候选对照、九类结果与误差分解](../work/silent-3b-audit-sft-v2/RESULTS.md)

2026-11-20，我们的方法在冻结候选后按源码操作复核，SolidiFI 主集 300 份的漏洞家族精确率为 **91.81%**、召回率为 **93.14%**、F1 为 **92.47%**。完全匹配 258 份，命中且多报 23 份，漏掉标注 19 份。计入 TOD 后，350 份全量为 **90.53% / 79.88% / 84.87%**。SmartBugs 143 份全量为 **93.33% / 82.96% / 87.84%**。三组均使用仓库实现的 ELSA 合约级计数。发布版复用已有真实 14B 回执，另以 493 次新推理验证附加审查的效果。[全量结果、严格原生口径与复跑命令](../work/evidence-refinement-20261120/README.md) · [逐合约指标](../work/evidence-refinement-20261120/published/score.json)

2026-11-21，新增 DAppSCAN 专用的多标签证据视图。17 份双家族开发合约中，版本和时间条件复核使原生类别与标注行同时命中从 **5/34 升至 11/34**，两类都定位正确的合约从 **0/17 升至 2/17**。合并重复声明诊断后命中 13/34，单标签完全匹配有所下降。原正文可独立使用。SmartBugs 和 SolidiFI 的六套历史输出均重建并逐字节核对一致。[多标签定位、误差与隔离验证](../work/dappscan-multilabel-20261121/README.md)

2026-11-21，在 DAppSCAN 59 份开发合约上按项目和源码克隆分组留出，按家族频率筛选已核验的发现，合约家族完全匹配从 9 份增至 **16 份**，召回率从 **18.00% 升至 27.12%**，F1 从 26.47% 升至 **42.67%**。新正文保留 23/76 个标注家族组合，含新分支证据的完整报告覆盖 38/76 个。按项目重采样的召回增幅区间包含零。[第六轮实验、逐合约错误与复现](../work/dappscan-local-review-20261121/README.md)

2026-11-21，第五轮在同一批 59 份 DAppSCAN 开发合约上加入编译证据核验和独立源码复核。第四轮加源码复核的合约级家族召回率为 **18.00%**，完全匹配仍为 9 份。完整编译诊断的逐类别召回率达到 **38/76（50.00%）**，对应的合约级召回率为 **10.53%**。已有发布和各实验模式均单独保存。[第五轮对照、跨集验证与复现](../work/dappscan-recall-20261121/README.md)

2026-11-21，DAppSCAN 公开开发集 59 份完成第四轮引用复核。合约级家族精确率 / 召回率 / F1 从第三轮的 **13.33% / 4.35% / 6.56%** 升至 **52.94% / 17.65% / 26.47%**。完全匹配从 2 份增至 9 份，原生 SWC 与引用行共同命中从 15 个组合增至 19 个。同一规则下，SmartBugs 全量与 SolidiFI 全量的家族 F1 分别为 86.96% 和 84.49%，较前版略有下降。[第四轮结果与复现](../work/dappscan-citation-review-20261121/README.md) · [错误分析](../work/dappscan-error-analysis-20261121/README.md) · [前三轮对照](../work/dappscan-revision-20261120/README.md)

## SmartBugs 20 份试跑

**SmartBugs20 已于 2026-11-15 06:34 UTC 按用户要求停止。** 计划的 80 项作业中，12 项达到终态，1 项中断，67 项未触碰；中断项的未知用量继续保留。

该实验固定同一份候选输入，对比 before/current 证据代码，使用种子 42/73；18 份分层样本与 c023/c140 两份专项样本分开统计。部分结果不能作为完整新版 P/R/F1，也不能作为独立泛化结论。

- [终止记录](../work/smartbugs-pilot20-20261115/termination.json)：停止时间、完成分母、未知用量及禁止自动恢复状态。
- [SmartBugs20 实验记录](../work/smartbugs-pilot20-20261115/report.txt)：输入、方法、候选质量及审查边界；停止状态以终止记录为准。
- [95 份错误样本证据调查](../work/error95-evidence-20261114/report.txt)：已有调查与局部配对验证，不能等同于本次全量重跑。
- [清理清单](cleanup-manifest.json)：保留资料、已删除旧结果、源码备份及核验记录。

当前没有自动恢复或自动启动 143 份全量的安排；这些示例命令也不会恢复已停止的实验。

## 小模型补证训练

2026-11-15 的 **3B 多步证据整理与补证 RL pilot** 面向不足或尚未组织的证据包：选择相关证据、请求具体源码范围，在真实返回后继续组织支持与保护关系；决定性来源不可得时保留有依据的 unknown。组织器给独立 verifier 提供源证据包，不作最终漏洞裁决。奖励不考虑预算、Token 或调用数成本。当前入口为 `scripts/training/prepare_evidence_rl.py --task-mode packet` 与 `scripts/training/train_evidence_completion.py`，旧 static/completion 模式及结果保留。

最新输入为[completion-pilot-v11](../datasets/public-evidence-rl-20261115/completion-pilot-v11/manifest.json)，对应[annotations-reviewed-v8](../datasets/public-evidence-rl-20261115/annotations-reviewed-v8.json)。补齐Receiver函数绑定、Compound资产和快照来源；L1的持久写可由实际声明，或实际选中的精确编译器版本加完整函数分别证明。v4现在接受任一完整、已复核且实际可见并选中的支持集合，不强迫唯一证明，也不混拼不完整集合。目标、基础ID、划分和隔离不变，test与v8字节相同。

**2026-11-16：[R10普通GRPO](../work/public-evidence-rl-20261116/terminal-correction-pair/r10-pure/completion-audit.json)与[R11启用终止纠正](../work/public-evidence-rl-20261116/terminal-correction-pair/r11-hybrid/completion-audit.json)均完成72组、exit0并通过执行审计；尚未证明训练效果提升。** 两者固定继承R9的SFT252、零旧RL、零新warmup，分别进行72次监督对照和72×4条策略轨迹，各实际13次RL更新。R10开发集2确认成功/4待裁定/0确认失败，R11为2/3/1，监督对照均5/1/0；整体平均奖励均为null。RL更新组组合损失均值分别为−0.02600531、−0.02832967，loss不是错误率。仍仅2个反复查看的开发案例，test预测未读取。

新增默认关闭的`--verified-terminal-correction`：仅对TRAIN中全部已验证负奖励、全错同奖且完整状态和提示token精确匹配现成正确示范的组，单独做一次终止动作SFT，明确不计为RL。R10第29组再次复现四条−0.75、零优势、不更新；R11第29组变成3对1错，走正常RL，另一全错组因历史/提示不匹配被排除，故**R11实际纠正0次**。一次预声明的独立监督重放使同48-token目标CE从0.007552降至0.003573、reference不变，但起点已能贪心答对，不能据此声称修复失败或泛化改善。

[严格配对检查失败](../work/public-evidence-rl-20261116/terminal-correction-pair/paired-comparison.json)：保存的adapter配置有仅列表顺序的字节差异；另对全部288条采样的[前缀核查](../work/public-evidence-rl-20261116/terminal-correction-pair/paired-prefix-diagnostic.json)确认第3组行为概率已提前分岔、第11组动作序列分岔，均早于任何纠正。GPU非确定性反向警告是原因线索，未独占证明因果；未放宽1e-6容差或修改冻结运行。现有回归2011项、0失败、3项既有跳过，新增代码独立审查通过；[313文件共同快照](../work/public-evidence-rl-20261116/terminal-correction-pair/source-snapshot.json)、损失/更新计数及局限见[训练说明](small-model-training.md)。不自动追加实验。

**[R9训练已完成](../work/public-evidence-rl-20261115/completion-pilot-r9/training/status.json)，exit0；[冻结执行审计通过](../work/public-evidence-rl-20261115/completion-pilot-r9/completion-audit.json)。** 从基础模型全新训练252次SFT（598次监督决策），另做72次监督对照（164次决策）；RL完成72组、288条轨迹、656次策略决策、600次实际策略请求，实际15次参数更新，50个同奖组和7个待裁定组跳过。49个同奖组全对，1个四条全错，显示相对优势不能从该组直接纠错；没有正终态优势clamp。504个SFT/reference张量相等，RL及control各504个有限张量变化，4个检查点核验通过。完整回归1989项通过（3跳过），输入/代码/主终点均未中途改变。

[同一v11开发评测](../work/public-evidence-rl-20261115/completion-pilot-r9/training/evaluation-summary.json)：SFT起点2通过/3待裁定/1失败；继续SFT对照6通过；RL终点2通过/4待裁定/0已确认失败，完成率范围2/6至6/6，整体平均奖励为null。不能把待裁定占位0或仅2个已验证样本的平均奖励1.0当作整体提升。源码复核显示RL待审中1条真实且见证闭合、1条反向错误、1条阶段歧义、1条缺少真实失败的helper；把原失败换成待裁定关系没有新增补证。**本轮没有证明RL超过继续监督训练。** 这些仍只是2个反复查看的开发案例，test预测未读取。

[R9冻结309文件及预声明](../work/public-evidence-rl-20261115/completion-pilot-r9/source-snapshot.json)保留，RL实际更新组的组合目标均值−0.01437877、最后−0.13529652，最后加权KL0.000966、梯度范数0.144290；loss不是错误率。7组待裁定在优势/损失/更新前整组弃权，全部288行仍计入统计。源绑定、等价证明及未知关系反馈已修复，模型状态跟踪和稀疏相对学习信号仍是实际限制。[R7](../work/public-evidence-rl-20261115/completion-pilot-r7/preflight-review-hold.json)、[R8](../work/public-evidence-rl-20261115/completion-pilot-r8/preflight-review-hold.json)仅CPU预检、未训练；所有旧数据和结果保留，不自动扩展新实验。

R6使用的冻结数据为 [completion-pilot-v8](../datasets/public-evidence-rl-20261115/completion-pilot-v8/manifest.json)，协议为 `source_packet_v4`，对应 [annotations-reviewed-v5](../datasets/public-evidence-rl-20261115/annotations-reviewed-v5.json)。沿用同一源码与 goal，保留34条mandatory、136条允许关系，并显式记录2条逐源确认的错误关系。原6例仍隔离，保留14个案例/项目、42个基础任务，train/validation/test为30/6/6；增强view不增加独立案例。validation是两个已反复查看的access_control项目，test未开预测。这是受控开发任务，不能声称独立泛化、自然不足消除率或漏洞P/R/F1。

**R6 [GPU训练已完成](../work/public-evidence-rl-20261115/completion-pilot-r6/training/status.json)，进程exit0：72组、288条轨迹、630次策略决策、559次真实源码请求，实际12次RL更新、54组零方差跳过、6组待裁定跳过；SFT control实际完成72次更新。** [预声明终点评测](../work/public-evidence-rl-20261115/completion-pilot-r6/training/evaluation-summary.json)为RL确认通过5/6、失败1/6、pending0；组织2/2、补证2/2、来源不可得完整包1/2，平均奖励0.766667。共同SFT起点和追加SFT control均为确认通过4/6、失败1/6、pending1/6，即完成率范围4/6至5/6，不能把下界到5/6直接解释为确定的RL收益。开发集仍只有2个反复检查的案例。

R6保留[307个冻结代码文件](../work/public-evidence-rl-20261115/completion-pilot-r6/code/)、[source-snapshot](../work/public-evidence-rl-20261115/completion-pilot-r6/source-snapshot.json)与[通过的preflight审计](../work/public-evidence-rl-20261115/completion-pilot-r6/preflight-audit.json)。1970项CPU回归（3跳过）及最终39项定向测试通过。[完成态执行审计](../work/public-evidence-rl-20261115/completion-pilot-r6/completion-audit-fp32.json)已通过：288条轨迹、630次决策回放，504个RL张量发生变化且有限，SFT与reference逐张量相等。首轮审计因两处FP32标量重组误差失败（最大2.806e-7），原失败保留；单独修订审计只调整这一项比较容差，并通过6项针对测试，其余检查不变。执行审计不认证源码支持库存完整或模型质量。另确认Receiver训练包缺少排除局部memory绑定所需的函数上下文，旧正奖励不能认证其源证据充分；新数据修复不回写R6分数或梯度。初始权重仍固定为R4 pre-RL `adapter-sft`（继承252次SFT、本轮新增warmup0，无继承RL）；primary始终为预声明第72组。

v8将“未复核”落实为优化器弃权：只检查当前/最终动作；任何一条轨迹的终态奖励待裁定，整组在均值、标准差、advantage、KL与优化器更新之前跳过。`reward=0`只是未验证占位，不进入奖励均值，不代表源码证伪。两条显式反例只有在全部反证support真实可见时才提供负反馈，不要求actor选中反证；否则仍pending。评测保留全部N，分别报告已验证成功/失败及pending，并给成功率下界、上界；不能把v4的pending占位或下界与v7严格点分数直接混比。

**[R5已受控停止](../work/public-evidence-rl-20261115/completion-pilot-r5/controlled-stop.json)**：完成29组、116条轨迹、9次RL更新、20组零方差跳过，72次SFT control完成；最新保存的[checkpoint18](../work/public-evidence-rl-20261115/completion-pilot-r5/training/checkpoint-rl-000018/)保留，原定primary72已取消。第11组trajectory1/2的entry→实际`balanceOf`调用点是真边，却被罚−0.566667，逐源裁定后应为1；实际终态advantage均为−0.371946。这暴露了把未裁定关系当成负标签的根本缺陷，停止并改用v8机制，不是数值崩溃。R5[初态基线](../work/public-evidence-rl-20261115/completion-pilot-r5/training/eval-sft-summary.json)3/6、retrieve1/2仍仅是继承SFT的历史基线；[306文件代码](../work/public-evidence-rl-20261115/completion-pilot-r5/code/)、[快照](../work/public-evidence-rl-20261115/completion-pilot-r5/source-snapshot.json)、[状态](../work/public-evidence-rl-20261115/completion-pilot-r5/training/status.json)与[日志](../work/public-evidence-rl-20261115/completion-pilot-r5/training.log)原样保留，没有完成的72组RL结果。

**[R4 已受控停止](../work/public-evidence-rl-20261115/completion-pilot-r4/controlled-stop.json)**：72 次 SFT 与 72 次 SFT control 完成并保留，RL 完成 31 组、124 条轨迹、8 次实际更新，最新保存的 [checkpoint18](../work/public-evidence-rl-20261115/completion-pilot-r4/training/checkpoint-rl-000018/)保留，未完成原计划 72 组，也没有最终 `adapter-rl` 或 primary72 评测。[固定动作库存重放](../work/public-evidence-rl-20261115/completion-pilot-r4/inventory-replay-stopped.json)证实第 11 组 trajectory3 被旧库存误罚：reward 从 −0.566667 到 1，实际优势反馈随之改变，因此停止并从 pre-RL SFT 重启；不是数值崩溃。[冻结代码](../work/public-evidence-rl-20261115/completion-pilot-r4/code/)、[快照](../work/public-evidence-rl-20261115/completion-pilot-r4/source-snapshot.json)、[状态](../work/public-evidence-rl-20261115/completion-pilot-r4/training/status.json)与[日志](../work/public-evidence-rl-20261115/completion-pilot-r4/training.log)原样保留。

同一v7提示与`source_packet_v3`协议下的[统一真实重推理](../work/public-evidence-rl-20261115/completion-pilot-r4/reviewed-evaluation-v7/interim/summary.json)得到parent-R3SFT/R4SFT/R4control/R4RL18的exact为1/6、3/6、2/6、4/6，retrieve为0/2、1/2、0/2、2/2。这是已停止R4的历史interim开发诊断，不是R5/R6结果或任何primary72结论，也不能直接与v8的待裁定上下界混比。固定旧动作因标签修正而让旧SFT多命中一项，也不能计作RL收益；未据这些分数改选parent。

固定 R3 SFT/control/RL36 在新 packet 协议下的[开发重推理](../work/public-evidence-rl-20261115/completion-pilot-r4/existing-checkpoints/summary.json)已完成：natural exact 为 1/6、2/6、2/6；真实 catalog_prefilled 为 2/6、1/6、1/6，所有条件的 retrieve 均 0/2。每条件仍是同一批 6 任务；预补齐改变上下文，也可能降低表现，不是数学上界。这些仅为旧检查点诊断，不是 R4 训练收益，test 不开。

R4保留v6、R5保留v7，均为旧`source_packet_v3`；v7的系统复核曾追加22条允许边（train/dev/test/隔离为6/3/2/11，113→135），没有改变当时奖励数学。R6保留同一packet目标与cover teacher公开路线，同时采用v8的裁定和整组弃权。合法替代支持超图可以组织充分证据，不再强迫复制唯一canonical图；必需事实、guard源码、关系支持与可证明组件仍是硬门禁。额外真实可见context不因数量被拒绝，失败塑形按实际required-source coverage计算。packet exact与旧数据v4的canonical exact含义不同，也不能把协议或库存修正算作训练收益。

**[completion-pilot-r3](../work/public-evidence-rl-20261115/completion-pilot-r3/) 已在 checkpoint36 后受控 SIGINT 停止**，保留 [checkpoint](../work/public-evidence-rl-20261115/completion-pilot-r3/training/checkpoint-rl-000036/)及 [controlled-stop.json](../work/public-evidence-rl-20261115/completion-pilot-r3/controlled-stop.json)。180 次 SFT warmup、72 次 SFT control 已完成；RL 完成 36 组、13 次实际更新，未完成原计划 72 组。停止原因是把源证据组织器强迫为唯一 canonical 图的角色/评分架构错误；这会误拒有充分源码与合法替代组织的包，不是数值崩溃。`status.json` 的 KeyboardInterrupt 记录保留，不写成正常完成。

r3 的[状态](../work/public-evidence-rl-20261115/completion-pilot-r3/training/status.json)、[配置](../work/public-evidence-rl-20261115/completion-pilot-r3/training/run.json)、[冻结代码](../work/public-evidence-rl-20261115/completion-pilot-r3/code/)、[源码快照](../work/public-evidence-rl-20261115/completion-pilot-r3/source-snapshot.json)、[CPU 预检](../work/public-evidence-rl-20261115/completion-pilot-r3/preflight/)及 [日志](../work/public-evidence-rl-20261115/completion-pilot-r3/training.log)均保留。旧 r2 的两个 adapter 在 v4/旧协议下[真实重新推理](../work/public-evidence-rl-20261115/completion-pilot-r3/r2-reviewed-baselines/evaluation-summary.json)的 SFT/RL exact 均 1/6、retrieve 均 0/2、unavailable 完整包均 1/2，作为该协议的历史基线保留。边界与历史复现命令见[训练说明](small-model-training.md)。

**[completion-pilot-r2](../work/public-evidence-rl-20261115/completion-pilot-r2/) 已完成，但补证质量未达标**。运行 exit 0，[状态](../work/public-evidence-rl-20261115/completion-pilot-r2/training/status.json)与[离线回放审计](../work/public-evidence-rl-20261115/completion-pilot-r2/completion-audit.json)确认：72 次 SFT 更新/120 个示范决策，18 组 RL/72 条轨迹/149 个决策/77 次真实请求；实际发生 6 次 RL 更新、12 组零方差跳过，RL 相对 reference 的 504/504 个 adapter 张量改变且均为有限值。训练轨迹平均 reward 为 0.8269444444，exact 为 63/72。

以下保留 r2 旧 v2 数据/旧协议的原始数字：固定 6 个 validation 任务上，SFT 与 RL 的 exact 均为 1/6，organize 均 1/2，retrieve 与 unavailable 完整包均 0/2；动作/协议合法率从 4/6 到 6/6，relation F1 均为 1/6，unsupported ready 从 1 次增至 3 次。复核后确认不能把 unavailable 的失败全部解释为虚构关系：L1Block 的可见参数→赋值真边漏标并遭误罚；Lender 则仍有无依据的 guard 边。两个模型都曾真实请求失败并保留 unknown。旧[评测汇总](../work/public-evidence-rl-20261115/completion-pilot-r2/training/evaluation-summary.json)、[adapter-rl](../work/public-evidence-rl-20261115/completion-pilot-r2/training/adapter-rl/)、[冻结代码](../work/public-evidence-rl-20261115/completion-pilot-r2/code/)、[源码快照](../work/public-evidence-rl-20261115/completion-pilot-r2/source-snapshot.json)及 [日志](../work/public-evidence-rl-20261115/completion-pilot-r2/training.log)保持原样，不能据此宣称补证提升或自动扩大规模。

**[completion-pilot-r1](../work/public-evidence-rl-20261115/completion-pilot-r1/) 已失败**：72 次 SFT 更新完成，首组 RL 轨迹日志写入因参数重名触发 TypeError，实际 RL 优化器更新为 0。[冻结代码](../work/public-evidence-rl-20261115/completion-pilot-r1/code/)、[配置](../work/public-evidence-rl-20261115/completion-pilot-r1/training/run.json)、[失败状态](../work/public-evidence-rl-20261115/completion-pilot-r1/training/status.json)及 [日志](../work/public-evidence-rl-20261115/completion-pilot-r1/training.log)完整保留。
