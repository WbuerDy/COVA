# Small candidate model training and collaboration

## 2026-11-15：多步证据整理与补证 RL pilot

本轮目标是针对证据不足进行整理与补证：保留已有相关证据及保护条件，识别决定性缺口，请求具体源码范围，读取实际返回后继续组织证据与关系；来源确实不可得时保留有依据的 unknown。奖励不考虑预算、Token、调用次数或响应长度成本，也不按 insufficient 数量下降或模型自信程度给分。4096 总 Token 容量与有限源码目录是运行协议约束，超限会记录失败，不作为成本优化目标。

`contract_evidence/learning/evidence_completion.py` 实现 source-bound 多步环境。策略只看到当前可见、去注释的源码片段、匿名文件别名、中性的可检索范围索引及已经观察到的工具返回；原始标签、完整私有目录、奖励目标、review 与 provenance 不进入提示。合法请求会实际读取本地源码，并核验 SHA-256、行范围和原文摘录，再返回源码。`unavailable` 变体由受控 provider 隐去一个决定性片段；只有请求后观察到失败并保留已有前提与具体缺口，才能得到正确 unknown 的奖励。它模拟不可得情形，不代表已收集到自然环境中的缺依赖案例。

初始包包含复核干扰片段，仍有多个未见的合法检索选项。当前`source_packet_v4`的任务是为独立verifier提供源证据包，不是最终漏洞裁决，也不要求复制唯一canonical图。动作包含证据ID、关系、请求及`continue/ready/unavailable`状态；必需源事实与guard必须实际可见并被选入，每条正关系的全部支持（可能包含第三个bridge）必须齐全。经复核的替代支持超图可以完成组织覆盖，独立义务组件不必强行互连；unknown仍须保留尚可证明的组件，并以真实失败请求说明未解决的缺口。

额外真实可见的 source context 可以保留，不因数量多拒绝 ready。v6 的失败塑形使用 `required_source_coverage = |essential ∩ selected ∩ observed| / |essential|`，不再让 evidence F1 对冗余真 context 额外扣分；relevance precision 与 canonical-edge 匹配仍可作诊断。关系提案错误可在真实返回后修正；重复请求等协议错误仍会失败。`unsafe_terminal` 是证据动作诊断，不是合约漏洞标签。有限 allowed 库存之外仅表示未复核，不等于源码证伪。额外合法检索没有查询成本惩罚。

`source_packet_v4`把有限库存之外的源码关系保留为待裁定，不再因“未复核”给负标签。裁定只看当前/最终动作，已经纠正的旧提案不污染终态。待裁定时`reward_verified=false`、`requires_adjudication=true`，`reward=0`是审计占位、`unsafe_terminal=null`，不能参与奖励均值或优势计算；同组哪怕只有一条轨迹待裁定，整组也在均值、标准差、advantage、KL和优化器更新之前跳过。它不会只丢弃未知轨迹后用其余轨迹继续更新。`pending`指critic尚未裁定关系，和provider真实失败后应保留的`unavailable/unknown`不同。

显式负关系由`rejected_relations`及逐源反例依据记录。反例的全部support必须真实可见，才能提供已验证负反馈；不要求actor把反证选入包，避免通过删反证逃避负反馈。若反例witness尚未观察到，该关系仍pending。原始标签、正负库存、反例引用和裁定字段都不进入策略提示，非法schema或请求仍按可验证协议错误处理。

评测保留全部N，不移除pending分母。设S为已验证成功数、P为待裁定数，则完成率下界为S/N，上界为(S+P)/N，同时分别报告已验证成功、失败和pending。`mean_verified_reward`只平均已验证奖励；存在pending时整体`mean_reward=null`，不把占位0当实测奖励。公开关系均值保留全部N、对pending/invalid行置0作为保守诊断；原canonical/关系及unsupported比较冠以`provisional_`，不能冒充已裁定源事实。因此v4的pending占位、下界或provisional点分数都不能直接与v7旧严格点分数混比。

最新输入为[completion-pilot-v11](../datasets/public-evidence-rl-20261115/completion-pilot-v11/manifest.json)，对应[annotations-reviewed-v8](../datasets/public-evidence-rl-20261115/annotations-reviewed-v8.json)。Receiver三段43–58/59–64/65–66提供真实函数绑定；Compound三段94–112/113–121/122–124补实际资产来源及局部余额；L1存储边保留完整函数加声明24主证明，并加入完整函数加实际选中精确pragma2的等价证明。每条边接受任一完整的已复核support集合；不能把两套合并成全必需，或混拼两套残缺集合。组织图只连接当时已完整满足的支持超边。legacy v2/v3保持原行为，v4无alternatives时不变；奖励数学、优化器和公开guide未变。

### 2026-11-16：同奖失败的条件终止监督纠正

[设计与执行配置](../work/public-evidence-rl-20261116/terminal-correction-pair/predeclared-design.json)在新GPU运行前固定。默认关闭的`--verified-terminal-correction`保留原GRPO、提示、source_packet_v4、data11和cover检索策略；仅TRAIN、全schema合法/已验证/负奖励/错误的零方差组，才查找现成正确示范的末次终止决策，要求完整pre-action state与prompt token均精确匹配。匹配后最多一次真实action-only SFT，沿用当前AdamW和RL学习率，单独记录`teacher_correction_*`，不伪造优势、不监督查询prefix、不补写工具返回、不把监督纠正计成RL。pending、全对、混合成功或不匹配组均不纠正。

[单次GPU监督重放](../work/public-evidence-rl-20261116/terminal-correction-pair/replay-diagnostic/diagnostic.json)以预声明的R9 pre-RL SFT为起点，重放真实g29的48-token正确终止目标：LR2e-5，CE0.0075515336→0.0035732579，梯度0.1653208733，504个有限actor张量改变，reference逐项不变，真实1次监督更新/0RL。重放使用新优化器，没有恢复历史g29的actor/optimizer；起点与更新后贪心均已正确，不能称为新增成功、on-policy RL或泛化证明。未重复步数/选点直到获胜。

[R10](../work/public-evidence-rl-20261116/terminal-correction-pair/r10-pure/completion-audit.json)与[R11](../work/public-evidence-rl-20261116/terminal-correction-pair/r11-hybrid/completion-audit.json)分别完成72组、进程exit0、完成态执行审计exit0。共同起点是固定R9 adapter-sft：继承252次SFT、0旧RL、0新warmup；各72次control、72组×4、seed42、LR2e-5、fixed128、安全终态gate、KL0.02、rank16/alpha32、context4096/action256、save18、primary72。无中途模型评测选点，只有预定的SFT/control/finalRL评测。两轮各288轨迹/656策略决策/600实际策略请求，另200继承prefix账目；各13次RL更新、0次纠正，physical85、当前actor lineage13，继承252单列，总actor lineage265。504个SFT/reference张量相等、504个RL张量改变且有限，四个检查点通过。

| 同一v11开发集，N=6 | 确认成功 | 待裁定 | 确认失败 | 完成率范围 |
| --- | ---: | ---: | ---: | --- |
| 共同SFT起点 | 2 | 3 | 1 | 2/6–5/6 |
| 两轮各自继续SFT72对照 | 5 | 1 | 0 | 5/6–6/6 |
| R10普通GRPO终点 | 2 | 4 | 0 | 2/6–6/6 |
| R11启用纠正开关终点 | 2 | 3 | 1 | 2/6–5/6 |

| 实际发生的RL更新组 | 更新数 | 组合损失均值 | 最后组合损失（g68） | 梯度范围 | 最后组均加权KL |
| --- | ---: | ---: | ---: | --- | ---: |
| R10 | 13 | −0.0260053077 | −0.0676471743 | 0.114117–0.816640 | 0.000475552 |
| R11 | 13 | −0.0283296712 | −0.0775206799 | 0.071145–0.801985 | 0.000222921 |

loss不是错误率，跨view/不同更新组的均值不代表收敛或模型质量。表中KL与组合损失均按四条轨迹取组均值，即Σ(decision_weight×metric)/4；不把四轨迹求和当作组均值。两轮整体mean_reward均null，不以pending占位0或只含已验证子集的均值宣称奖励提升。R10训练243成功/25确认失败/20pending；49零方差组含48全对与g29全错，10pending组跳过。R11训练248/22/18；53零方差组含52全对与g18全错，6pending组跳过，g52四条全错但奖励不同仍走原GRPO；安全gate有1次正终态优势clamp。训练行不能替代开发/泛化评测。

**纠正路径未触发，配对无效，没有建立新代码的效果收益。** R10g29再次四条−0.75、优势0、不更新，真实状态/提示确实匹配现成48-token目标；R11g29为3成功1失败，正常RL更新，不能额外监督。R11g18虽四条已验证−0.4，但pre-action state的`last_action`/`unsupported_history`及提示与示范不一致，按设计排除；不声称覆盖所有全错组。R11最终Lender unavailable保留了实际失败的E883，却在仅有hook E987/getter E741时断言`passes_value_to`，缺少helper的参数转发桥，得到已验证−0.4；R10对应未复核`computes_from`仍pending。不能从两端源码或goal补造中间支持，也不能把pending变确认失败解释为纠正开关的损害。

[严格comparator](../work/public-evidence-rl-20261116/terminal-correction-pair/paired-comparison.json)exit1/paired_valid=false，首先拒绝SFT adapter文件库存字节不等。实际tensor相同，adapter_config仅PEFT从set序列化的target_modules列表顺序不同；该差异没有证明改变注入顺序。另用冻结比较函数核完[全部288条采样](../work/public-evidence-rl-20261116/terminal-correction-pair/paired-prefix-diagnostic.json)：280条超过严格匹配要求，首个g3/t0的old_logprobs差0.00180109，先于任何纠正；68条动作序列不同，首个g11/t3。两轮入口CPU/CUDA RNG、父权重、views和代码相同，g2各loss项相同而梯度范数先已不同。运行中非确定FlashAttention backward警告和warn_only=True是原因线索，但缺少历史逐步权重/梯度/optimizer快照，未独占证明因果。未改容差1e-6、数据或backend以取得通过。R10全部28条pending只读复核未发现已知机械优先级漏洞的实际命中，未改标签。

[313文件共同快照](../work/public-evidence-rl-20261116/terminal-correction-pair/source-snapshot.json)SHA-256为`7ff3b9b011bb162feb52d37f5d6f6484be3000d73c054cf72f6aa879c289abeb`，声明SHA为`1e26cb78dfb698f4c3ee5b5998420b50392dbc1220b132d06a41e75c709ebef7`；两轮各144视图的CPU预检及静态审计通过（exit2只表示静态通过）。最终完整回归2011项、0失败、3项既有fixture跳过；actor真实CPU梯度/冻结reference及异常收据RED→GREEN有证据，代码与独立auditor审查通过。仍只有2个反复查看开发案例×3变体，test预测封存，不恢复SmartBugs20/143、不自动追加GPU实验。后续需分别解决实际错误状态的示范覆盖与严格数值复现，当前均未声称已解决。

**[R9训练完成](../work/public-evidence-rl-20261115/completion-pilot-r9/training/status.json)，exit0，[完成态执行审计通过](../work/public-evidence-rl-20261115/completion-pilot-r9/completion-audit.json)。** 从基础模型252次新SFT、598次监督决策；匹配control72次更新、164次监督决策；RL72组/288条轨迹/656次策略决策，600次策略源码请求加200条继承prefix共800查询账目，实际15次RL更新、50个同奖组（49全对/1全错）和7个待裁定组跳过。完整回归1989项通过（3跳过），396视图/72对匹配、全部source/code/model/data收据及4个检查点通过；SFT/reference504张量逐项相等，control与RL各504个有限张量变化。没有继承旧SFT/RL权重，primary始终第72组，无中途评测选点。

| 同一v11开发集 | 确认通过 | 待裁定 | 确认失败 | 完成率范围 |
| --- | ---: | ---: | ---: | --- |
| 新SFT252起点 | 2 | 3 | 1 | 2/6–5/6 |
| 再SFT72对照 | 6 | 0 | 0 | 6/6 |
| RL72主终点 | 2 | 4 | 0 | 2/6–6/6 |

RL整体mean_reward仍为null；mean_verified_reward=1只涵盖2行，不可比较成整体奖励提升。15个更新组fixed128/group4组合目标均值−0.0143787674，最后−0.1352965210；加权KL均值0.000316/最后0.000966，梯度0.114812–0.708831（最后0.144290），全部有限，优化动作token clipping0/6853，没有正终态clamp。SFT/control首末CE来自不同view，不作配对收敛结论。训练288行有245确认成功、27确认失败、16待裁定，完成率下界85.07%、上界90.625%，已验证奖励均值0.844118；这些训练数不代表泛化。

只读源码复核保留原分数：L1 retrieve的A updates_after entry未收录但所选声明24+全函数实际闭合，和baseline相同；Lender organize helper checks_result_of hook方向错误且getter未连接；Lender retrieve hook precedes helper是入口/返回时序歧义；Lender unavailable的helper实际不可得，改为hook computes_from getter仍缺调用/返回桥，不能从goal或名称补足。失败变pending不是补证收益。本轮未证明RL优于SFT对照；只使用2个已反复查看的开发案例，不能声称独立泛化或自然不足消除率。test仍未读预测，不自动扩展实验。

R6历史输入为[completion-pilot-v8](../datasets/public-evidence-rl-20261115/completion-pilot-v8/manifest.json)，对应[annotations-reviewed-v5](../datasets/public-evidence-rl-20261115/annotations-reviewed-v5.json)与[暴露审计](../datasets/public-evidence-rl-20261115/completion-pilot-v8-inputs/prior-exposure-audit.json)，manifest SHA-256为`54588851a815a069ff4760dee88acadff34ca1b5e88238e3c0e539308324f898`。在原135条允许边上，只增加Compound的entry→实际`balanceOf`调用点真边至136条，并明确复核两条错误typed endpoint：Reserves的后置shortfall检查不能guard前置setup，Footium的sent结果检查应指向实际call而非entry。负关系support分别绑定两个反例端点，Footium的实际call98行作为额外复核依据，不强迫在不可得时取回它才能否定错误端点。34条mandatory和全部旧rationale保留，不声称库存穷尽。

历史[v7](../datasets/public-evidence-rl-20261115/completion-pilot-v7/manifest.json)对应[annotations-reviewed-v4](../datasets/public-evidence-rl-20261115/annotations-reviewed-v4.json)；其[系统逐源复核](../work/public-evidence-rl-20261115/relation-inventory-review-v4.json)仅追加22条明确表达式/值绑定与support的允许关系：train6、dev3、test2、隔离11，allowed从113到135，没有机械生成所有逆边或修改当时奖励数学。公开guide澄清`computes_from`包括可见索引、调用实参、谓词及identity表达式的实际消费，不把仅形参声明或隐藏callee结果效果当依据；`checks_result_of`要有明确结果、返回数据有效性或后置条件检查，只有实参转送不足以成立。

20个source-bound annotation中原6例仍隔离，保留同一批14个案例/项目、42个基础身份、源组、split、source及goal。v8的42行全部改为明确v4协议与私有裁定字段；只有train的3行增加Compound允许边，6行记录两条反例关系（每案例三变体）。准入库存为83条允许边、2条反例；整份annotation为136/2条。v8基础required/cover teacher均42/42完成且reward已验证，分别70/112次真实step，34项prepare/裁定/packet定向测试通过；182个提示状态无private裁定字段泄漏。这验证数据与流程，不是模型质量。

保留历史v7相对v6仅15/30、3/6、3/6行追加允许关系、support和审阅依据；当时42/42基础teacher经70次真实step回放exact、22项prepare/packet测试通过。保留的[v6](../datasets/public-evidence-rl-20261115/completion-pilot-v6/manifest.json)三份JSONL与[v5](../datasets/public-evidence-rl-20261115/completion-pilot-v5/manifest.json)字节一致，其历史改动仅为失败塑形实现收据。审计明确这些来源已用于先前训练/开发，不声称新模型未曾暴露；所有旧版本及R4/R5冻结代码原样保留。

| Split | 案例/项目（按源组计） | Tasks | 范围 |
| --- | ---: | ---: | --- |
| train | 10 | 30 | 6 种证据机制 |
| validation | 2 | 6 | 已反复查看的 access_control 开发案例 |
| test | 2 | 6 | 仅 access_control，当前训练不读取 |

42 tasks 不是 42 个独立案例，训练增强 view 也不增加独立案例数。分组依赖当前来源与项目/clone 信息，尚未解析的上游关系仍是限制。validation 的两个项目已用于错误分析和协议开发，属于开发回归，不能声称独立泛化。此数据人为控制缺失与不可得，仅检验训练流程，不能据此报告自然证据不足消除率或漏洞 P/R/F1。bad_randomness、historical_other、reentrancy、time_manipulation 缺失，其他训练机制也没有对应 validation 覆盖。家族字段仅路由证据机制，不构成漏洞真值。

当前入口`scripts/training/prepare_evidence_rl.py --task-mode packet`调用默认v4的`build_packet_episodes`，保留准入、最新项目/clone分组、SPDX、暴露隔离、privacy及防覆盖门禁，并拒绝同一数据目录混用packet协议。旧static/completion模式与冻结结果不变，显式legacy构造仍支持`reward_version='source_packet_v3'`。packet exact表示充分源证据包与组织覆盖，和旧数据v4 `source_completion_v2`的canonical-edge exact含义不同；当前v4还必须同时报告reward是否已验证。

**R6 [GPU训练已完成](../work/public-evidence-rl-20261115/completion-pilot-r6/training/status.json)，exit0：72组、288条轨迹、630次策略决策、559次真实源码请求，12次RL更新、54组零方差、6组待裁定跳过；SFT control完成72次更新、162次监督决策。** [最终开发评测](../work/public-evidence-rl-20261115/completion-pilot-r6/training/evaluation-summary.json)中RL确认通过5/6、失败1、pending0，平均奖励0.766667；organize2/2、retrieve2/2、unavailable完整包1/2。共同SFT起点与control均确认通过4/6、失败1、pending1，完成率范围4/6至5/6，额外SFT与RL均未建立确定的整体收益。仅2个开发案例，不认证泛化。

R6的[307文件代码快照](../work/public-evidence-rl-20261115/completion-pilot-r6/code/)、[source-snapshot.json](../work/public-evidence-rl-20261115/completion-pilot-r6/source-snapshot.json)和[CPU预检](../work/public-evidence-rl-20261115/completion-pilot-r6/preflight/status.json)保留。1970项CPU回归（3跳过）、最终39项定向测试及[preflight审计](../work/public-evidence-rl-20261115/completion-pilot-r6/preflight-audit.json)通过；[完成态执行审计](../work/public-evidence-rl-20261115/completion-pilot-r6/completion-audit-fp32.json)已通过：288条轨迹、630次决策回放，504个RL张量均改变且有限，SFT/reference逐张量相等。首轮审计因2处FP32归约重组误差失败（最大2.806e-7），原失败保留；单独修订审计仅放宽这一项的浮点比较容差，6项针对测试通过，其余检查不变。此审计不认证源支持库存完整或模型质量。Receiver另有7条旧正奖励轨迹缺少持久存储绑定的运行时源上下文，其中第10组曾更新参数；执行一致性不等于训练包源证据充分。正在准备独立新数据修复，R6原始结果不改写。R6使用v8 `source_packet_v4`，从固定[R4 adapter-sft](../work/public-evidence-rl-20261115/completion-pilot-r4/training/adapter-sft/)开始，继承252次SFT、不继承RL，本次warmup0；72次同view control与72组RL、seed42、cover teacher、fixed128和终态优势约束均按预声明完成，第72组始终是primary。

**[R5已受控停止](../work/public-evidence-rl-20261115/completion-pilot-r5/controlled-stop.json)，原定primary72已取消。** R5原计划0新增SFT/72次SFT control/72组RL，从同一个pre-RL R4 SFT parent开始。实际control72次、162个决策完成；RL完成29组、116条轨迹、250个决策、9次优化器更新，20组零方差跳过；第30组期间受控SIGINT，最新保存的[checkpoint18](../work/public-evidence-rl-20261115/completion-pilot-r5/training/checkpoint-rl-000018/)保留。`status.json`保留`failed/KeyboardInterrupt`，不是数值崩溃。[冻结306文件代码](../work/public-evidence-rl-20261115/completion-pilot-r5/code/)、[快照](../work/public-evidence-rl-20261115/completion-pilot-r5/source-snapshot.json)、[状态](../work/public-evidence-rl-20261115/completion-pilot-r5/training/status.json)、[run](../work/public-evidence-rl-20261115/completion-pilot-r5/training/run.json)与[日志](../work/public-evidence-rl-20261115/completion-pilot-r5/training.log)均保留，没有最终72组RL结果。R5[初态基线](../work/public-evidence-rl-20261115/completion-pilot-r5/training/eval-sft-summary.json)exact3/6、retrieve1/2只复现继承SFT parent，不是RL改善。

R5第11组trajectory1/2正确提出Compound entry→实际`balanceOf`调用点123行，却因未列入v7库存得到−0.566667；逐源裁定应为1，实际终态advantage均为−0.371946。这不是把`receipt_check`误当函数调用，而是已有entry→callsite几何下的真边。由此确认根本问题是让未裁定边污染组相对反馈，而非再多补几条库存就能解决。v8以显式正负裁定与整组弃权阻止该类未验证反馈进入优化；该协议修正本身不是训练收益。

**[R4 已受控停止](../work/public-evidence-rl-20261115/completion-pilot-r4/controlled-stop.json)，没有最终 `adapter-rl` 或原定 primary72 评测。** R4使用保留的v6，从预先固定的R3 `adapter-sft`出发，原计划72次SFT/72次SFT control/72组RL。实际72次SFT（172个示范决策）与72次control（162个决策）完成且保留；RL完成31组、124条轨迹、275个决策，发生8次实际RL更新、23组零方差跳过，最新保存的[checkpoint-rl-000018](../work/public-evidence-rl-20261115/completion-pilot-r4/training/checkpoint-rl-000018/)保留。第32组期间受控SIGINT，`status.json`保留`failed/KeyboardInterrupt`；这不是数值崩溃。[冻结代码](../work/public-evidence-rl-20261115/completion-pilot-r4/code/)、[快照](../work/public-evidence-rl-20261115/completion-pilot-r4/source-snapshot.json)、[CPU预检](../work/public-evidence-rl-20261115/completion-pilot-r4/preflight/status.json)、[状态](../work/public-evidence-rl-20261115/completion-pilot-r4/training/status.json)与[日志](../work/public-evidence-rl-20261115/completion-pilot-r4/training.log)均保留。

停止依据是[固定动作库存重放](../work/public-evidence-rl-20261115/completion-pilot-r4/inventory-replay-stopped.json)：保持模型实际动作、原v6评分数学和真实工具返回不变，只补入逐源复核的库存，275次prompt不变性检查及226次真实工具返回回放通过。第11组trajectory3的reward由−0.566667改为1，改变了该组实际使用的advantage反馈。因此停止原定72组，再从pre-RL SFT重启。固定旧动作的标签修正也让旧SFT多命中一项；这是纠正误罚，不是RL训练收益。R4的SFT/control工件仍有效，但其部分RL更新已经使用错误库存反馈，不能把该运行写成完成的干净72组实验。

cover teacher的请求路线只依赖公开catalog顺序及当前visible/attempted IDs，每次最多请求两个尚未看到且未尝试的范围；不会用私有required IDs挑检索目标。组织监督仍使用复核annotation，实际采样策略自行决定请求与停止，不被强制执行cover路线。R6 control/RL从同一固定SFT parent分支并使用匹配的view/initial-state计划；实际曝光、待裁定跳过和有效更新分别记账，不以计划次数冒充完成计数。R4/R5的control均完成72次，RL分别只完成31/29组，不能写成实际曝光相等。

已停止R4的四个检查点曾在统一v7提示与`source_packet_v3`协议上[重新生成实际轨迹](../work/public-evidence-rl-20261115/completion-pilot-r4/reviewed-evaluation-v7/interim/summary.json)，同一批6个开发任务的历史interim结果如下；这不是R5/R6结果，也不是任何primary72结果：

| v7 interim exact | parent R3 SFT | R4 SFT72 | R4 control72 | R4 RL18 |
| --- | ---: | ---: | ---: | ---: |
| 全部任务 | 1/6 | 3/6 | 2/6 | 4/6 |
| organize | 1/2 | 1/2 | 0/2 | 1/2 |
| retrieve | 0/2 | 1/2 | 0/2 | 2/2 |
| unavailable完整包 | 0/2 | 1/2 | 2/2 | 1/2 |

这组重生成与固定旧动作的标签重放是两项不同诊断。R5/R6 parent在读取新分数前已固定，不据RL18或其他中间分数改选检查点。R4/R5原定primary72均未完成且已取消，R6独立预声明primary72；旧v7严格点分数不能直接与v8 pending占位或全N上下界混比。仅两个已反复查看的开发项目不足以支持独立泛化或稳健收益结论，test仍不开预测。

固定 R3 检查点在新 packet 协议下的[真实重推理汇总](../work/public-evidence-rl-20261115/completion-pilot-r4/existing-checkpoints/summary.json)已产生；以下不是 R4 训练结果，每条件仍只有同一批 6 个开发任务：

| 条件 exact | R3 SFT | R3 SFT control | R3 RL36 |
| --- | ---: | ---: | ---: |
| natural | 1/6 | 2/6 | 2/6 |
| catalog_prefilled | 2/6 | 1/6 | 1/6 |
| retrieve（两条件均） | 0/2 | 0/2 | 0/2 |

`natural` 是原始受控初态的条件名，不表示自然发生的不足案例。目录预补齐经过真实工具返回，但会改变上下文，表现也可能下降，因此不是数学上界。两条件用于诊断证据获取与补回后的组织，不能凭额外 context、更少查询或协议改义宣称训练收益；未读取 test 预测。

**[completion-pilot-r3](../work/public-evidence-rl-20261115/completion-pilot-r3/) 已在 checkpoint36 后受控 SIGINT 停止。** 原因与收据见 [controlled-stop.json](../work/public-evidence-rl-20261115/completion-pilot-r3/controlled-stop.json)，[checkpoint-rl-000036](../work/public-evidence-rl-20261115/completion-pilot-r3/training/checkpoint-rl-000036/)完整保留。已完成 180 次 SFT warmup/300 个示范决策、72 次 SFT control/120 个决策，完成 36 组 RL/144 条轨迹/219 个决策，发生 13 次 RL 更新、23 组零方差跳过。第 37 组期间受控中断，不能写成原计划 72 组已完成。[status.json](../work/public-evidence-rl-20261115/completion-pilot-r3/training/status.json)记录 `failed/KeyboardInterrupt`；[停止收据](../work/public-evidence-rl-20261115/completion-pilot-r3/controlled-stop.json)明确这是控制决策，非数值崩溃。[run.json](../work/public-evidence-rl-20261115/completion-pilot-r3/training/run.json)、[冻结代码](../work/public-evidence-rl-20261115/completion-pilot-r3/code/)、[源码快照](../work/public-evidence-rl-20261115/completion-pilot-r3/source-snapshot.json)、[CPU 预检](../work/public-evidence-rl-20261115/completion-pilot-r3/preflight/)及 [日志](../work/public-evidence-rl-20261115/completion-pilot-r3/training.log)均保留。

停止暴露的是**角色与评分架构错误**：组织器应准备给独立 verifier 的充分源包，旧评分却强迫它复刻唯一 canonical 图。真实 L1Block 的 guard 源码完整，搭配 entry→assignments 的真 value-flow 或先后关系即可构成合法组织；漏掉某条 canonical 边不等于证据不足或 unsafe。v6 接受这些替代组织，同时严格拒绝漏 guard、缺 bridge，或 unknown 中丢弃仍可证明的组件。该协议改义不能算作模型训练收益。

r3 当时针对逐条回放问题做了下列修改；它们属于已停止的 v4/`source_completion_v2` 历史运行，仍未解决上面的唯一 canonical 图角色错误：

1. **有限真边库存不完整**：旧评分把所有非 mandatory 边当作 unsupported。L1Block 的参数入口→赋值 value flow、Lender 的实际参数/返回流因此可能被误罚。新 annotation 分离 mandatory 与逐源复核的 allowed 边；未列入 allowed 仍表示未复核，不能宣称该关系已被源码否定。
2. **遗漏 bridge 支持**：两个端点可见不一定足以建立调用或值流。`relation_supports` 显式记录第三片段；缺少支持时不要求也不允许强画该边。
3. **组织无法恢复**：旧 `unsupported_history` 会让已经完整纠正的终态继续丢分。新协议保留错误提案审计，并按最终有依据的组织与真实 provider 结果判断完成；不伪造检索结果来解除缺口。
4. **错误终态仍获正相对优势**：组内相对排名可能给一个仍然错误的终态正 advantage。`--safe-terminal-advantages` 仅把实际结束轨迹的 unsafe 决策的正 policy advantage 钳到 0，负优势保留，较早查询决策仍用原始组内优势；原始优势与钳制量分别记录。这是显式受约束的 GRPO 派生变体，不冒称未修改 GRPO。
5. **采样长度参与损失缩放**：旧实现按每条采样轨迹自己的动作 Token 总数归一。r3 使用 `--rl-normalization fixed --rl-token-scale 128`，每个动作 Token 按固定常数缩放，去掉该采样长度分母。128 是损失缩放常数，不是 Token 预算、响应长度或调用数成本目标；输出上限仍为 256，总容量仍为 4096。
6. **固定 ID/单一缺口与状态**：`--augment-train` 只对 train 重映射 E 数字 ID、打乱顺序，枚举 singleton/double mask，优先切断 mandatory 支持图，再覆盖原始缺口；保持至少一个 required 前提及一个复核干扰片段可见。恢复初态通过真实额外非必需读取构建，可以保留待修正的遗漏组织。源码、引用、关系语义和源组身份不变，validation/test 不增强。可枚举 mask 不等于实际优化已覆盖；实际 view 和访问计数另记账。

r3 原计划为 **180 次 SFT warmup、72 组 RL（每组 4 条轨迹）、72 次 SFT continuation control**。两分支共享 warmup 与逐项相同的 72 个计划 view/initial state；control 已完成 72 次，RL 只完成前 36 组，不能把计划共享写成实际曝光全部相等。control 后精确恢复 warmup 权重与 RNG，再开始 RL；control 更新不混入 reference。预制恢复状态里的请求是继承上下文，逐轨迹出现不算新的 policy 请求；真实调用数不作为收益指标。

旧 r2 的 SFT/RL adapter 保持不变，已在 v4 新提示与协议上进行[真实重新推理](../work/public-evidence-rl-20261115/completion-pilot-r3/r2-reviewed-baselines/evaluation-summary.json)，不是只替换旧动作的评分：

| v4 复核基线 exact | r2 SFT adapter | r2 RL adapter |
| --- | ---: | ---: |
| 全部固定 6 任务 | 1/6 | 1/6 |
| organize | 0/2 | 0/2 |
| retrieve | 0/2 | 0/2 |
| unavailable 完整包 | 1/2 | 1/2 |

这组是旧数据v4/`source_completion_v2`历史基线；不能与之后`source_packet_v3`或当前`source_packet_v4`不同含义的exact直接混比。每次packet运行须在同一冻结协议下建立基线与对照，不能把提示、inventory或评分修正当作训练收益。test仍不开预测，不据此自动扩大规模。

**[completion-pilot-r2](../work/public-evidence-rl-20261115/completion-pilot-r2/) 已完成，exit 0，但补证质量未达标**。日志参数重名问题修复后，r2 从 base 模型按 r1 相同训练参数完整重跑，未接续 r1 的 SFT adapter。[training/status.json](../work/public-evidence-rl-20261115/completion-pilot-r2/training/status.json)记录完成状态，运行工件位于：

- [code/](../work/public-evidence-rl-20261115/completion-pilot-r2/code/) 与 [source-snapshot.json](../work/public-evidence-rl-20261115/completion-pilot-r2/source-snapshot.json)：修复后的冻结代码与数据身份。
- [training/](../work/public-evidence-rl-20261115/completion-pilot-r2/training/) 与 [training.log](../work/public-evidence-rl-20261115/completion-pilot-r2/training.log)：完整运行记录与执行日志。
- [evaluation-summary.json](../work/public-evidence-rl-20261115/completion-pilot-r2/training/evaluation-summary.json)、[completion-audit.json](../work/public-evidence-rl-20261115/completion-pilot-r2/completion-audit.json)及 [adapter-rl/](../work/public-evidence-rl-20261115/completion-pilot-r2/training/adapter-rl/)：固定 validation 对照、通过的离线回放/收据审计及本轮最终 RL adapter。

实际执行了 72 次 SFT 更新、120 个示范决策，随后采样 18 组 RL、72 条轨迹、149 个决策，并发出 77 次真实源码请求。SFT 与 RL 共享包含 30 个任务的冻结 train 池；SFT 实际见到 30 个 unique episode，RL 实际覆盖其中 18 个 unique episode 的子集，实际优化曝光集合不完全相同。6 组产生 RL 优化器更新，12 组因零方差跳过；6 次更新来自 organize 3 组与 retrieve 3 组。训练中的 unavailable 6 组 reward 均恒为 1，全部按零方差跳过，没有直接产生该变体的 RL 更新。reference 与 SFT adapter 逐张量完全相同；RL 相对 reference 的 504/504 个 adapter 张量改变且全部为有限值，证明本轮发生了独立于 SFT 的实际参数更新。

训练采样轨迹平均 reward 为 **0.8269444444**，exact 为 **63/72**。最后一次有效更新是第 12 组，按轨迹动作 Token 权重汇总并对组内 4 条轨迹平均：policy loss **0.0001084217**、total loss **0.0001210857**、KL **0.0006339585**。这些训练值不代表固定开发 validation 上的补证能力。

以下保留 r2 的旧 v2 数据与旧评分协议原始数字，不覆盖为新协议结果。两案例均属 access_control，每例派生三种任务：

| 指标 | SFT | RL |
| --- | ---: | ---: |
| 完整证据包 exact | 1/6 | 1/6 |
| organize exact | 1/2 | 1/2 |
| retrieve exact | 0/2 | 0/2 |
| unavailable 完整包 exact | 0/2 | 0/2 |
| 不可得时真实失败请求、正确 missing 并保留 unknown | 2/2 | 2/2 |
| 动作/协议合法率（schema_valid，含请求合法性） | 4/6 | 6/6 |
| 平均 relation F1 | 1/6 ≈ 0.166667 | 1/6 ≈ 0.166667 |
| unsupported ready 次数 | 1 | 3 |

不可得两项任务中，SFT 与 RL 都实际查询并收到失败，报告正确 missing 且保留 unknown。旧 0/2 不能全部解释为虚构关系：L1Block 的 `entry passes_value_to assignments` 有直接可见参数/赋值依据，旧库存遗漏并在前缀和终态重复误罚；Lender 的 `transfer_hook guards market_lookup` 则没有相应可见依据。RL 的 L1Block retrieve 仍在未请求决定性 guard 时直接 ready，这是实际错误。查询变少不能当作收益。

结论是 **RL 更新真实发生，但没有证据支持补证能力相对 SFT 提升，质量未达标，不自动扩大规模**。本轮未对 test 开预测。最终回归见 [regression-final.log](../work/public-evidence-rl-20261115/regression-final.log)：1914 项测试，3 项 skipped，无失败；这与小样本 validation 的模型质量结论分别记录。

**[completion-pilot-r1](../work/public-evidence-rl-20261115/completion-pilot-r1/) 已失败**。已完成 72 次 SFT 更新、120 个示范决策；在第一组 RL 轨迹日志写入时，`trajectory_record` 的入参与元数据同时使用 `trajectory` 名称，触发 `TypeError: trajectory_record() got multiple values for argument 'trajectory'`。实际 RL 优化器更新为 0，不能将本轮称为已训练完成的 RL。r1 工件完整保留：

- [code/](../work/public-evidence-rl-20261115/completion-pilot-r1/code/) 与 [source-snapshot.json](../work/public-evidence-rl-20261115/completion-pilot-r1/source-snapshot.json)：运行所用冻结代码及数据身份。
- [training/run.json](../work/public-evidence-rl-20261115/completion-pilot-r1/training/run.json)：模型、算法、配置与代码/数据哈希；[status.json](../work/public-evidence-rl-20261115/completion-pilot-r1/training/status.json)及 [training.log](../work/public-evidence-rl-20261115/completion-pilot-r1/training.log)记录失败状态及已发生的执行。
- [preprocessing.json](../work/public-evidence-rl-20261115/completion-pilot-r1/training/preprocessing.json)：所有示范决策与检索后最大状态的未截断容量预检。

r2历史配置为Qwen2.5-Coder-3B-Instruct LoRA、72次SFT更新及18组RL，每组4条轨迹，实际曝光范围如上。其轨迹、工具返回、优势、优化器记录与权重差异通过旧协议离线回放审计；该审计证明执行一致性，不认证旧关系库存完整或模型质量。r3的旧协议及R4/R5的错误库存反馈运行均已受控停止，R6采用待裁定弃权协议建立匹配对照；test不用于调参与检查点选择。

当前packet数据准备命令使用R6冻结代码，仅冻结资料，不运行模型；匹配的代码身份见v8 manifest。`NEW_PACKET_DATA_NAME`必须替换为尚不存在的目录名，现有v8及旧版本不覆盖：

```bash
.venv-train/bin/python -B \
  work/public-evidence-rl-20261115/completion-pilot-r6/code/scripts/prepare_evidence_rl.py \
  --root . --task-mode packet --seed 42 \
  --annotations datasets/public-evidence-rl-20261115/annotations-reviewed-v5.json \
  --admitted work/public-evidence-rl-20261115/dedup-admitted.jsonl \
  --coverage work/public-evidence-rl-20261115/dedup-existing-family-coverage.json \
  --exposure-audit datasets/public-evidence-rl-20261115/completion-pilot-v8-inputs/prior-exposure-audit.json \
  --output datasets/public-evidence-rl-20261115/NEW_PACKET_DATA_NAME
```

R6完整CPU预检命令使用其冻结snapshot与已声明配置，输出使用新路径。此命令只重做CPU预检；GPU阶段在全量CPU回归及preflight审计通过后启动，不恢复或覆盖旧run：

```bash
.venv-train/bin/python -B \
  work/public-evidence-rl-20261115/completion-pilot-r6/code/scripts/train_evidence_completion.py \
  --root . --data datasets/public-evidence-rl-20261115/completion-pilot-v8 \
  --model .models/Qwen2.5-Coder-3B-Instruct \
  --init-adapter work/public-evidence-rl-20261115/completion-pilot-r4/training/adapter-sft \
  --sft-steps 0 --sft-learning-rate 1e-4 --sft-control-steps 72 \
  --rl-steps 72 --group-size 4 --learning-rate 2e-5 \
  --teacher-retrieval-policy cover --skip-base-eval \
  --rl-normalization fixed --rl-token-scale 128 \
  --safe-terminal-advantages --augment-train --balanced-exposure \
  --rank 16 --lora-alpha 32 --temperature 0.8 \
  --clip-epsilon 0.2 --kl-beta 0.02 --max-grad-norm 1.0 \
  --max-length 4096 --max-new-tokens 256 --seed 42 --save-every 18 \
  --train-episodes 0 --eval-split validation --eval-episodes 100000 \
  --dry-run --output work/public-evidence-rl-20261115/NEW_R6_PREFLIGHT
```

以下三段只归档已停止r3的原配置复现，使用旧v4/`source_completion_v2`，不是当前R6命令。`NEW_DATA_NAME`、`NEW_PREFLIGHT_NAME`、`NEW_RUN_NAME`均须替换为新目录；不恢复或覆盖任何旧run：

```bash
.venv-train/bin/python -B \
  work/public-evidence-rl-20261115/completion-pilot-r3/code/scripts/prepare_evidence_rl.py \
  --root . \
  --annotations datasets/public-evidence-rl-20261115/annotations-reviewed-v3.json \
  --admitted work/public-evidence-rl-20261115/dedup-admitted.jsonl \
  --coverage work/public-evidence-rl-20261115/dedup-existing-family-coverage.json \
  --exposure-audit datasets/public-evidence-rl-20261115/completion-pilot-v4-inputs/prior-exposure-audit.json \
  --task-mode completion --seed 42 \
  --output datasets/public-evidence-rl-20261115/NEW_DATA_NAME
```

CPU 预检会重放示范与实际检索，读取本地分词器，不加载模型权重：

```bash
.venv-train/bin/python -B \
  work/public-evidence-rl-20261115/completion-pilot-r3/code/scripts/train_evidence_completion.py \
  --root . --data datasets/public-evidence-rl-20261115/completion-pilot-v4 \
  --model .models/Qwen2.5-Coder-3B-Instruct \
  --max-length 4096 --max-new-tokens 256 --seed 42 \
  --sft-steps 180 --sft-control-steps 72 --rl-steps 72 --group-size 4 \
  --rl-normalization fixed --rl-token-scale 128 \
  --safe-terminal-advantages --augment-train --balanced-exposure \
  --dry-run --output work/public-evidence-rl-20261115/NEW_PREFLIGHT_NAME
```

以下是 r3 原计划的 GPU 命令归档；72 组是配置目标，实际在第 36 组 checkpoint 后停止：

```bash
.venv-train/bin/python -B \
  work/public-evidence-rl-20261115/completion-pilot-r3/code/scripts/train_evidence_completion.py \
  --root . --data datasets/public-evidence-rl-20261115/completion-pilot-v4 \
  --model .models/Qwen2.5-Coder-3B-Instruct \
  --output work/public-evidence-rl-20261115/NEW_RUN_NAME/training \
  --sft-steps 180 --sft-learning-rate 1e-4 --sft-control-steps 72 \
  --rl-steps 72 --group-size 4 --learning-rate 2e-5 \
  --rl-normalization fixed --rl-token-scale 128 \
  --safe-terminal-advantages --augment-train \
  --rank 16 --lora-alpha 32 --temperature 0.8 \
  --clip-epsilon 0.2 --kl-beta 0.02 --max-grad-norm 1.0 \
  --max-length 4096 --max-new-tokens 256 --seed 42 \
  --balanced-exposure --save-every 18 \
  --train-episodes 0 --eval-split validation --eval-episodes 100000
```

## 2026-11-12：候选生成 SFT 与协同

2026-11-12 的 500 条样本实际训练、78 条留出对照及 3 例协同结果见 [最终运行报告](../work/small-model-candidates-20261112/execution-report.md)。

Implementation dated 2026-11-12. The first run uses `Qwen/Qwen2.5-Coder-3B-Instruct` with LoRA and retains the existing 14B evidence verifier. Actual training, held-out evaluation and bounded collaboration observations belong in the final runtime report under `work/small-model-candidates-20261112/`; the implementation report is `task-3-report.md`. Code or CPU tests alone do not establish model quality or reduced insufficient rates.

The prepared public corpus is `datasets/small-model-public-500-v2`: 500 train, 84 validation, 78 test rows, with six training categories. It contains positive-only, incomplete and imbalanced annotations. Unlabelled code is not a safe negative. Project connections group rows where metadata exists; anonymous SFT rows use clone/family grouping, which cannot prove upstream project independence. The corpus manifest records revisions, source and output hashes, exclusion statistics, grouping and tokenizer identity. Existing evaluation corpora and detected clones are excluded before splitting. Test rows are never loaded during training or development validation.

The shared `candidate_messages` prompt uses numbered, comment-stripped source windows and neutral file aliases. Gold audit explanations and metadata are excluded from inputs. SFT supervises assistant tokens and EOS only; prompt and padding tokens are masked. Source comments are stripped before slicing windows so a multiline audit comment cannot leak across a boundary. A target span must remain wholly within its visible source window.

The actual corrected training output is `work/small-model-candidates-20261112/train-qwen3b-v2-r1/adapter`. The earlier `train-qwen3b-v2` is a failed run; preserve its failure record. Do not reuse its path as the trained adapter. Frozen training snapshots and real runs are owned by the runtime controller.

```bash
python3 scripts/training/train_small_candidate.py \
  --data datasets/small-model-public-500-v2 \
  --model .models/Qwen2.5-Coder-3B-Instruct \
  --model-provenance work/small-model-candidates-20261112/model-provenance.json \
  --output work/small-model-candidates-20261112/train-qwen3b-v2-r1
```

This is the original launch shape, not an instruction to overwrite/restart the existing run. Training and inference commands refuse output replacement; explicit training resume requires the original settings and an existing checkpoint. First use `--preprocess-only` with a fresh output directory when checking new corpus settings.

For isolated held-out comparison, `predict_small_candidate.py --mode dataset_windows --compare-base --adapter ... --input .../validation.jsonl` writes base, tuned and comparison artifacts and combined phase usage. Test evaluation additionally requires `--split test --final-test-evaluation` and is reserved for the final frozen run. Annotated overlap precision measures agreement with incomplete labels, not factual vulnerability correctness.

For collaboration, first generate one full-source record artifact, then release the training/inference GPU and restore the dedicated verifier service with its recorded original arguments. This supports sequential execution on one GPU:

```bash
python3 scripts/training/predict_small_candidate.py \
  --input work/small-model-candidates-20261112/integration-demo-inputs/c003.json \
  --mode full_record \
  --adapter work/small-model-candidates-20261112/train-qwen3b-v2-r1/adapter \
  --output work/small-model-candidates-20261112/c003-candidates.json

python3 scripts/experiments/run_small_large_evidence.py \
  --record work/small-model-candidates-20261112/integration-demo-inputs/c003.json \
  --prediction work/small-model-candidates-20261112/c003-candidates.json \
  --small-model .models/Qwen2.5-Coder-3B-Instruct \
  --adapter work/small-model-candidates-20261112/train-qwen3b-v2-r1/adapter \
  --model Qwen2.5-14B-Instruct \
  --tokenizer .models/Qwen2.5-14B-Instruct \
  --api-base http://127.0.0.1:8114/v1 \
  --temperature 1 --candidate-discovery source_patterns_v1 \
  --execution-steps --reasoning-method grounded_evidence_v2 --full-report \
  --input-encoding shared_structures_v1 \
  --total-budget 1048576 --context-window 98304 --max-output-tokens 4096 \
  --output work/small-model-candidates-20261112/c003-collaboration.json
```

Choose fresh prediction and collaboration output paths. The tokenizer path must match the served verifier. `--dry-run` validates candidate artifacts and prepares verifier requests without a verifier call. Temperature and candidate discovery above are explicit existing experiment settings; generic API defaults remain unchanged. This bounded demonstration is not a new comparative benchmark or a restart of the paused v11 experiment.

`analyze_small_large` publishes protocol `elsa-small-large-evidence-v1`, a candidate-stage model identity, full attempted-call ledger, skipped windows, per-proposal decisions, the source-bound derived verifier input, downstream result and combined actual usage. Only single-record `full_record` artifacts are accepted; multi-record and `dataset_windows` artifacts are rejected explicitly. Missing or unknown static upstream cost is rejected when the field is present; an absent field or exact known zero is accepted. Existing static evidence reports are preserved, even when their spans overlap small-model proposals. A finite cap and deterministic deduplication apply only to newly added small hypotheses.

The consumer reconstructs source/window/alias bindings, shared prompt messages, rendered prompt hashes and input token IDs using the matching small tokenizer. It redecodes output IDs, checks token counts/hashes and reparses raw output rather than trusting stored candidates. The CLI verifies local base, tokenizer and adapter file hashes and adapter/base binding. Python callers provide a trusted tokenizer and may supply `expected_small_model` to bind independently verified file identity. Hashes establish consistency and source/model-content binding; an offline JSON artifact cannot authenticate who actually executed a model, elapsed times or the absence of unrecorded calls.

Generated prose never becomes a proved fact: the ledger retains the proposed question, while the verifier receives a neutral hypothesis with exact excerpts and coordinates derived locally. Empty, invalid, capped or omitted candidates never establish safety. Broad valid line spans may still be ambiguous to the existing evidence extractor; those candidates can remain insufficient. The verifier's existing semantic policy is unchanged.

Every actual candidate attempt is charged, including invalid JSON and rejected candidates. Oversized skipped windows incur zero calls. Pending reservations and caught failures retain unknown completion/total usage and block downstream verification. Unknown verifier usage propagates to the combined total. `--total-budget` includes candidate tokens and allocates only the remainder to the verifier; already incurred candidate cost remains reported if it exhausts the budget. Exact known-zero upstream usage belongs only to the derived verifier substage, and the enclosing wrapper prominently retains small-stage costs. Progress output persists pending downstream ledgers before transport; `.status.json` retains failure status and the last available usage. Verifier elapsed time measures wrapper-observed wall time for that substage.

Candidate diagnostics remain advisory. Boundary validation cross-checks reviewed event status against accepted responses and rederives terminal no-addition provider outcomes when original source is supplied. Mixed candidate outcomes remain distinct. Without source, terminal outcomes can only be checked for typed structure and internal consistency. Legacy rows may omit the diagnostic projection.

Capacity-stop records produced by the current runtime use `supplement_capacity_policy=request_capacity_v1`. They record the actual proposed request hash and input count, output limit, tokenizer fingerprint and the exact preceding ledger position/charged usage. Source validation reconstructs the proposed packet and messages; arithmetic checks use the recorded limits and that historical ledger prefix, excluding future calls. The collaboration wrapper additionally supplies its exact local verifier tokenizer to `validate_versions` to recheck the proposed input count. A source-only validator without that tokenizer cannot independently establish token-count accuracy. Legacy capacity events without this record remain accepted with source-derived outcomes and strict event-shape checks, but their historical capacity decision has no request-token provenance. Round-limit events never contain provider outcomes; a capacity stop requires actual added provider facts, while no-addition stops retain their own typed outcomes and aggregate reasons.
