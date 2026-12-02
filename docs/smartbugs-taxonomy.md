# SmartBugs 类别、SWC 子类及工具接入验收

2026-10-31。本项只修复类别和工具报告接入，不启动模型，不宣称完成候选语义核验或提高 F1。

## 类别口径

SmartBugs 使用 DASP 大类，SWC 描述更具体的弱点，两者并非一一对应。以下是本项目针对当前数据的语义对应范围，**不是官方发布的完整交叉表，也不是将一个大类报告复制成多个 SWC 候选的规则**。依据为 [SmartBugs 类别定义](https://github.com/smartbugs/smartbugs-curated#vulnerabilities)、[SWC 条目](https://swcregistry.io/)及本地样本原始标注。

| SmartBugs 原始大类 | 本项目对应的具体子类 | 使用约束 |
| --- | --- | --- |
| reentrancy 重入 | SWC-107 | 按具体重入候选核验 |
| access_control 访问控制 | SWC-100 默认函数可见性；105 未受保护提款；106 未受保护自毁；112 不可信 delegatecall；115 tx.origin 鉴权；118 构造函数名称错误；124 任意存储写 | 必须按实际弱点拆分；不能全部映射为 105，也不能看到大类就生成全部子类 |
| arithmetic 算术问题 | SWC-101 | 此处针对溢出/下溢；并非所有数值精度问题都属于 101 |
| unchecked_low_level_calls 未检查低级调用 | SWC-104 | 未检查返回值；不能与检查失败后整体回滚的 113 混为一谈 |
| denial_of_service 拒绝服务 | SWC-113 调用失败阻塞；SWC-128 区块 Gas 上限阻塞 | 按原因区分；不是 DoS 的全部可能成因 |
| bad_randomness 弱随机性 | SWC-120 | 使用可预测/可操控的链上属性作为随机源 |
| front_running 抢跑/交易顺序依赖 | SWC-114 | 对应具体顺序依赖弱点 |
| time_manipulation 时间操纵 | SWC-116 | 以区块值代理时间 |
| short_addresses 短地址 | short_address；无专用 SWC 编号 | 保留独立基准类别，不伪造 SWC，也不映射为 116、128 或 133 |
| 本地历史 OTHER：未初始化存储 | SWC-109 | 原始标注为 OTHER - uninitialized storage；不是额外的 DASP 官方大类 |

SWC-109 指未初始化的**局部 storage 引用/指针**，与未赋值的普通状态变量或局部数值变量不同。该指针可能造成任意存储写，但不能因此把 109 与 124 全局视为同一个标签。[SWC-109 定义](https://swcregistry.io/docs/SWC-109/)

SWC-128 指工作量增长使操作超过区块 Gas 上限，数组清空也可能隐含大量工作。一个循环或“高 Gas”提示本身不证明拒绝服务成立。[SWC-128 定义](https://swcregistry.io/docs/SWC-128/)

SWC-113 关注外部调用失败如何阻塞业务。检查 send 返回值并 require 成功的代码可能产生该弱点，不能因为“已检查返回值”就视为业务安全。[SWC-113 定义](https://swcregistry.io/docs/SWC-113/)

## 当前实现与能力范围

报告映射统一在 `contract_evidence/common/taxonomy.py`；收集器和能力检查器使用同一份语义表。能力检查仍要求本机规则已注册/有可执行 XPath，且版本和命令匹配，映射表单独存在不能证明支持。

本次新增：

| 工具原生规则 | 规范化类别 | 验收 |
| --- | --- | --- |
| Slither uninitialized-storage | SWC-109 | 原生正反样例通过；历史 3 份同类报告可恢复 |
| SmartCheck SOLIDITY_GAS_LIMIT_IN_LOOPS | SWC-128 | 原生动态数组循环/固定次数循环对照通过 |
| Slither tx-origin / SmartCheck SOLIDITY_TX_ORIGIN | SWC-115 | 已注册规则与语义映射检查通过；本次未新增该类原生正反样例 |
| 原生或规范化 short_address 报告 | short_address | 严格证据包可接收；无报告仍为零候选；未确认三工具有专用规则 |

没有把 Slither costly-loop、uninitialized-state 或 SmartCheck SOLIDITY_EXTRA_GAS_IN_LOOPS 映射为上述漏洞。安装的 SmartCheck JAR 虽有 SOLIDITY_DOS_WITH_THROW 规则名，但 Patterns 为空，不能作为 SWC-113 能力依据。

当前已核对的部分能力如下（“待确认”表示没有足够的版本/规则依据，不等于工具绝对不支持）：

| 子类 | Slither 0.11.5 | Mythril 0.24.8 | SmartCheck 2.0.1 |
| --- | --- | --- | --- |
| SWC-100 | 待确认 | 待确认 | 待确认 |
| SWC-101 | 待确认 | 已确认 | 待确认 |
| SWC-104 | 已确认 | 已确认 | 已确认 |
| SWC-105 | 已确认 | 已确认 | 待确认 |
| SWC-106 | 待确认 | 已确认 | 待确认 |
| SWC-107 | 已确认 | 已确认 | 待确认 |
| SWC-109 | 已确认 | 待确认 | 待确认 |
| SWC-112 | 待确认 | 已确认 | 待确认 |
| SWC-113 | 待确认 | 已确认 | 待确认 |
| SWC-114 | 待确认 | 已确认 | 待确认 |
| SWC-115 | 已确认 | 已确认 | 已确认 |
| SWC-116 | 已确认 | 已确认 | 已确认 |
| SWC-118 | 待确认 | 待确认 | 待确认 |
| SWC-120 | 已确认 | 已确认 | 待确认 |
| SWC-124 | 待确认 | 已确认 | 待确认 |
| SWC-128 | 待确认 | 待确认 | 已确认（循环规则范围） |
| short_address | 待确认 | 待确认 | 待确认 |

“已确认”仅指当前版本配置有该类检测规则，不能推出整个类别完备覆盖、某次运行完整或该合约安全。Mythril 本次仅版本/规则检查，没有执行符号分析。

## 历史标签与报告审计

143 份冻结输入均按去注释后的 Solidity token 匹配到了本地原始样本，逐条记录源码哈希、原始标注行及报告映射变化。输出是审计建议，没有覆盖冻结输入或计算新指标。

| ID | 原始样本 | 旧标签 | 建议修订 | 依据 |
| --- | --- | --- | --- | --- |
| c073 | auction.sol | SWC-128 | SWC-113 | 退款失败使竞价回滚，标注处没有增长型工作量 |
| c129 | send_loop.sol | SWC-128 | SWC-113 | require(send) 阻塞退款；该快照数组仅含两项且没有增长接口，不能仅因遍历 length 就认定 Gas 上限 DoS |
| c075 | crypto_roulette.sol | benchmark_other | SWC-109 | 未初始化 Game storage 引用 |
| c110 | name_registrar.sol | benchmark_other | SWC-109 | 未初始化 NameRecord storage 引用 |
| c113 | open_address_lottery.sol | benchmark_other | SWC-109 | 未初始化 SeedComponents storage 引用 |
| c130 | short_address_example.sol | benchmark_other | short_address | 原始 SHORT_ADDRESSES 标注 |

其余 137 份并未全部完成人工 SWC 子类重审，尤其旧 SWC-105 的 18 份来自更宽的访问控制范畴，不能当作 18 份全部已验证的提款漏洞。新版标签配置不等于新版真值已全部验收。

此次映射可恢复历史上未分类的 29 条 SWC-128 候选、3 条 SWC-109 候选、6 条 SWC-115 候选。这是**报告条数**，不是漏洞数、正确分类数或召回增量。c129 的循环告警仍可以是候选，但上述固定数组条件需要后续核验拒绝其 Gas DoS 解释。

原来 6 份 SWC-128 中另 4 份 c076/c077/c078/c100 主要涉及数组重置/清空；此次循环规则接入并未恢复这些样本的 SWC-128 报告。短地址样本也没有因此自动获得候选。此两处继续作为具体覆盖缺口报告。

## 配置、验收与后续清单

新版配置 `examples/smartbugs_labels_v2.json` 包含 17 个明确子类及 no_target，供后续完成真值审定后显式使用。旧默认标签、冻结 records.json、labels.json 和结果文件保持原样。旧 benchmark_other 仅兼容历史记录，不能根据 gold、文件名或注释在推理路径自动拆分。

源码、标签审计、规则源码及文件路径留在本地；模型可见的 packet 只接收 allowlist 中的类别和结构化证据。

- [x] 类别语义表与独立新版标签配置。
- [x] SWC-109 / 128 原生规则接入及正反控制；tx.origin 明确映射。
- [x] short_address 类别、候选与证据包通路；无报告不生成候选。
- [x] 143 份本地来源匹配与 6 份标签修订建议；旧输入哈希不变。
- [ ] 短地址候选来源：当前三工具无已确认专用规则，尚未完成实际检测覆盖。
- [ ] SWC-128 数组清空等非显式循环形式的原生候选覆盖。
- [ ] 访问控制 18 份逐例确定 SWC 子类，再形成正式新版真值与同口径对比实验。

验收产物在 `work/smartbugs-taxonomy-20261031/`：`native-summary.json`、`native/` 原始输出、`label-audit.json`/`.csv`、`red.log`、`profile-red.log`、`green.log` 与完整测试日志。四个原生控制共执行八次 CPU 分析，模型调用数为零。

最终 `.venv-vllm/bin/python -B -m unittest discover -s tests -v`：442 项通过，无跳过。独立代码审查及文档/审计事实复核均无待修问题。
