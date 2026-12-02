# 2026 年公开标注的 Solidity 九类合约集

截至 2026-11-22，共收录 **200 份可编译的具名合约**，覆盖 110 个仓库或出版物标识。87 份来自本轮新采的材料，113 份复用已有清单中通过本轮核验的样本。17 份合约有多类标注，共计 218 个已知阳性的“合约 × 类别”对。85 份来自公开真实审计，其余 115 份来自作者教学或竞赛题、研究数据集和教学重实现。这是正例集合，未标注的其他类别仍是未知。

## 数量与抽样

| SmartBugs 类别 | 200 份的抽样主类 | 200 份的全部已知阳性 | 168 份配额子集的全部已知阳性 | 200 份中来自真实审计的阳性 |
|---|---:|---:|---:|---:|
| 访问控制 | 27 | 33 | 22 | 31 |
| 算术上溢或下溢 | 25 | 25 | 22 | 10 |
| 弱随机性 | 24 | 25 | 22 | 1 |
| 拒绝服务 | 27 | 38 | 22 | 37 |
| 交易顺序依赖 / 抢跑 | 22 | 22 | 22 | 12 |
| 重入 | 22 | 22 | 22 | 8 |
| 短地址 | 1 | 1 | 1 | 0 |
| 时间依赖 / 时间操纵 | 26 | 26 | 22 | 0 |
| 未检查底层调用 | 26 | 26 | 22 | 0 |

每份合约只占一个抽样名额，评分时保留全部已知类别。对 363 条已绑定公开标注的候选核对来源、日期、源文件、具名声明和编译结果后，272 条通过格式与去重筛查。固定选 200 份，以九类主类计数的平方和最小为首要目标，在同等分配中鼓励更多来源，并优先使用审计来源。选择过程不使用模型预测。仓库和出版物计数与独立作者、项目或机制数不同。[筛查台账](screening.csv) · [选样脚本](select_roster.py) · [全量索引](index.csv)

配额子集按每类最多 22 个**实际阳性**选择，保留所有多标签。168 份不同合约覆盖 177 个类别对，其中八类各 22 对，短地址 1 对。另有按主类各取 1 份的九份输入，适用于检查九类流程是否都能读取。论文中应列出各类分母。[配额子集](quota-panel.csv) · [九类输入冒烟样例](equal-strata-smoke.csv) · [机器可读统计](coverage.json)

## 来源、时间和定位

- GitHub 样本记录发布者、原始发现或预期标签、日期依据、固定提交、目标文件和具名声明行号。审计来源沿用上游报告和修复引用。报告给出的行、命名函数和整理者定位的操作分别保留证据类型。记录的日期指报告、注入变体或带标签教学源码的可核验公开时间。底本的年代另计。[合约和发现清单](contracts.jsonl)
- 出题机构 BCC-UKDW 的 Lucky Draw II 由公开区块信息决定中奖地址，源码包含实际领奖逻辑，其前身是 Cyfrin 课程。部分公开教学题同时提供修正版。仅原题通过的四份配对来源样本标为 `author_fixture_unverified_control`，对应修正不能作为安全负例。[竞赛课程源码](https://github.com/BCC-UKDW-org/challenge-ug-blockchain/blob/c9320437ad25728048f9c50acb25671078ffd690/ug-challenge/ug-challenge-4/src/LuckyDrawV2.sol) · [配对出版物](https://huggingface.co/datasets/zkaedi/solidity-vulnerability-energy-signatures-cleaned/tree/622b974c81c9b27c74d1f9212064a623285f8b83)
- Coimbra 数据仅使用作者 D1 终审阳性，绑定固定 Zenodo 版本、压缩包成员、人工判定条目及原文件哈希。NguyenLab 注入数据使用固定 Parquet 分片、行号、源码哈希、作者注入区间与历史父本分组。来源回执记录了换行造成的字节偏移差异和已核对的映射。[Coimbra 出版记录](https://zenodo.org/records/21136441) · [NguyenLab 固定版本](https://huggingface.co/datasets/nguyenlab/sc-ast-injected/tree/8263fdecd75ae0fbd2700b5a4e12c3495633f2c7) · [逐样本来源回执](evidence/published-evidence.json)
- 时间类 26 份中有 **17** 份来自同一作者的 `timestamp_unlock` 注入模板。模板写入时间阈值，并在资产操作前检查阈值，支持评估发布者定义的时间依赖。它本身不能证明链上可利用的时钟操纵。去掉该模板后余 **9** 份，配额子集则是 13 份该模板加 9 份其他样本。这 9 份也有各自的链时钟假设或教学范围。真实审计层的时间类是 0。[时间证据](evidence/time-screening.json)
- 短地址的唯一合约是 2026-10-20 公开的新实现，与早期 SmartBugs c130 同源。重命名、只改注释、仅展示地址缩写，以及在最终操作前回滚的候选均未算作新正例。在当前收录范围内，独立于旧基准的短地址父本为 0。[作者固定源码](https://github.com/jcltd303-hub/SmartKontrakt/blob/780a8ccccea0344280035423720d9f32729d2633/foundry/poc-fixtures/src/ShortAddressExample.sol) · [短地址筛查](evidence/short-screening.json) · [重复样本核对](evidence/short-duplicates.jsonl)

另归档 1 份有维护者确认的真实地址解码案例。OpenZeppelin 的 TRON 跨链桥修复了过短收款地址经定宽转换后被补零的问题。此处地址位于已解码的变长字段中，与经典 ABI 参数错位应分别报告。两个派生桥共享同一父类和修复，按一个根因登记。存档包含原受审父类、锁定依赖及类型检查回执。按固定源码和 stock Solidity 0.8.26 做了静态类型检查，三个受审目标均是抽象合约，该扩展案例单列于 200 份可编译具名目标之外。[公开修复与合并日期](https://github.com/OpenZeppelin/tron-contracts/pull/117) · [扩展案例](adjacent-address-width/contracts.jsonl)

## 泄漏与可复核性

原始源码和声明分别核对哈希及按标识符归一化的声明，另与本地 SmartBugs Curated 的 143 个文件、SolidiFI 的 350 个文件对照。注入候选每个已知父本最多取一份。全量表保留既有实验暴露记录，其中 17 份源码已在早期实验中评测。教学底本、同一仓库和同一注入模板应在训练、调参和评测时成组隔离。时间筛选无法识别外部模型的全部预训练语料。[暴露及名称审查](name-and-exposure-audit.csv) · [既有审计样本验证](evidence/past-contracts-upstream.json)

模型输入采用中性文件名，按字节把源码注释替换成空白，保留原行号。合约、函数和字符串的名字保留。28 个目标合约名含与其已知类别相符的提示词，另有 26 个名字匹配通用漏洞提示词，两项可以重叠。清单、原始路径、编译器输入中的依赖名及标签均属于来源与评分材料。发布者提供的行号和整理者定位的区间可在 `locations.csv` 中按 `basis` 分开统计。许可证和上游标识以各源记录为准，部分公开来源未给出数据集级再发行许可。[位置清单](locations.csv) · [原始文件权利声明](evidence/source-notices.json)

## 实验输入与复核

- `sources/Cxxx.sol` 是模型读取的完整注释遮蔽源码。`contracts.jsonl` 同时保存本地哈希与上游原文件哈希。归档或 Parquet 中的样本以成员或字段定位；Markdown 教学源码保留到原文的偏移。
- `blind/source-records.json` 使用既有实验读取器要求的四个字段 `id`、`filename`、`source` 和 `snapshot_id`。`evaluation-bindings.json` 用于预测封存后映射金标。
- `compiler-inputs/` 含每份程序的标准 JSON 编译输入，包括依赖和设置。112 份为单文件程序，88 份带依赖。按 18 个官方 solc 版本的已校验二进制重编，200 份均得到指定合约的 AST 与非空创建字节码。验证针对可编译性、目标声明和输入身份，不执行部署或交易。[编译回执](compilation.jsonl) · [编译器版本和 SHA-256](compiler-releases.json)
- `score_reports.py` 读取封存的本方法报告，沿用原实验的标签投影与逐行引用检查。分别给出文件、具名合约和证据行三个层次的已知正例召回，并单列来源层和剔除时间锁模板后的结果。归档和 Parquet 沿用其真实出处。数据包本身不含模型预测。

在 ELSA 根目录运行下列命令复核。最后一行需要已有的封存预测报告。

```bash
python3 -B datasets/nine-family-contracts-2026-v1/verify.py
.venv-mythril/bin/python -B datasets/nine-family-contracts-2026-v1/select_roster.py
python3 -B datasets/nine-family-contracts-2026-v1/verify.py --compile --fetch-missing ~/.cache/elsa/solc
python3 -B datasets/nine-family-contracts-2026-v1/score_reports.py --reports reports.json --prediction-seal prediction-seal.json --output scores.json
```
