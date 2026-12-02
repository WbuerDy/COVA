# 第 7 项：联合研判、定向补证及最终分类

> 使用 executing-plans 在现有工作区逐项实施；测试先行，最终独立代码审查。无 Git，保留 before/哈希/差异，不删除验收材料。

**Goal:** 将受限缺口请求转为相关本地结构化事实，再核验；完整记录停止原因、版本和全部请求用量。

**Architecture:** 新增 evidence_supplement.py 实现缺口选项、请求校验和本地库体事实展开；evidence_inference.py 增加协议版本3、候选 missing 请求、最多2轮补证及再核验；初始包及计划冻结不变，增强包单独版本化。runner 验证每个版本对应的请求；控制实验独立于数据集队列。

**Tech Stack:** Python unittest/jsonschema、既有 Projection/TokenBudget、Qwen2.5-14B 本地 tokenizer/已有96K服务。

**Spec:** docs/superpowers/specs/2026-10-31-ppt-aligned-refactor-design.md 第7项。

## Global Constraints

- 工具候选核验；不新增发现规则，不读真值选择证据。模型不接收源码、审计对象、模型自由文本或文件路径。
- missing仅允许固定类型及当前候选自己的事实ID；最多2个。supported/refuted不请求补证，insufficient必须说明至少一个具体受限缺口。
- 库体补证仅沿已给出的library_summary/源码快照/绑定；其余缺口若不能从现有材料补齐则明确 unavailable。先实现可验证提供器，不假造路径/运行时目标。
- 每个原有事实和ID保留，新事实仅授予请求候选；版本演进可审计。补证不改变已有候选集合或报告。协议纠正不是补证。
- 默认最多2轮补证；无请求、无新事实、不可补齐、轮次/预算/上下文不足分别停止；未知用量终止流程。已完成检查不丢失。
- 先CPU协议验收，再固定14B正例/负例/不可判定控制；失败不扩大到数据集。只用现有服务，不改变其他任务。

## Review Focus

- 扩展库体后符号ID/源码顺序及既有事实不得被重编号或覆盖。
- 共享摘要的另一个候选不能自动获得新增引用权限；其他组结论不因局部重新核验而丢失。
- 伪造缺口/跨候选请求/补证版本/选择结论不得绕过runner边界。
- 补证、纠正或选择失败保持准确用量和上一轮完整checks；不能将不足判安全。
- 控制例即使引用存在但结论相反也必须失败；编译/动态行为无法证明时如实记录。

## Task 1: 受限缺口协议和schema一致性

Files: evidence_inference.py, NEW evidence_supplement.py, tests/test_evidence_supplement.py。
Consumes: canonical packet候选及事实；Produces: gap_options(), validate_requests(), response_format(...,request_gaps=True), parse_joint(...,request_gaps=True)。
- [x] RED：缺失/伪造/跨候选/自由文本请求拒绝；resolved非空语义引用、空预测引用被schema与解析器共同拒绝；insufficient携带具体缺口。
- [x] GREEN：保留旧parse接口用于历史协议；新运行默认v3；生成schema本地后端编译通过。

## Task 2: 相关本地事实补证

Files: evidence_packet.py, evidence_supplement.py, tests/test_evidence_supplement.py。
Consumes: record、初始audit身份映射、当前packet、受限请求；Produces: supplement_evidence() → packet/identity/outcomes，禁止任意文件IO。
- [x] RED：已有库摘要缺少的操作被补入；原事实/ID不变；无关库/候选权限不扩大；重复请求无新事实，无法解决的缺口保持未知。
- [x] GREEN：扩展既有Projection，稳定预留所有程序位置；固定原身份映射，新事实追加。只添加指定库函数体事实及其闭包。

## Task 3: 有界循环和runner边界

Files: evidence_inference.py, evidence_groups.py, scripts/run_smartbugs_evidence.py, existing/new inference tests。
Consumes: Task1协议与Task2提供器；Produces:版本化补证账本、重新核验、全局终态。
- [x] RED：不足→补证→反驳/支持；无新事实/不可补齐/轮次/预算/未知用量；纠正不重复本地补证；跨组完整checks和最后主类别一致。
- [x] GREEN：默认最多2轮、补证请求前精确token检查并预留未完成初始组；选择只用最后有效checks。runner核对完整版本、请求schema和固定反馈，初始freeze不漂移。

## Task 4: 验收和文档

- [x] 全量unittest、独立审查并修复重要问题。
- [x] 冻结143份离线初始计划/库摘要可补证审计，输入只读，真实token计量。
- [ ] 控制集固定后才请求已有14B服务；正例、负例和不可判定分别检查候选verdict及最终prediction。首个负例失败已停止，其余五例未运行；无数据集扩大。
- [x] 更新清单、报告、before/after哈希和全部用量。任何未通过模型验收的部分明确标为未验收，不以模拟通过替代语义验收。

实测后的补充：已完成所有初始组后才进入补证，避免补证挤占初始组预算；runner固定compact_grammar并核对实际请求。首次真实负例仍误判，本项模型验收保持未完成。
