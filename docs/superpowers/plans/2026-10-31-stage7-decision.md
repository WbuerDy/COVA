# 第七项执行语义核验修复

> 按 executing-plans 内联执行，测试先行，一次最终独立审查。无 Git，保留快照和差异。

**Goal:** 消除固定控制中执行事实与漏洞结论相反的问题。
**Architecture:** 协议 v4 先输出可追溯的执行关系和反事实执行效果，再输出与该效果一致的候选 verdict。模型仍决定效果和 verdict；schema/parser 只拒绝矛盾，不替换模型答案。初次请求只核验候选；全部候选完成后，唯一支持可直接汇总，多支持交模型选择。保留 v3 兼容入口。
**Tech Stack:** 既有 Python、JSON schema、xgrammar、14B/98304 服务。
**Spec:** docs/superpowers/specs/2026-10-31-ppt-aligned-refactor-design.md 第七项。

## Global Constraints
完整方法请求不含源码、真值或任意模型文字；直接推理基线按实验设计读取同一源码。候选身份和报告不变；修复已确认的证据表达遗漏。效果是模型判断，不升级为程序证明。用户最新明确要求修复后直接跑对比：代码冻结后启动SmartBugs143开发比较；记录未通过语义控制，第7项不冒充验收通过。未知用量停止，补证与纠正计账不变。所有原控制预期固定。

## Task 1 — 执行观察协议
Files: new contract_evidence/evidence_steps.py; new tests/test_evidence_steps.py.
- [x] RED: 错误效果/verdict组合、跨候选关系、未知效果无缺口、raw文本注入拒绝。
- [x] GREEN: response_format / parse_checks / instruction，SWC104追踪返回值、检查、改写及假设false后的效果。107追踪modifier/状态/重入；105授权；101操作/条件库。其余类别保留通用候选核验，不宣称全类别语义已证明。
- [x] 原始响应保留观察，canonical checks保持既有字段，后续请求不传原始模型文字。

## Task 2 — 接入有界核验与审计
Files: evidence_inference.py, evidence_supplement.py, run_smartbugs_evidence.py, validate_evidence_controls.py.
- [x] RED/GREEN: execution_steps=True启用v4，计划/实际消息/schema/版本重放一致；多支持即使单组也需要主类别选择；补证重核同一协议，失败保留已有checks。
- [x] 新配置显式冻结execution_steps；旧v3结果不冒充新运行。输出预留基准224，SWC104为288、SWC101为352；完整清单较长时另加保守预留。

## Task 3 — 验收
- [x] 完整suite605PASS；原固定六例最终6/6通过，所有失败轮次保留。
- [x] 扩展极性、分支、重入、库、授权和helper控制。最终17例15通过，2失败，保持语义未完全验收；这些已参与开发，不再称独立评价。
- [x] 独立审查及对应修复、全部成本和前后哈希保存在work/stage7-decision-20261031。较晚的执行关系/运行器变化为本地回归与检查；审查范围在review.txt声明。
- [ ] 模型语义整体验收：仍有2个固定控制失败，不能勾选。
- [x] 用户授权的开发对比已启动：新direct143完成后，经CPU容量修正，独立冻结并自动运行evidence143；语义失败如实记录，来源/协议/用量错误仍阻止执行。

## Review Focus
模型观察引用不能越候选；观察不得当作新静态事实；v4单组多支持不得默认选第一项；缺口需来自真实模型响应；所有模型失败/纠正均计入成本。以上分别由协议、组合、历史重放及账本测试覆盖。
