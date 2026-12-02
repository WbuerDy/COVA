# 第 7 项续作：模型语义验收

Spec: `docs/superpowers/specs/2026-10-31-ppt-aligned-refactor-design.md` 第 7 项。
Scope: 同一 14B/98304 服务，仅固定控制样例；不启动数据集，不改变预期，不按规则替换模型 verdict。

## Task 1 — 定位真实误报
保留旧输出，固定同一结构化证据、tokenizer 和模型，分别检查约束、提示和事实读取。所有请求先保存哈希与 pending 用量，失败不清零。模型能读出事实而分类失败时，验证输出次序和有界事实摘要；后端问题先用真实 tokenizer 在 CPU 复现。
Expected: 可审计的误报复现、诊断和选择依据；单次样例修复不称为总体改进。

## Task 2 — 最小协议修复与回归
为选定的可行方案先写失败回归，验证理由长度边界、生成次序、真实 tokenizer 的语法编译、来源隔离及预算。再修改实现；冻结前运行受影响测试及完整 suite。
Interfaces: response_format / parse_joint / output_constraint / plan_requests / runner preflight 必须一致。扩大理由上限须相应保守调整每候选输出预留。模型文字不能进入后续请求。
Expected: RED→GREEN、完整 suite 通过，所有边界检查仍有效。

## Task 3 — 冻结真实控制
固定六例预期不变，前置失败即停止；修复必须分别通过真实正、负、不可判定控制。仅在通过后追加小规模边界控制，全部标记开发用途。冻结代码、输入、预期、配置与响应，记录所有成功/失败实际成本。
Expected: 六例全部符合才宣称基础模型控制验收通过；失败则留第 7 项，不扩大实验。

## Task 4 — 审查与记录
按 executing-plans / requesting-code-review 做一次全量 fresh-context 审查，修复 Important 后验证。不覆盖旧验收目录。更新 checklist、阶段文档、前后哈希和成本，明确补证能力及独立评价限制。
Expected: 结论与实际响应、测试输出一致；不以小控制集替代 Precision/F1。

## 执行结果
诊断未支持有效的语义改动；依据审查，Task 2 改为修复真实词表预检缺口。两项新增回归 RED→GREEN，完整576项通过。Task 3仅六例CPU预检通过，真实语义验收仍失败，不扩大实验。Task 4审查、成本及快照记录完成。该计划记录续作结果，不表示第七项整体验收通过。
