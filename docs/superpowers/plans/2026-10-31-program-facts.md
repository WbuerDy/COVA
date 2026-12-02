# 第二项：AST 与程序事实实施计划

> **For agentic workers:** Use executing-plans inline; finish with one fresh requesting-code-review review.

**Goal:** 对每份原始源码获取可校验 AST，保留变量身份、类型、初始化与返回绑定、源码顺序。

**Architecture:** 新增离线编译/导入入口和统一 AST 校验模块。以文件和完整输入快照绑定 AST，成功时传给既有索引和证据投影；失败明确记录并词法回退。保持候选发现/归并和保护有效性判定不变。

**Tech Stack:** Python 标准库、unittest、本地 solc，CPU-only。

**Spec:** docs/superpowers/specs/2026-10-31-ppt-aligned-refactor-design.md 第 2 项；用户已授权开始并测试。

## 约束

- 不改 pragma/源码，不下载编译器，不重启模型或实验，不改冻结数据。
- 不以 pragma 代替实际版本，不凭编译进程 exit 0 判断编译成功（同时检查 JSON errors）。
- 输入包含主文件和全部已提供依赖；各文件 AST 独立匹配，缺失依赖/错快照/编译失败均回退。
- AST、源码、路径、审计信息仅留本地，模型只接收结构化事实。
- 源码顺序不证明支配/可达性；类型未知不得推断成 uint256。

## 实施步骤

- [x] 失败先行：错快照 AST 不进入精确事实、依赖各自绑定、编译错误与版本约束失败。
- [x] 新增 contract_evidence/compiler_ast.py 校验及 scripts/prepare_compiler_ast.py 离线入口；接入 candidates 按文件传递。
- [x] 失败先行：uint8/uint256、作用域遮蔽、初始化左右端、调用返回与后续检查；修复 source_index/evidence_packet 的具体丢失。
- [x] 真实 c124、SolidiFI 开发样例与最小多文件正反例编译/导入验收；记录快照、版本、状态和事实变化。
- [x] 全量回归、严格无源码边界验证、独立审查及验收文档。

## Review Focus

版本兼容性与所有依赖的交集；legacy/compact AST 兼容；同名局部/状态变量；tuple 返回值槽位及初始化语句；错误 AST 不影响模型事实。

## 工作记录

工作区无可用 Git；沿用前两轮的 before 备份、哈希清单和补丁。根因已定位：AST 消费入口无统一绑定校验且仅传主文件；词法符号不附类型；expression 选最大子表达式会丢初始化 LHS。

Ruling: 缺少 AST 时，不根据 pragma 猜实际编译器版本。循环初始化变量在循环外的历史版本作用域差异保留为未知；已验证 AST 使用真实声明引用。

Ruling: 原有手工 AST 单元夹具补充其已知源码快照来源，不能在生产中自动给未绑定 AST 盖章。旧 packet 固定哈希按新增声明类型事实更新；冻结实验包不改。

独立审查发现循环条件选中初始化语句、循环外词法误绑定及诊断校验不一致。均已建立 RED 回归，在一轮修复中解决；52 项专项通过，审查复核确认三项已解决。再加入超时产物控制，最终全量 463/463 通过（无跳过）。真实样例最终产物在 `post-review/`，原始实验输入哈希不变、模型调用为 0。
