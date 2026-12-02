# 第四项：保护条件与作用范围

> Use executing-plans inline and one fresh requesting-code-review reviewer.

**Spec:** `docs/superpowers/specs/2026-10-31-ppt-aligned-refactor-design.md` 第 4 项。用户已授权继续；不重新询问已确定的范围。

**Goal:** 保留判断保护是否适用所需的绑定、分支、符号及写入事实，避免把出现检查或源码先后顺序当作保护证明。

**Architecture:** 新增小型语句范围解析器，给现有 context/packet 连接条件 guard 与 true/false/循环体；实际 modifier 引用优先采用同一编译单元的 AST，保留参数映射及每个占位符的分支路径；返回状态与检查通过同一符号及潜在中间写入建立可审计关系。模型仍只接收白名单结构，`applicability=not_proven` 不被改成漏洞/安全结论。

## 约束

- 仅候选核验，不发现新漏洞，不从标签选择事实，不启动模型或实验队列，不覆盖冻结数据。
- 语法分支、调用/变量绑定与执行可达性分别表示；不建立未经实现的 CFG、支配关系或完整 SSA 证明。
- 条件极性是 guard 表达式的 true/false 分支，不按变量名推断授权或锁语义。
- 无 AST 时使用可确认词法关系；无法处理的控制结构/绑定保留显式缺口。
- 与前几项一致，无 Git，用 before 备份、哈希和补丁保存修改。
- 本轮先验收事实提取与协议。按既定停止实验约束不调用模型；模型判定验收与第 7 项协议、正负控制一起执行。

## 顺序与接口

1. **分支事实 RED→GREEN。** `control_scopes(masked, start, end)` 返回条件及分支体范围，支持嵌套/无括号 if/else、for/while、do-while；未知控制结构记录 gap。`context.py` 将其绑定到 guard ID；`evidence_packet.py` 给 guard/operation/placeholder 提供 `control_path`，每项含 `guard_id` 和 `branch`。验证 dangling else、相反分支、嵌套与循环，且新引用必须有效。
2. **Modifier 绑定 RED→GREEN。** 已验证 AST 的 ModifierInvocation referencedDeclaration 按同编译单元跨文件解析；词法同名歧义仍保留全部备选。保留调用实参、正式参数符号与对应表达式、嵌套 continuation 顺序以及占位符路径。验证继承覆盖、多文件绑定、缺失 AST/歧义、参数化/未应用/多占位符 modifier。
3. **返回值及锁控制 RED→GREEN。** 检查与调用返回符号的关联仅表示符号身份，另列调用和检查之间潜在写入；不把“相同变量”直接当作同一个未改写值。正确/错误分支、正负条件、改写返回值、正确锁/未应用锁/写错状态、嵌套锁均检查模型边界中的可区分事实。
4. **验收。** c124 原生报告回放及控制合约在词法/真实 AST 下对照；严格无源码、无标签影响与旧归并回归；全量 unittest，独立审查修复后复测，整理本轮限制和下一项。

**Verification:** `.venv-vllm/bin/python -B -m unittest discover -s tests -p test_guard_scope.py -v` 先 RED 后 GREEN；最终 `.venv-vllm/bin/python -B -m unittest discover -s tests -v`。

## Review Focus

无括号嵌套 if 的 else 归属；do-while 首次执行不能当作条件为真；不可解析控制流不伪造确定路径；AST 跨文件 ID 必须同编译单元；实参表达式在调用者作用域、形参在 modifier 作用域；对返回值的中间写入与条件路径不能混成已证明有效/无效；所有新 ID 连接和白名单边界可验证。

## 执行结果

四项任务均完成。最终 514 项测试通过；24 份对照控制输入与 c124、全部 143 份冻结输入回归通过。独立审查的所有发现已按失败先行测试修复并复核关闭。验收细节、数据及保留限制见 `docs/guard-scope-stage4.md` 与 `work/stage4-guard-scope-20261031/verification.json`。模型判断未运行，按上述范围留第 7 项。
