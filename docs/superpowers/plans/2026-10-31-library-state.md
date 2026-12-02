# 第五项：条件化库摘要与状态依赖

> 使用 executing-plans 在当前会话实施，最后按 requesting-code-review 进行一次独立审查。

**Goal:** 库摘要只通过实际调用关联到候选，保留实参与形参、前提/检查/条件性效果及相关状态身份。

**Architecture:** 在现有 context 和严格 packet 接口内补足调用引用、参数映射和效果范围；状态使用优先采用同一编译单元 AST 的声明引用，词法逐作用域回退。选择只扩展直接相关状态及调用依赖，不引入新漏洞检测规则。

**Tech Stack:** Python unittest、本地 solc、已有结构化证据协议。

**Spec:** `docs/superpowers/specs/2026-10-31-ppt-aligned-refactor-design.md` 第 5 项，用户已授权继续。

## Global Constraints

- 候选核验、覆盖缺口单报，模型不接收源码或任意文本；标签只用于评价。
- 不启动模型、分析器、实验队列或 GPU 服务；只用 CPU 测试、本地编译及归档输入。
- 前提不冒充实际检查，语法调用/读写/先后不冒充路径、SSA 或安全证明。
- 冻结输入不可修改；无 Git 工作区使用 before 备份、哈希和补丁记录。

## Review Focus

同名/重载/跨文件与编译单元不能串联；using 扩展调用的隐式接收者不漏配或错配；条件 return 与写入保留路径；局部遮蔽不能丢掉遮蔽范围外的真实状态访问；数组 mutator 及库内状态使用不能漏掉依赖。每项均纳入测试。

## Task 1: 实际调用与条件摘要

Files: `contract_evidence/context.py`、`contract_evidence/evidence_packet.py`；新增 `tests/test_library_state.py`。

- [x] RED：原生 AST 重载及跨文件调用绑定唯一目标，词法歧义仍保留；实参到形参映射与 guard 使用同一符号；using 调用保留接收者；缺失库保持缺口。
- [x] GREEN：context 保存精确调用源范围、AST 引用依据和参数信息；packet 输出调用范围与 alternatives/summary_id/argument_bindings，无法确认的对应关系为 unknown。
- [x] RED→GREEN：文档前提不成为 check；条件效果引用对应控制路径；未调用库不能保护原始算术；嵌套库调用的摘要依赖保留。
- [x] 校验 summary 的 check、调用目标和条件路径引用；记录专项结果。

## Task 2: 状态身份与依赖

- [x] RED：真实状态与局部同名变量分开、嵌套遮蔽外读写不丢失、继承/跨文件状态身份一致、数组 push/pop 作为潜在写入、无关同名状态不引入。
- [x] GREEN：context 逐出现位置核对 AST 或可确认词法作用域；读/写保留依据。packet 的符号、状态关系和操作保持同一身份。
- [x] RED→GREEN：库函数状态读取及写入相关调用依赖进入选择；保留直接相关读写者，不递归扩张无关状态。
- [x] 专项回归覆盖前三项接口及严格无源码边界。

## Task 3: 验收

- [x] 真实编译的正反控制样例及冻结 143 份输入只读回归；逐样本报告与候选分组不丢失，记录必要的范围变化。
- [x] `.venv-vllm/bin/python -B -m unittest discover -s tests -v` 全量通过。
- [x] 独立审查，重要发现先 RED 后 GREEN，复核关闭后更新清单、验收文档、哈希及补丁。

不以测试数或包体积推断 Precision/F1。模型验收按已定范围留第 7 项。

## 执行结果

最终 533 项全量测试、143 份历史输入与 16 份控制输入通过；独立审查已关闭全部发现。真实例子及保留限制见 `docs/library-state-stage5.md`。工作记录位于 `work/stage5-library-state-20261031/`。模型判断未运行。
