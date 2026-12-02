# 第二项验收：AST 获取与程序事实

本项执行用户已授权的第二项，不推进候选归并、保护有效性判定或模型实验。范围依据 `docs/superpowers/specs/2026-10-31-ppt-aligned-refactor-design.md` 第 2 项。

## 行为变化

1. 增加 `scripts/analysis/prepare_compiler_ast.py` 离线入口。使用本地兼容 solc，或导入已存在的 AST；编译不改源码/pragma，不下载依赖或编译器。
2. 新产物记录全部源文件快照、实际编译器版本与二进制哈希、编译选项、标准 JSON 输入、原始 stdout/stderr、返回码、超时及编译诊断。主文件与依赖分别绑定对应 AST。
3. AST 消费入口检查完整输入集合和哈希。错快照、未绑定 AST、修改过的产物、失败结果均不进入精确 AST 事实，转为明确的词法回退。旧单文件 AST 需要已有匹配来源信息；不能拿它证明多个依赖文件的 AST。
4. 保留可确认的 uint8/uint256 等声明类型及其依据，数组不当作标量，未知类型不默认成 uint256。类型按符号 ID 共享，不传变量原名。
5. 初始化保留“声明目标 = 初始值”，返回变量与后续检查沿用同一身份；元组返回记录槽位，省略槽位不挤占后续位置。同名不同声明保持独立；同一编译单元跨文件引用同一继承状态变量时保持相同身份。
6. 源码顺序、块范围与实际执行路径分开记录；`require` 的存在及先后关系不自动证明保护有效。

编译入口同时检查返回码和 JSON 中的错误级诊断，因为 standard-json 模式可能以进程成功状态返回编译错误。接口依据：[Solidity 编译器官方说明](https://docs.soliditylang.org/en/latest/using-the-compiler.html#input-description)。

## 使用

生成匹配输入的 AST，写到一个尚不存在的新目录：

```bash
.venv-vllm/bin/python -B scripts/analysis/prepare_compiler_ast.py \
  --input /absolute/path/records.json \
  --output /absolute/path/new-ast-output \
  --compiler-directory .local-runtime/solcx
```

仅校验并导入记录自带的历史 AST，不执行编译器：

```bash
.venv-vllm/bin/python -B scripts/analysis/prepare_compiler_ast.py \
  --input /absolute/path/records.json \
  --output /absolute/path/new-import-output --import-existing
```

输出含 `records.json`、`manifest.json` 和逐例原始编译产物；原输入不被覆盖。数据集标签另行使用既有配置。本入口不调用模型，不运行静态检测器，不产生新的漏洞候选。

## 开发样例验收

| 样例 | 验证方式 | 观察 |
| --- | --- | --- |
| c124 | 导入历史 0.4.24 AST；原源码用本地 0.4.26 重新编译 | `oCredit` 初始化左端与 `oCredit > 0` 身份一致；`callResult` 与后续 require 身份一致；顺序保留 |
| sf0001 | 词法回退；原源码用本地 0.5.17 编译 | 实际版本、AST 和类型进入本地事实；模型证据仍按既有候选选择 |
| sf0008 | 词法回退；原源码用本地 0.5.17 编译 | AST 获取成功；算术目标候选仍缺失，保留覆盖缺口 |
| 最小多文件合约 | 导入依赖、继承状态变量、修改依赖快照 | 文件 AST 独立绑定；共享状态身份一致；任一依赖错快照则整份编译产物失配 |
| 最小类型/返回控制 | uint8/uint256、局部遮蔽、数组、初始化、元组返回 | 位宽与符号绑定保留；不将未知类型当作确定事实 |

sf0001/sf0008 的原始算术注入函数未被当前工具生成相应候选，因此不能为了在证据包展示 uint8 而绕过候选范围。完整 AST 的类型信息和被候选选择进模型包的类型信息分开统计。

实际编译后的完整索引分别含 8 个和 23 个 uint8 声明；两份候选范围内的 packet 均未包含 uint8 符号。这是候选覆盖/选择范围限制，不是类型又被统一改成 uint256。

全部真实回归保留原始 source、evidence、tool_runs 和 truth，测试修改 gold 元数据不会改变 packet。原始实验文件哈希保持不变。上述是开发回归，不是独立泛化评测，也没有新的 Precision/Recall/F1 结论。

## 边界与产物

不完备的词法表达式仍保留不确定性；AST 本身不是路径、别名或动态调用的完备证明。第 3 项归并、第 4 项保护作用范围仍待各自实现与验收。

本地可信编译器/导出方是来源前提：哈希用于发现陈旧或混合产物，不能证明蓄意伪造的编译元数据真实。无本地兼容编译器、缺少依赖或编译器不支持请求接口时，明确记录失败/不可用与回退。

循环 guard 从 for 头部的条件槽位提取，不取初始化语句；compact/legacy AST 及省略头部组件均有控制。循环外变量的作用域存在历史语言差异，词法回退保留未知，不擅自使用循环局部变量的位宽。legacy 错误诊断与 malformed native 诊断均拒绝，超时保留部分原始输出并回退。

工作产物位于 `work/stage2-program-facts-20261031/`：修改前备份、失败/通过测试日志、`real-summary.json`、逐例 `record.json`/`packet.json` 和原始编译输出。源码、AST、编译路径只保留在本地 audit，模型 packet 仍经过严格字段/字符串白名单。

最终验收：`.venv-vllm/bin/python -B -m unittest discover -s tests -v`，**463 项通过、无跳过**（新增 21 项）。独立审查提出的三个 Important 问题已修复并复核；最终真实样例复测位于 `post-review/real-summary.json`。未执行大模型推理或数据集实验。
