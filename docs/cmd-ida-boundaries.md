# 工作区 cmd.exe：文本、顶层判定、批处理换文件是三个不同的边界

本文保留 IDA 定位阶段结果。后续实现选择比 Dispatch 调用边更早的有效根返回点，见[当前接入与验收](cmd-preflight.md)。

**状态：定位分析，未接入生产 Guard。** IDA GUI 中分析的是 `shell/cmd.exe`，文件版本 10.0.26100.9818，映像基址 0x140000000。本文使用 RVA。与前一轮所用的 System32 版本 10.0.26100.9949 相比，这两份文件的版本资源不同；PE/PDB 标识相同，两个可执行节的 RVA 和字节逐一比较相同。这次动态观察直接启动的是工作区副本。依据是 IDA 反编译、机器指令、交叉引用和下方的实测事件，不是微软的原始 C/C++ 源文件。

### 1. 输入：看 FillBuf 的会合点，不只盯控制台 API

- `Lex → GetByte → FillBuf`。FillBuf 中区分控制台读取、EditLine、文件/管道和内存字符串，处理换行或编码，然后设置 LexBufPtr 并调用 SubVar。该调用点是 **0x6DF0**；SubVar 函数本身的 RVA 是 0x73C0。
- 这个边界有 **cmd 即将做百分号替换的 UTF-16 文本片段**。SubVar 内部会读当前批处理上下文并处理变量/参数；Dispatch 的延迟展开是另一个阶段。这里的文本不是原始键盘事件或逐字节文件映像。需要精确保留原始来源时，不能用归一化后的缓冲区冒充原件。
- 这是片段而非提交。只在相应的顶层输入上下文中累计，忽略无新内容的补读；CALL 的再解释要有嵌套上下文。不要把“调用一次 SubVar”当作“判定一次”。

### 2. 判定：取顶层调用边，不用全局 Dispatch 入口猜层级

- 原生交互为 **main → Dispatch，0x33B66，调用之前**。此时传入的是本次顶层根；main 已经刷新 CurrentCP、代码页信息和线程 UI 语言。原先的 0x33B30 也是可观察的较早位置，但在这段刷新之前。启动命令字符串路径的对应调用边是 **0x339FC**；它所在循环也处理启动阶段的其他命令，不能只凭地址就把来源标成 /c。
- eComSep 和 eParen 同样用模式 0 调用 Dispatch；因此不能只检查 Dispatch 的模式参数。ePipe 会先创建管道、复制句柄，再分派其中的命令；FindFixAndRun 只能覆盖部分执行路径。
- 想理解原生树而不是再造一套节点定义，可以对照 UnBuild、UnDuRd 和执行端的 eComSep、eParen 等访问方式。UnParse 在此版本为特定执行路径构造带 `/D /c` 的命令，不是返回原始输入的接口，也不是纯粹的 AST 序列化 API。

### 3. 批处理：绑定真实文件与保护外层前缀须分开

- BatLoop 在 **0xB136** 调 OpenPosBat，拿到有效文件描述符才去读下一条逻辑命令。OpenPosBat 既有已绑定文件的复用路径，也有新打开文件并在相应路径调用 WldpCanExecuteFile 的逻辑。这是核对实际文件身份、补充整文件检查的候选点，不是统一的命令正文扫描接口。分析器若读取文件，应保持 cmd 的文件位置不变。
- **直接链式执行另一份批处理**并非总是 `BatLoop → Dispatch`。IDA 中 0xB2B8 调 SearchForExecutable；识别为批处理后到 **0xB2C2**，随后可能在 0xB2CE 调 AddRedir，再在 0xB2FA 调 SetBat。到 SetBat 或下一轮 OpenPosBat 才作决定，当前切换附带的重定向可能已经生效。
- 调用者如 `A & other.cmd`：即便上述文件边界早于 other.cmd 的第一条命令，也晚于外层 A。若要求整次阻断，必须在**外层根放行前**检查能绑定的脚本，对尚未解析的动态目标明确处理，不能依靠事后逐条扫描补回已执行前缀。
- CallWork 可重新解释命令并直接进 FindFixAndRun，或交给 BatProc；不能把所有 CALL 都建模为一次子 Dispatch。SetBat 所用的 SaferWorker、BatProc 的条件性通知 CmdBatNotificationStub 和 OpenPosBat 的文件策略调用都不是对每条交互提交的 Scan。工作区 cmdext.dll 的导出可由 PE 验证；本轮未对其函数体做反编译。

### 实测和未证实事项

[事件记录](../build/cmd-ida-review/events-eaec4b7f/observation.json)来自仅记录固定调用点的 Pin 观察器，没有抓取正文或更改 cmd 控制流：

1. 在原生控制台依次按 Enter 输入左括号、带环境变量和输出重定向的一行、右括号。前三个输入片段各经过一次 FillBuf → SubVar；右括号前未进入顶层执行，目标文件不存在。闭合后仅过一次顶层调用边，其后是括号节点、重定向、echo；文件实际内容为 `native`。
2. `/d /q /c` 启动命令设置变量、进入第一份 .cmd、其中 CALL 内建 echo、再以带重定向的第二份 .cmd 结尾。事件分别显示 `CallWork → FindFixAndRun` 和 `BatLoop → AddRedir → SetRedir → SetBat → OpenPosBat`；两份脚本均实际输出了预期的变量值。

这些观察证明路径可达和事件先后。它们不证明任意语法均被覆盖，不证明每个缓冲片段已经无损还原，也不证明 Guard 已在这些位置实现拒绝或恢复交互。原版宿主管道程序没有因此变成透明插桩。
