# Native loader 实现说明

## 接口与库边界

`loader.exe "target.exe" [原参数]`，Windows x64 / MSVC C++23。

SafetyHook v0.6.10（`302d409419bf6c64b142093f44a32bc274865609`）是**进程内**库，没有接受远程进程句柄的 Hook API。因此实现分为两层：loader 远程写入一次性的启动跳板；目标进程加载 DLL 后，由 SafetyHook 接管真正的 cmd Hook。远程启动跳板使用同一依赖 Zydis v4.1.0 解码，不把 loader 内的函数地址或 SafetyHook 对象直接复制到目标进程。

当前 `GuardCmdHooks.dll` 为项目已有 cmd 策略实现，不是任意 EXE 通用配置。测试 DLL 使用同一个 `int GuardInitialize()` 导出协议，独立验证计算 Hook。

## 启动与重定位

1. 从原始 `GetCommandLineW()` 跳过 loader、target 两个参数，逐字符保留余下参数；避免重新拼接 CRT argv 破坏 cmd `/c` 的引号语义。目标路径先转绝对路径。
2. `CreateProcessW` 明确传入 `DEBUG_ONLY_THIS_PROCESS`。不跟踪后续子进程，也不创建 IFEO 注册项。主模块基址来自创建进程事件；入口 RVA 来自映射后的 PE 头。DLL 基址来自调试加载事件，API 依据其实际所属模块和 RVA 解析，不假定两个进程的系统 DLL 基址相同。
3. 匹配主线程在 ntdll 映像内的初始 breakpoint。在主模块基址和入口附近的 rel32 可达范围内，以分配粒度查询空闲区，通过 `VirtualAllocEx(..., PAGE_EXECUTE_READWRITE)` 分配一页。
4. 解码入口处完整指令，直到覆盖至少 5 字节。本机 cmd 入口为 `base + 0x27B90`，覆盖 9 字节（`sub rsp,28h` 和 `call rel32`）。长度保持型重定位支持 rel32 和 RIP-relative，内部相对分支按指令边界重新映射；短跳转、早期 RET、指令中间目标、越界位移直接报错，不原样复制猜测执行。
5. 跳板保存 flags、全部通用寄存器、x87/MXCSR/XMM0–15，按 Windows x64 ABI 对齐栈并保留 shadow space。调用远程 `LoadLibraryExW`（绝对 DLL 路径，限制搜索目录）、`GetProcAddress`、`GuardInitialize`；成功后恢复现场、执行重定位原指令并跳回入口下一条。失败调用 `ExitProcess(125)`。没有远程线程，也不在加载器锁内调用策略初始化。
6. 写完跳板后收紧为 RX；目标入口临时改为 RWX，写入 `E9 rel32` 和 NOP，恢复原页面属性；两处都执行 `FlushInstructionCache`，写入内容均读回比对。

## 脱离与生命周期

主线程增加一次显式 suspend，先 `ContinueDebugEvent(DBG_CONTINUE)` 处理初始断点，再依次调用 `DebugSetProcessKillOnExit(FALSE)`、`DebugActiveProcessStop(pid)`，成功后平衡 `ResumeThread`。因此入口跳板首次运行时调试器已经脱离。其余异常交给 `DBG_EXCEPTION_NOT_HANDLED`，不吞掉未知异常。

调试事件的 process/thread handles 保持到脱离，不提前关闭；DLL 文件 handles 当次使用后关闭。启动失败只终止本次创建的目标；部分入口写入失败时在停止状态尽力恢复原字节。原磁盘 EXE 从不修改。

交互修复：脱离成功后调用 `WaitForSingleObject(hProcess, INFINITE)`，等到 cmd 退出再通过 `GetExitCodeProcess` 转交退出码。这是普通等待而非调试循环；期间不读键盘，也不轮询。原版“loader 立即退出、cmd 仍共用控制台”会让父 PowerShell 过早恢复并抢输入，已由控制台对照实验复现。后续初始化失败由子进程以 125 退出，loader 同样返回 125，不放行未初始化的 cmd。每目标保留一页启动跳板和 Hook DLL，目标退出时由系统回收；不对正在运行的进程实施卸载。

loader 安装仅本进程有效的 Ctrl+C / Ctrl+Break handler，避免等待者先退出；不设置会继承到目标的 `SetConsoleCtrlHandler(NULL, TRUE)`。退出前恢复启动时采集的标准控制台句柄模式、输入代码页和输出代码页。Ctrl+C 的取消语义保持与直接在 PowerShell 中启动 cmd 一致。

用户选择同窗口交互后，生命周期已从“立即脱离并退出”调整为“立即脱离，目标退出后再退出”，启动参数不变。

## 策略检查点

| 功能 | RVA |
|---|---|
| 启动 Parser 前 / 后 | `0x339BC` / `0x339C1` |
| 交互 Parser 前 / 后 | `0x33B1C` / `0x33B21` |
| 批处理 Parser 前 / 后 | `0xB154` / `0xB159` |
| CALL Parser 前 / 后 | `0x1B813` / `0x1B818` |
| FillBuf → SubVar 文本采集 | `0x6DF0` |
| 批处理绑定状态 | `0xA88F` / `0xB2FF` |

先校验全部指令签名，再以 `StartDisabled` 创建全部 SafetyHook MidHook，检查覆盖范围互不重叠，最后启用并确认入口为 5 字节 E9 形式。回调保持 LastError；每线程维护解析栈，仍使用既有二进制 Packet。正常分支保留根节点；阻断分支修改 RAX 为原调用方已存在的不执行结果（startup=0、interactive/CALL=1、batch=−1）。

## 原生策略与静默启动

正常成功启动不写 loader 日志，不输出 PID、地址或等待状态；失败信息仍保留。命令返回阻断结果时，Hook 仅向 stderr 输出一行 `This script contains content that has been flagged as suspicious through a policy setting and has been blocked with error code AMSI_RESULT_BLOCKED_BY_ADMIN_BEGIN. Contact your administrator for more information.`；控制台用 WriteConsoleW，重定向用 UTF-8 WriteFile。正常放行不调用输出函数；提示不包含命令原文或敏感内容。等待子进程退出、控制台恢复、Ctrl+C 行为不变。

`GuardCmdPolicy.dll` 现在由 Native AOT 预编译为原生 DLL，导出 `GuardCmdPolicyReady` / `GuardCmdPolicyScan`。C++ 加载器直接绑定导出，不再发现或加载 nethost、hostfxr、CoreCLR、JIT。规则仍源自现有 C# 实现，此变更不是完整 C++ 重写，也不是删除扫描。DLL 包含必要的 AOT 运行支持，始终保留到进程退出，不对它调用 FreeLibrary。

`Ready` 仍同步完成策略检查后才放行主入口；初始化失败仍退出 125。创建时间改用 GetProcessTimes 原始 FILETIME，会话 ID 改用 ProcessIdToSessionId，不再为取两个字段加载完整 Process 信息与时间转换路径。

cmd 使用独立的 `GuardCmdAnalysis.csproj` 和 `GUARD_CMD_NATIVE` 编译边界；cmd 的适配器输入只能是已解析的 Payload 数组，不接收 PowerShell AST / Runspace。pwsh 的 `GuardAst.csproj` 不定义此符号，保留原有反射实现。cmd 之前也未加载 System.Management.Automation，因此未提供的 PowerShell wildcard 匹配仍保持 unavailable，不擅自换成不同匹配规则。

性能及行为证据保存在 `build/safetyhook-loader/performance-opt`：成对首输出测时、真实隐藏控制台首提示符测时、策略回归、模块列表、失败退出、原版哈希、补丁与回滚。测时为新进程、缓存已被使用的机器状态，不包含终端 GUI 绘制，也不保证任何负载下的固定耗时。

## 边界

- 当前仅支持 x64；主映像带 TLS 目录时停止启动，避免把 EXE 入口前初始化误称为已受本 Hook 覆盖。依赖 DLL 初始化、子进程、未知版本和全量 cmd 语义不在本次验收结论内。
- 启动跳板只支持文中列明的重定位类型，不是通用任意指令重定位器。SafetyHook 负责其余已校验检查点的重定位。
- 不修改 ACG/CFG/CET 等进程缓解策略。严格动态代码策略或与生成跳板不兼容的硬件栈保护环境需要另行适配，本次未测试。
- 移除 DBI / CoreCLR / JIT 不等于零开销：原生 DLL 加载、AOT 运行支持初始化、Hook 回调和策略扫描仍耗时。
- IFEO 创建标志已在代码中固定；本轮未安装/修改 IFEO，未实测注册表启动链。

## 构建与验收

`scripts/Build-GuardCmdHook.ps1` 单独构建，不改项目根 CMake 中既有用户修改。首次需要获取固定版本依赖；本次依赖保存在 `build/safetyhook-loader/deps`。构建要求 CMake ≥3.28、VS 2026 x64、Windows SDK 和支持 net8 Native AOT 的 .NET SDK。NuGetSource 参数默认官方 NuGet；构建机需要编译器包，运行 cmd 不再需要安装 .NET 运行时。

运行 `python tests/cmd-hook/Verify.py` 重做基线 / 修改后比较；完整命令、输入、字面输出和各进程退出码写入 `build/safetyhook-loader/verification/verification.json`。完整变更补丁及工作流回滚验证记录同目录下生成。

交互回归使用 `python tests/cmd-hook/ConsoleVerify.py`，包括旧版提前返回、原生 cmd 对照、新版等待、Ctrl+C 信号后的继续输入，以及控制台模式/代码页恢复。结果在 `build/safetyhook-loader/console-fix/console-verification.json`；本次修复的独立补丁、备份和回滚记录也位于该目录。物理键盘按键、输入法和终端 GUI 未自动验收。

`scripts/Rollback-GuardCmdConsoleFix.ps1` 可恢复本次交互修复前的文件及 loader 二进制（也会恢复旧版提前退出行为）；它和卸除整个 Hook 工作流的 `Rollback-GuardCmdHook.ps1` 分开。

控制台行为依据：[Creation of a Console](https://learn.microsoft.com/en-us/windows/console/creation-of-a-console)、[Console Modes](https://learn.microsoft.com/en-us/windows/console/console-modes)。

参考：[SafetyHook 源码与 API](https://github.com/cursey/safetyhook/tree/v0.6.10)、[ContinueDebugEvent](https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-continuedebugevent)、[DebugActiveProcessStop](https://learn.microsoft.com/en-us/windows/win32/api/debugapi/nf-debugapi-debugactiveprocessstop)。
