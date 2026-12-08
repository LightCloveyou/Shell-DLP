# 使用 SafetyHook loader 启动带 Guard 的 cmd

```powershell
.\scripts\Build-GuardCmd.ps1
& .\build\safetyhook-loader\bin\Release\loader.exe ".\shell\cmd.exe" /d
# 示例：
& .\build\safetyhook-loader\bin\Release\loader.exe ".\shell\cmd.exe" /d /c "echo GUARD_NATIVE"
```

交互中输入 `exit` 返回 PowerShell。若之前的旧版已导致同窗口抢输入，先关闭那个受影响的终端标签页，再在新标签页使用同一命令。

默认构建已从 Pin 切换到原生 Hook；既有 Pin 源码保留，便于对照。完整实现说明见 [loader 的启动、跳板与脱离](cmd-safetyhook-loader.md)。

## 当前实现

- loader 使用 `CreateProcessW(..., DEBUG_ONLY_THIS_PROCESS, ...)`，从 `CREATE_PROCESS_DEBUG_EVENT` 取得实际主模块基址。在 ntdll 的初始断点写入入口跳板，完成事件处理，调用 `DebugSetProcessKillOnExit(FALSE)`、`DebugActiveProcessStop(pid)`，恢复主线程后只等待目标退出，不再处理调试事件。
- 目标进入原 EXE 入口前，跳板加载同目录 `GuardCmdHooks.dll`，由进程内 SafetyHook 安装 11 个检查点；不在 DllMain 中加载 .NET 或安装 Hook。保留原 `FillBuf → SubVar` 文本采集、四种 Parser 调用边、批处理 epoch 以及原策略的允许/阻断返回值。
- 构建产物中的 Hook DLL 绑定工作区 `shell/cmd.exe`：校验路径、PE/PDB 身份及各 Hook 点原始指令字节。更新 cmd 版本需重新分析并更新配置，不把已有 RVA 当作通用 RVA。
- loader 脱离调试器后等待 cmd 退出，让父 PowerShell 保持等待，避免两者同时读取控制台。loader 不读键盘、不转发输入，也不继续调试；最终原样转交 cmd 的退出码。初始化失败返回 125。
- 不改写磁盘 cmd、不配置 IFEO、不更改系统缓解策略。DLL 与每进程跳板驻留至目标退出。无 Pin/JIT 指令翻译开销，但 Hook、.NET 初始化和同步扫描仍有成本。

## 已验证

`python tests/cmd-hook/Verify.py` 的本机结果记录在 `build/safetyhook-loader/verification/verification.json`：

1. 基线函数输出 22，挂钩后输出 122；目标内 `IsDebuggerPresent` 与 `CheckRemoteDebuggerPresent`、外部进程查询均为无调试器。
2. 带空格的路径、空参数、嵌入引号、尾部反斜杠透传一致。
3. cmd `/c` 输出和退出码 17、CALL、延迟展开、批处理、多行标准输入的结果与基线一致。
4. 本地 `curl.cmd` 测试替身：基线执行命令前缀和替身，策略命中后两者均未执行。测试不发 HTTP 请求。
5. 缺失 Hook DLL、错误目标路径停止启动；原 cmd SHA-256 不变。

另有 `python tests/cmd-hook/ConsoleVerify.py`：在隔离的隐藏 Windows 控制台中启动真正的 PowerShell 父进程，用控制台输入事件验证退格、多行提交、退出码，使用 Ctrl+C 信号验证等待行为，并核对退出时控制台模式与代码页恢复。旧版已复现“cmd 仍运行但父 PowerShell 提前恢复”；新版父进程在 cmd 退出后才恢复。该测试不访问用户正在使用的控制台。

这些测试没有覆盖物理键盘/终端 GUI、全量 cmd 语法、IFEO 注册后的启动链或性能基准。已有分析器的覆盖限制保持不变；未知语义不等于已完整检查。

## 回滚

关掉通过 loader 新开的 cmd，直接运行原来的 `shell/cmd.exe` 即无本次 Hook。需要恢复之前的构建脚本和文档：

```powershell
.\scripts\Rollback-GuardCmdHook.ps1
# 仅核对备份与原版运行：
.\scripts\Rollback-GuardCmdHook.ps1 -CheckOnly
```

回滚脚本验证原件哈希后恢复工作流文件，不触碰注册表，不删除源文件或构建目录，不远程卸载正在运行的 Hook。
