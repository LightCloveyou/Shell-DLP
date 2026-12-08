# Git Bash native guard

> Source-only revision: the adapter has subsequently been corrected against
> Bash/zsh source references. Those changes have **not been built or tested**;
> the installed binaries and the runtime results below remain the previous
> version. See [source-adapter notes](shell-source-adapter-notes.md).

## Start

```powershell
& D:\ctf-ai\powershell7guard\scripts\Start-GuardGitBash.ps1
# Or pass Bash arguments directly:
& D:\ctf-ai\powershell7guard\build\git-bash-guard\native\bin\Release\bash-loader.exe E:\Git\usr\bin\bash.exe --login -i
```

This starts the real MSYS Bash in the current terminal. `git-bash.exe` is a
launcher; injecting only that launcher does not protect Bash. No Git installation
files, shortcuts, IFEO registry keys, cmd artifacts, or user profiles are changed.
Launches outside this loader are not automatically covered. Mintty launching is
not installed by this package.

## Hook boundaries

* Loader uses `DEBUG_ONLY_THIS_PROCESS`, obtains the mapped image base, writes a
  relocated entry bootstrap near the image, detaches before user commands, and
  waits without debugging or consuming terminal input. Exit codes and terminal
  modes/codepages are preserved. Successful startup has no loader log.
* Pinned Bash: 5.3.15(1), SHA256
  `acf4ecb52e601f7b4a37db51b07650b5d0315eafd010590e98079fa026da4b7b`.
  Bash and MSYS hashes are checked before installing hooks. Main-image TLS is
  rejected. The package is not an arbitrary Bash-version ABI.
* SafetyHook **mid hooks**, not instrumentation, at `execute_command_internal`
  RVA `0x1ada0` (Bash's real AST before execution) and `shell_execve` RVA `0x19e10`
  (actual external-command argv after expansion). A rejected entry returns 126
  and updates Bash's last-command status and `PIPESTATUS` before returning.
* Pure native C++/MSVC policy adapter using toml++ 3.4.0. No .NET host, Native AOT
  policy, JIT, separate scanner process, or DEBUG trap is loaded.
* MSYS `dlopen` registers the native hook DLL for fork reloading. `pthread_atfork`
  disables parent patches while forking, restores them in the parent, and creates
  fresh native policy/hook state in the child. Mid callbacks finish before Bash
  can fork, avoiding inherited C++ callback frames or allocator pointers.
* Explicit nested Bash/sh, `exec bash`, and direct Bash/sh shebang scripts are
  routed through the same loader and revalidated. Other programs launching their
  own interpreters are outside this Bash-level hook boundary. `env -S` shebangs
  fail closed; invoke the guarded Bash explicitly for those scripts.

## Policy and limits — not a full shell sandbox

Reads `config/sensitive.toml` per process/fork initialization. Current native
adapter covers literal text and file/folder rules for recognized transfer tools
(`curl`, `wget`, `scp`, `sftp`, `ncat`/`nc`, `ssh`, `robocopy`, `xcopy`). It is
conservative about protected literals in command arguments. Simple variables,
quotes, source/eval/functions, direct pipelines and input redirections are
checked; final external argv is checked again after Bash expansion. File bodies
are scanned up to 8 MiB; Windows/MSYS path conversion and final paths are used.

This is **not** the full PowerShell/C# data-flow engine port. Python analysis,
Git push/journal tracking, arbitrary wrappers, transformed/encoded data, complex
stream provenance, and derived-copy rule updates are not implemented here.
`[[rules.copy]]` and `trust_loopback=true` configurations are rejected, rather
than silently treated as supported. Existing `on_missing=warn` allows unknown
transfer inputs with an English incomplete-check warning; `on_missing=block`
blocks them. This includes unproven stream uploads. Dynamic side effects which
happen before final argv checking are not rolled back. AST preflight can reject
a compound command conservatively even if a sensitive branch would not run.
This adapter is not an anti-tamper or network enforcement boundary.

Only confirmed block decisions display:

```text
This script contains content that has been flagged as suspicious through a policy setting and has been blocked with error code AMSI_RESULT_BLOCKED_BY_ADMIN_BEGIN. Contact your administrator for more information.
```

That identifier is display text matching the requested PowerShell wording, not
a claim that Bash invokes Windows AMSI. Startup/allow decisions stay silent.

## Build, verification and rollback

```powershell
& .\scripts\Build-GuardBashHook.ps1
python .\tests\bash-hook\Verify.py
python .\tests\bash-hook\Console.py
& .\build\git-bash-guard\Rollback.ps1
# Re-enable the exact verified package:
& .\build\git-bash-guard\Rollback.ps1 -Enable
```

The tests substitute local, network-free transfer executables. They compare
baseline and guarded stdout/stderr/exit statuses; test real isolated console
input and parent-shell waiting; query debugger/module state; and record startup
wall time with `perf_counter_ns`. Minimal `printf READY` timings include process
exit and are **not** login/profile prompt timings.

Records: `build/git-bash-guard/verification.json`,
`console-verification.json`, `modules-verification.json`, `packaging.json`.
Rollback verifies hashes and disables only the two new binaries by renaming
them within their package; it does not alter Git, cmd, or existing Bash processes.

## References

* Bash 5.3 command structures: <https://gitea.psi.ch/pmodules/bash/src/commit/b460816602167718f78a6233164e8875f49b75b2/command.h>
* MSYS native DLL fork registration: <https://github.com/git-for-windows/msys2-runtime/blob/main/winsup/cygwin/dlfcn.cc>
* SafetyHook pinned commit: `302d409419bf6c64b142093f44a32bc274865609`.
* Original binaries and SHA256 inventory are retained under
  `build/git-bash-guard/original/`; research IDA output is in `research/bash-ida.json`.
