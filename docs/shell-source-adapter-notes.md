# Source-guided SafetyHook adapter changes

## Status

This revision changes **our adapter only**, not Bash/zsh source or installed
shells. The existing executable, DLL, loader/bootstrap, hook positions, policy
configuration, and cmd package have not been replaced. **Not built or tested.**
The earlier runtime verification records describe the previous DLL, not this
source revision. No test, benchmark, target launch, or rollback exercise was run.

## Requirements retained

`execute_command_internal` remains the pre-execution AST gate. Variable
prechecks, hypothetical assignments, pipeline evidence and complete-root blocking
remain there. `shell_execve` remains the additional expanded-argv gate; it does
not replace or move the first check. SafetyHook, fork lifecycle handling, the
English blocking message and status 126 are retained. Rule actions and
`on_missing` behavior are not replaced by a new permissive policy.

## Corrections made in our code

1. `BashAbi.h`: use the native command/redirection enum order, `REDIRECTEE`
   union, separate subshell shape, and explicit variable/context/hash layouts.
   Existing image/runtime hash guards remain required. Source definitions alone
   do not prove that an arbitrary binary has the same ABI or export set.
2. `BashVariables.cpp`: keep variable prechecks without calling
   `get_string_value`/`find_variable`. Follow the temporary-environment and
   context-chain lookup order by reading borrowed hash buckets. Do not update
   lookup counters, invoke `dynamic_value`, or evaluate nameref subscript code.
   Ordinary scalar values, native array/associative-array element-zero values
   and simple nameref chains remain available to the precheck. Dynamic callbacks
   and unresolved references yield an unknown value, not a clean verdict; the
   existing policy handling and expanded-argv gate remain in place.
3. `BashHooks.cpp`: separate assignment words before analysing arguments.
   `X=new command "$X"` does not replace `$X` in that command's argv with the
   prospective prefix assignment. Assignment-only commands still propagate
   their values to later commands in the precheck. `CMD_INHIBIT_EXPANSION` words
   are already expanded and are not parsed/expanded a second time.
4. Preserve both possible values at conditional joins instead of overwriting
   the first branch's state with the second branch's state. Subshell/background
   variable changes do not become unconditional parent-shell facts. Alternative
   values are kept through quoted concatenation and assignments and considered
   by the same transfer rules. Resource limits fail explicitly, not by silently
   dropping candidates.
5. Redirections update descriptor facts in source order. A later input redirect
   replaces an earlier source; reads on fd 3 are not automatically stdin. Handle
   numeric descriptor duplication, moves and closes using the union's fd arm.
   Here-doc bodies are not parsed as ordinary quoted shell words; a quoted
   delimiter suppresses body expansion. Do not treat payload quote characters
   as quote delimiters inside an unquoted here-document.

These are source-level changes, **not a claim that the shell syntax/data-flow
implementation is complete**. Existing unsupported constructs and policy limits
are not relabelled as verified support.

## Sources consulted

Bash reference revision: `b460816602167718f78a6233164e8875f49b75b2` (5.3
distribution source). The installed Bash is 5.3.15; version-specific patch/build
effects still require separate binary-profile validation before deployment.

* [command.h](https://gitea.psi.ch/pmodules/bash/src/commit/b460816602167718f78a6233164e8875f49b75b2/command.h): command tags, redirects, flags and node layouts.
* [variables.c](https://gitea.psi.ch/pmodules/bash/src/commit/b460816602167718f78a6233164e8875f49b75b2/variables.c): `find_variable`, `find_variable_internal`, `get_variable_value`, `get_string_value` and nameref handling.
* [variables.h](https://gitea.psi.ch/pmodules/bash/src/commit/b460816602167718f78a6233164e8875f49b75b2/variables.h) and [hashlib.h](https://gitea.psi.ch/pmodules/bash/src/commit/b460816602167718f78a6233164e8875f49b75b2/hashlib.h): borrowed variable and table layouts.
* [subst.c](https://gitea.psi.ch/pmodules/bash/src/commit/b460816602167718f78a6233164e8875f49b75b2/subst.c): `expand_word_list_internal` separates assignments, expands argv, and performs assignments afterward.
* [execute_cmd.c](https://gitea.psi.ch/pmodules/bash/src/commit/b460816602167718f78a6233164e8875f49b75b2/execute_cmd.c): `execute_simple_command`, `CMD_INHIBIT_EXPANSION`, native dispatch and `shell_execve`.

zsh was consulted as a **separate implementation**, not treated as Bash:

* [zsh 5.9 parse.c](https://github.com/zsh-users/zsh/blob/zsh-5.9/Src/parse.c) and [zsh.h](https://github.com/zsh-users/zsh/blob/zsh-5.9/Src/zsh.h): parser wordcode, `Estate`, `Eprog`, and Meta encoding.
* [exec.c](https://github.com/zsh-users/zsh/blob/zsh-5.9/Src/exec.c): `execcmd_analyse`, `prefork`, glob expansion and `zexecve`. `zexecve` is static and returns an errno on failure, not a Bash command status. No zsh RVA, export, ABI profile, loader installation or runtime coverage is invented by this revision.

Local reference copies are in `build/shell-source-reference`. Source-only diff,
before/after hashes and an unexecuted source rollback script are under
`build/git-bash-guard/source-review`. No earlier PASS result applies to these
changes until the user requests a separate build/test/deployment step.
