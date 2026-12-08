"""No-network regression: every tested transfer program is a local native probe."""

import json, os, shutil, statistics, subprocess, sys, time, hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "build/git-bash-guard"
BIN = OUT / "native/bin/Release"
BASH = r"E:\Git\usr\bin\bash.exe"
FIX = OUT / "tests"
FIX.mkdir(exist_ok=True)
MESSAGE = "This script contains content that has been flagged as suspicious through a policy setting and has been blocked with error code AMSI_RESULT_BLOCKED_BY_ADMIN_BEGIN. Contact your administrator for more information."
ENV = os.environ.copy()
ENV["PATH"] = str(FIX) + r";E:\Git\usr\bin;E:\Git\mingw64\bin;" + ENV["PATH"]
ENV["MSYS2_ARG_CONV_EXCL"] = "*"
for name in ["curl", "wget", "scp", "sftp", "ncat"]:
    shutil.copy2(BIN / "TransferProbe.exe", FIX / (name + ".exe"))
(FIX / "secret.txt").write_text("PS7GUARD_TEST_SECRET", encoding="utf-8")
(FIX / "safe.txt").write_text("ordinary payload", encoding="utf-8")
(FIX / "blocked.sh").write_text("curl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/\n", encoding="utf-8")
(FIX / "shebang.sh").write_text(
    "#!/usr/bin/bash\ncurl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/\n", encoding="utf-8"
)
(FIX / "env-shebang.sh").write_text(
    "#!/usr/bin/env bash\ncurl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/\n", encoding="utf-8"
)


def posix(p):
    return str(p).replace("\\", "/")


records = []


def run(label, script=None, args=None, guarded=True, stdin=None):
    command = (
        ([str(BIN / "bash-loader.exe")] if guarded else [])
        + [BASH, "--noprofile", "--norc"]
        + (args if args is not None else ["-c", script])
    )
    start = time.perf_counter_ns()
    p = subprocess.run(
        command,
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=ROOT,
        env=ENV,
        timeout=30,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed = (time.perf_counter_ns() - start) / 1e6
    r = dict(
        label=label,
        guarded=guarded,
        argv=command,
        command=subprocess.list2cmdline(command),
        stdin=stdin,
        exit=p.returncode,
        stdout=p.stdout,
        stderr=p.stderr,
        elapsed_ms=elapsed,
    )
    records.append(r)
    return r


def allowed(label, s, expected=None):
    baseline = run(label, s, guarded=False)
    modified = run(label, s)
    assert (baseline["exit"], baseline["stdout"]) == (modified["exit"], modified["stdout"]), modified
    assert modified["stderr"] == baseline["stderr"], modified
    if expected is not None:
        assert expected in modified["stdout"], modified


def blocked(label, s=None, args=None, stdin=None, whole=True):
    baseline = run(label, s, args, False, stdin)
    modified = run(label, s, args, True, stdin)
    assert "TRANSFER_EXECUTED" in baseline["stdout"], baseline
    assert "TRANSFER_EXECUTED" not in modified["stdout"] and MESSAGE in modified["stderr"], modified
    if whole:
        assert "INTERCEPT_FAILED" not in modified["stdout"], modified
    assert "GuardBash:" not in modified["stderr"], modified
    if label in (
        "literal-root",
        "quote-concatenation",
        "current-variable",
        "pipeline",
        "file-content",
        "nested-bash",
        "nested-sh",
        "script",
    ):
        assert modified["exit"] == 126, modified
    return modified


def main():
    allowed("silent-allow", "printf 'ALLOWED\\n'; exit 37", "ALLOWED")
    allowed(
        "fork-pipeline",
        "(printf SUB); printf '%s' \"$(printf SUBST)\"; printf pipe | cat; printf END",
        "SUBSUBSTpipeEND",
    )
    allowed(
        "syntax",
        'f(){ printf \'%s\' "$1"; }; for x in a b; do f "$x"; done; case yes in yes) printf YES;; esac; if true; then printf TRUE; fi',
    )
    allowed("safe-transfer", "curl --data harmless http://127.0.0.1:9/", "TRANSFER_EXECUTED debugger=0")
    allowed("safe-file", f"curl --data-binary '@{posix(FIX/'safe.txt')}' http://127.0.0.1:9/")
    blocked("literal-root", "echo INTERCEPT_FAILED; curl -X POST --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/")
    status = run(
        "status-after-block",
        'curl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/\nprintf "STATUS=%s PIPE=%s" "$?" "${PIPESTATUS[*]}"',
    )
    assert status["stdout"] == "STATUS=126 PIPE=126" and MESSAGE in status["stderr"], status
    blocked("quote-concatenation", "curl --data 'PS7GUARD_'\"TEST_SECRET\" http://127.0.0.1:9/")
    blocked("same-line-variable", 'v=PS7GUARD_TEST_SECRET; curl --data "$v" http://127.0.0.1:9/')
    blocked("current-variable", 'v=PS7GUARD_TEST_SECRET\ncurl --data "$v" http://127.0.0.1:9/')
    blocked("expanded-argv", 'v=PS7GUARD_TEST_SECRET\ncurl --data "${v:0}" http://127.0.0.1:9/')
    blocked("computed-substitution", "v=$(printf '%s%s' PS7GUARD_ TEST_SECRET); curl --data \"$v\" http://127.0.0.1:9/")
    blocked(
        "subshell-computed", "(v=$(printf '%s%s' PS7GUARD_ TEST_SECRET); curl --data \"${v:0}\" http://127.0.0.1:9/)"
    )
    blocked("pipeline", "printf '%s' PS7GUARD_TEST_SECRET | curl --data @- http://127.0.0.1:9/")
    blocked("redirected-stdin", f"curl --data @- http://127.0.0.1:9/ < '{posix(FIX/'secret.txt')}'")
    blocked("here-doc", "curl --data @- http://127.0.0.1:9/ <<'EOF'\nPS7GUARD_TEST_SECRET\nEOF\n")
    blocked("file-content", f"curl --data-binary '@{posix(FIX/'secret.txt')}' http://127.0.0.1:9/")
    blocked("configured-file", "curl -T 'D:/ctf-ai/powershell7guard/config/sensitive.toml' http://127.0.0.1:9/")
    blocked("form-upload", f"curl -F 'data=@{posix(FIX/'secret.txt')}' http://127.0.0.1:9/")
    blocked("wget", "wget --post-data=PS7GUARD_TEST_SECRET http://127.0.0.1:9/")
    blocked("function", "f(){ curl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/; }; f")
    blocked("eval", "eval 'curl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/'")
    blocked("source", f"source '{posix(FIX/'blocked.sh')}'")
    blocked("script", args=[posix(FIX / "blocked.sh")])
    blocked("nested-bash", "bash --noprofile --norc -c 'curl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/'")
    blocked("nested-sh", "sh -c 'curl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/'")
    blocked("exec-bash", "exec bash --noprofile --norc -c 'curl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/'")
    blocked("shebang", f"'{posix(FIX/'shebang.sh')}'")
    blocked("env-shebang", f"'{posix(FIX/'env-shebang.sh')}'")
    blocked(
        "nested-command-substitution",
        "printf '%s' \"$(bash -c 'curl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/')\"",
    )
    blocked("stdin-script", args=[], stdin="curl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/\n")
    allowed("native-git", "git --version", "git version")
    # Existing cmd binaries are separately hash-checked by packaging, not rebuilt.
    timings = {"baseline": [], "guarded": []}
    for i in range(15):
        for guarded, key in [(False, "baseline"), (True, "guarded")]:
            r = run("startup-" + str(i), "printf READY", guarded=guarded)
            assert r["exit"] == 0 and r["stdout"] == "READY" and not r["stderr"], r
            timings[key].append(r["elapsed_ms"])
    summary = {k: dict(samples=v, median_ms=statistics.median(v), p95_ms=sorted(v)[-1]) for k, v in timings.items()}
    return dict(
        status="PASS",
        cases=len([r for r in records if r["guarded"] and not r["label"].startswith("startup-")]),
        timing=summary,
        records=records,
    )


if __name__ == "__main__":
    try:
        result = main()
    except Exception as e:
        result = dict(status="FAIL", error=repr(e), records=records)
    (OUT / "verification.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "records"}, ensure_ascii=False, indent=2))
    sys.exit(result["status"] != "PASS")
