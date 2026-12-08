import importlib.util, json, os, shutil, subprocess, sys, time, statistics
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "build/git-bash-guard"
BIN = OUT / "native/bin/Release"
FIX = OUT / "tests"
BASH = r"E:\Git\usr\bin\bash.exe"
spec = importlib.util.spec_from_file_location("tests", ROOT / "tests/bash-hook/Verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
records = []


def call(name, cmd, env=None, stdin=None):
    start = time.perf_counter_ns()
    p = subprocess.run(
        cmd,
        cwd=ROOT,
        env=env or v.ENV,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        input=stdin,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    r = dict(
        label=name,
        argv=cmd,
        command=subprocess.list2cmdline(cmd),
        stdin=stdin,
        exit=p.returncode,
        stdout=p.stdout,
        stderr=p.stderr,
        elapsed_ms=(time.perf_counter_ns() - start) / 1e6,
    )
    records.append(r)
    return r


def main():
    missing = FIX / "missing-dll"
    missing.mkdir(exist_ok=True)
    shutil.copy2(BIN / "bash-loader.exe", missing / "bash-loader.exe")
    r = call(
        "missing-dll",
        [str(missing / "bash-loader.exe"), BASH, "--noprofile", "--norc", "-c", "echo USER_CODE_EXECUTED"],
    )
    assert r["exit"] == 125 and not r["stdout"] and "missing" in r["stderr"], r
    r = call(
        "wrong-image",
        [str(BIN / "bash-loader.exe"), str(ROOT / "shell/cmd.exe"), "/d", "/c", "echo USER_CODE_EXECUTED"],
    )
    assert r["exit"] == 125 and not r["stdout"] and "unsupported Bash" in r["stderr"], r
    script = "for i in {1..20}; do (printf x) & done; wait; printf END"
    a = call("fork-stress-baseline", [BASH, "--noprofile", "--norc", "-c", script])
    b = call("fork-stress-guarded", [str(BIN / "bash-loader.exe"), BASH, "--noprofile", "--norc", "-c", script])
    assert a["exit"] == b["exit"] == 0 and a["stdout"] == b["stdout"] == "x" * 20 + "END" and not b["stderr"], b
    home = FIX / "login-home"
    home.mkdir(exist_ok=True)
    e = v.ENV.copy()
    e.update(HOME=str(home).replace("\\", "/"), MSYSTEM="MINGW64", CHERE_INVOKING="1")
    records.append(
        {
            "label": "login-environment",
            "HOME": e["HOME"],
            "MSYSTEM": e["MSYSTEM"],
            "note": "isolated HOME; real Git system profile; no personal dotfiles",
        }
    )
    # Seed the ordinary first-login dotfiles in the isolated HOME before comparison.
    call("login-first-use", [BASH, "--login", "-c", "printf LOGIN_READY"], e)
    timings = {"baseline": [], "guarded": []}
    for i in range(5):
        for guarded, key in [(False, "baseline"), (True, "guarded")]:
            cmd = ([str(BIN / "bash-loader.exe")] if guarded else []) + [BASH, "--login", "-c", "printf LOGIN_READY"]
            r = call(f"login-{key}-{i}", cmd, e)
            assert r["exit"] == 0 and r["stdout"] == "LOGIN_READY" and not r["stderr"], r
            timings[key].append(r["elapsed_ms"])
    return dict(
        status="PASS",
        timing={k: dict(samples=v, median_ms=statistics.median(v)) for k, v in timings.items()},
        records=records,
    )


if __name__ == "__main__":
    try:
        r = main()
    except Exception as e:
        r = dict(status="FAIL", error=repr(e), records=records)
    (OUT / "extra-verification.json").write_text(json.dumps(r, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in r.items() if k != "records"}, ensure_ascii=False, indent=2))
    sys.exit(r["status"] != "PASS")
