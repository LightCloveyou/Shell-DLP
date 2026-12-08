"""Windows integration checks; local targets only, no network commands executed."""

import ctypes
from ctypes import wintypes as W
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "build/safetyhook-loader"
BIN = OUT / "bin/Release"
WORK = OUT / "verification"
WORK.mkdir(parents=True, exist_ok=True)
K = ctypes.WinDLL("kernel32", use_last_error=True)
K.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
K.OpenProcess.restype = W.HANDLE
K.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
K.GetExitCodeProcess.argtypes = [W.HANDLE, ctypes.POINTER(W.DWORD)]
K.CheckRemoteDebuggerPresent.argtypes = [W.HANDLE, ctypes.POINTER(W.BOOL)]
K.CloseHandle.argtypes = [W.HANDLE]
records = []


def run(name, command, *, launched=False, input=None):
    # Successful loader launches are silent. Observe the exit status directly;
    # live detach/wait assertions belong to ConsoleVerify and the module test,
    # not to a human-readable stderr line.
    p = subprocess.run(command, cwd=ROOT, input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40)
    record = dict(
        name=name,
        command=command,
        input=input.decode() if input else None,
        stdout=p.stdout.decode(errors="replace"),
        stderr=p.stderr.decode(errors="replace"),
        exit=p.returncode,
    )
    records.append(record)
    if launched:
        assert "loader: detached" not in record["stderr"], record
    print(json.dumps(record, ensure_ascii=False), flush=True)
    return record


def quote(path):
    return '"' + str(path) + '"'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


try:
    unit = run("relocation-unit", quote(BIN / "RelocateTest.exe"))
    assert unit["exit"] == 0
    fixture = WORK / "probe package with spaces"
    fixture.mkdir(exist_ok=True)
    shutil.copy2(BIN / "loader.exe", fixture / "loader.exe")
    shutil.copy2(BIN / "HookProbe.exe", fixture / "HookProbe.exe")
    shutil.copy2(BIN / "ProbeHooks.dll", fixture / "GuardCmdHooks.dll")
    args = r' "two words" "" "quote\"inside" "tail\\"'
    base = run("probe-baseline", quote(fixture / "HookProbe.exe") + args)
    changed = run(
        "probe-hooked", quote(fixture / "loader.exe") + " " + quote(fixture / "HookProbe.exe") + args, launched=True
    )
    assert base["exit"] == changed["exit"] == 0
    assert "value=22 debugger=0 remote=0 queried=1" in base["stdout"]
    assert changed["stdout"] == base["stdout"].replace("value=22 ", "value=122 ")
    cmd = quote(ROOT / "shell/cmd.exe")
    loader = quote(BIN / "loader.exe") + " "
    tail = ' /d /q /c "echo GUARD_NATIVE&exit /b 17"'
    base = run("cmd-baseline", cmd + tail)
    changed = run("cmd-hooked", loader + cmd + tail, launched=True)
    assert base["exit"] == changed["exit"] == 17 and base["stdout"] == changed["stdout"]
    tail = ' /d /q /v:on /c "set GUARD_X=native&call echo %%GUARD_X%%&echo !GUARD_X!"'
    base = run("call-baseline", cmd + tail)
    changed = run("call-hooked", loader + cmd + tail, launched=True)
    assert base["exit"] == changed["exit"] == 0 and base["stdout"] == changed["stdout"]
    batch = WORK / "local-test.cmd"
    batch.write_text("@echo off\necho BATCH_BEGIN\ncall echo BATCH_CALL\necho BATCH_END\n", encoding="ascii")
    tail = ' /d /q /c "' + str(batch) + '"'
    base = run("batch-baseline", cmd + tail)
    changed = run("batch-hooked", loader + cmd + tail, launched=True)
    assert base["exit"] == changed["exit"] == 0 and base["stdout"] == changed["stdout"]
    interactive = b"(\r\necho MULTILINE_ONE\r\necho MULTILINE_TWO\r\n)\r\nexit /b 0\r\n"
    base = run("stdin-baseline", cmd + " /d /q", input=interactive)
    changed = run("stdin-hooked", loader + cmd + " /d /q", launched=True, input=interactive)
    assert base["exit"] == changed["exit"] == 0 and base["stdout"] == changed["stdout"]
    # curl is replaced only inside this process PATH by a local .cmd fixture.
    # Baseline proves native command execution; hooked command must block before
    # either prefix or stand-in executes. No HTTP client or socket is launched.
    standin = WORK / "curl.cmd"
    marker = WORK / "policy-executed.txt"
    standin.write_text("@echo STANDIN_EXECUTED\n", encoding="ascii")
    tail = f' /d /q /c "set PATH={WORK};%PATH%&echo PREFIX>{marker}&curl -X POST --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/"'
    # PATH assignment inside the same submitted root complicates binding; use
    # inherited PATH for an identical, literal two-command root on both sides.
    import os

    oldpath = os.environ["PATH"]
    os.environ["PATH"] = str(WORK) + ";" + oldpath
    try:
        tail = f' /d /q /c "echo PREFIX>{marker}&curl -X POST --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/"'
        if marker.exists():
            marker.unlink()
        base = run("policy-baseline-local-standin", cmd + tail)
        assert marker.exists() and "STANDIN_EXECUTED" in base["stdout"]
        marker.unlink()
        changed = run("policy-blocked", loader + cmd + tail, launched=True)
        assert not marker.exists() and "STANDIN_EXECUTED" not in changed["stdout"], changed
    finally:
        os.environ["PATH"] = oldpath
    missing = WORK / "missing-dll"
    missing.mkdir(exist_ok=True)
    shutil.copy2(BIN / "loader.exe", missing / "loader.exe")
    failed = run("missing-hook-dll", quote(missing / "loader.exe") + " " + cmd + " /d /c echo SHOULD_NOT_RUN")
    assert failed["exit"] == 125 and "SHOULD_NOT_RUN" not in failed["stdout"]
    # Wrong target path is rejected in the DLL before the target entry executes.
    bad = run("wrong-target-identity", loader + quote(fixture / "HookProbe.exe"), launched=True)
    assert bad["exit"] == 125 and "value=" not in bad["stdout"]
    assert sha(ROOT / "shell/cmd.exe") == sha(OUT / "original/cmd.exe")
    records.append(dict(name="original-image-unchanged", sha256=sha(ROOT / "shell/cmd.exe")))
    status = "PASS"
except Exception as e:
    import traceback

    traceback.print_exc()
    records.append(dict(name="failure", error=repr(e)))
    status = "FAIL"
finally:
    result = dict(status=status, cwd=str(ROOT), records=records)
    (WORK / "verification.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(status, flush=True)
sys.exit(0 if status == "PASS" else 1)
