"""Exercise real Windows console input in hidden, isolated test consoles.

The controller never reads console input: only cmd consumes WriteConsoleInputW
key events. PowerShell is the actual parent shell. No desktop user console is
attached, typed into, cleared, signalled, or terminated.
"""

import ctypes
from ctypes import wintypes as W
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / "build/safetyhook-loader"
FIX = BUILD / "console-fix"
BIN = BUILD / "bin/Release"
K = ctypes.WinDLL("kernel32", use_last_error=True)


class COORD(ctypes.Structure):
    _fields_ = [("X", W.SHORT), ("Y", W.SHORT)]


class RECT(ctypes.Structure):
    _fields_ = [("Left", W.SHORT), ("Top", W.SHORT), ("Right", W.SHORT), ("Bottom", W.SHORT)]


class INFO(ctypes.Structure):
    _fields_ = [("size", COORD), ("cursor", COORD), ("attributes", W.WORD), ("window", RECT), ("maximum", COORD)]


class CHARACTER(ctypes.Union):
    _fields_ = [("unicode", W.WCHAR), ("ascii", ctypes.c_char)]


class CELL(ctypes.Structure):
    _fields_ = [("char", CHARACTER), ("attributes", W.WORD)]


class KEY(ctypes.Structure):
    _fields_ = [
        ("down", W.BOOL),
        ("repeat", W.WORD),
        ("virtual", W.WORD),
        ("scan", W.WORD),
        ("char", W.WCHAR),
        ("control", W.DWORD),
    ]


class EVENT_UNION(ctypes.Union):
    _fields_ = [("key", KEY), ("padding", ctypes.c_byte * 16)]


class INPUT(ctypes.Structure):
    _fields_ = [("type", W.WORD), ("event", EVENT_UNION)]


class PROCESS(ctypes.Structure):
    _fields_ = [
        ("size", W.DWORD),
        ("usage", W.DWORD),
        ("pid", W.DWORD),
        ("heap", ctypes.c_size_t),
        ("module", W.DWORD),
        ("threads", W.DWORD),
        ("parent", W.DWORD),
        ("priority", W.LONG),
        ("flags", W.DWORD),
        ("exe", W.WCHAR * 260),
    ]


K.GetStdHandle.argtypes = [W.DWORD]
K.GetStdHandle.restype = W.HANDLE
K.GetConsoleMode.argtypes = [W.HANDLE, ctypes.POINTER(W.DWORD)]
K.GetConsoleScreenBufferInfo.argtypes = [W.HANDLE, ctypes.POINTER(INFO)]
K.ReadConsoleOutputCharacterW.argtypes = [W.HANDLE, W.LPWSTR, W.DWORD, COORD, ctypes.POINTER(W.DWORD)]
K.ReadConsoleOutputW.argtypes = [W.HANDLE, ctypes.POINTER(CELL), COORD, COORD, ctypes.POINTER(RECT)]
K.WriteConsoleInputW.argtypes = [W.HANDLE, ctypes.POINTER(INPUT), W.DWORD, ctypes.POINTER(W.DWORD)]
K.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
K.OpenProcess.restype = W.HANDLE
K.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
K.GetExitCodeProcess.argtypes = [W.HANDLE, ctypes.POINTER(W.DWORD)]
K.CheckRemoteDebuggerPresent.argtypes = [W.HANDLE, ctypes.POINTER(W.BOOL)]
K.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
K.CloseHandle.argtypes = [W.HANDLE]
K.CreateToolhelp32Snapshot.argtypes = [W.DWORD, W.DWORD]
K.CreateToolhelp32Snapshot.restype = W.HANDLE
K.Process32FirstW.argtypes = [W.HANDLE, ctypes.POINTER(PROCESS)]
K.Process32NextW.argtypes = [W.HANDLE, ctypes.POINTER(PROCESS)]
CTRL = ctypes.WINFUNCTYPE(W.BOOL, W.DWORD)
K.SetConsoleCtrlHandler.argtypes = [CTRL, W.BOOL]


def need(value):
    if not value:
        raise ctypes.WinError(ctypes.get_last_error())


def screen():
    handle = K.GetStdHandle(-11)
    info = INFO()
    need(K.GetConsoleScreenBufferInfo(handle, ctypes.byref(info)))
    count = info.size.X * (info.cursor.Y + 1)
    buffer = (CELL * count)()
    region = RECT(0, 0, info.size.X - 1, info.cursor.Y)
    need(K.ReadConsoleOutputW(handle, buffer, COORD(info.size.X, info.cursor.Y + 1), COORD(0, 0), ctypes.byref(region)))
    # Cell coordinates, not a packed character stream: CJK occupies two cells.
    return "\n".join(
        "".join(c.char.unicode or " " for c in buffer[i : i + info.size.X] if not c.attributes & 0x0200).rstrip()
        for i in range(0, count, info.size.X)
    )


def until(predicate, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = predicate()
        if result:
            return result
        time.sleep(0.025)
    raise TimeoutError(screen())


def keys(text):
    events = []
    for char in text:
        for down in (True, False):
            event = INPUT()
            event.type = 1
            virtual = 13 if char == "\r" else 8 if char == "\b" else 0x43 if char == "\x03" else 0
            event.event.key = KEY(down, 1, virtual, 0x2E if char == "\x03" else 0, char, 8 if char == "\x03" else 0)
            events.append(event)
    block = (INPUT * len(events))(*events)
    written = W.DWORD()
    need(K.WriteConsoleInputW(K.GetStdHandle(-10), block, len(events), ctypes.byref(written)))
    assert written.value == len(events)


def open_process(pid):
    handle = K.OpenProcess(0x100000 | 0x1000 | 0x0400 | 1, False, pid)
    need(handle)
    return handle


def loader_pid(parent, name="loader.exe"):
    snapshot = K.CreateToolhelp32Snapshot(2, 0)
    need(snapshot and snapshot != W.HANDLE(-1).value)
    item = PROCESS()
    item.size = ctypes.sizeof(item)
    try:
        more = K.Process32FirstW(snapshot, ctypes.byref(item))
        while more:
            if item.parent == parent and item.exe.lower() == name:
                return item.pid
            more = K.Process32NextW(snapshot, ctypes.byref(item))
    finally:
        K.CloseHandle(snapshot)


def console_state():
    modes = []
    for which in (-10, -11, -12):
        mode = W.DWORD()
        need(K.GetConsoleMode(K.GetStdHandle(which), ctypes.byref(mode)))
        modes.append(mode.value)
    return dict(modes=modes, input_codepage=K.GetConsoleCP(), output_codepage=K.GetConsoleOutputCP())


def worker(case):
    result = dict(case=case, status="FAIL", input=[])
    child = None
    waiter = None
    parent = None
    handler = CTRL(lambda event: event in (0, 1))
    need(K.SetConsoleCtrlHandler(handler, True))  # Not inherited by child processes.
    try:
        if case == "console-state":
            package = FIX / "probe"
            result["before"] = console_state()
            command = [str(package / "loader.exe"), str(package / "HookProbe.exe"), "--console-state-probe"]
            result["command"] = subprocess.list2cmdline(command)
            parent = subprocess.Popen(command, cwd=ROOT)
            result["exit"] = parent.wait(timeout=20)
            result["after"] = console_state()
            result["stdout_screen"] = screen()
            assert result["exit"] == 17 and result["before"] == result["after"], result
            assert "value=122 debugger=0 remote=0 queried=1" in screen()
        else:
            loader = FIX / "baseline/loader.exe" if case == "baseline" else BIN / "loader.exe"
            ps = lambda value: "'" + str(value).replace("'", "''") + "'"
            native = case.startswith("native")
            signal = case.endswith("-ctrl")
            launch = ps(ROOT / "shell/cmd.exe") if native else f"{ps(loader)} {ps(ROOT/'shell/cmd.exe')}"
            script = f"& {launch} /d /q; $n=$LASTEXITCODE; Write-Output ('PARENT_RESUMED_EXIT=' + $n); exit $n"
            command = [shutil.which("pwsh"), "-NoLogo", "-NoProfile", "-Command", script]
            result["command"] = subprocess.list2cmdline(command)
            parent = subprocess.Popen(command, cwd=ROOT)
            if native:
                pid = until(lambda: loader_pid(parent.pid, "cmd.exe"))
            elif case in ("baseline", "rollback"):
                pid = int(until(lambda: re.search(r"detached pid=(\d+)", screen()))[1])
            else:
                launcher = until(lambda: loader_pid(parent.pid))
                pid = until(lambda: loader_pid(launcher, "cmd.exe"))
            child = open_process(pid)
            result["child_pid"] = pid
            debug = W.BOOL(True)

            def detached():
                need(K.CheckRemoteDebuggerPresent(child, ctypes.byref(debug)))
                return not debug.value

            until(detached)
            result["debugger_attached"] = bool(debug.value)
            assert not debug.value
            until(lambda: "powershell7guard>" in screen())
            if case in ("baseline", "rollback"):
                until(lambda: "PARENT_RESUMED_EXIT=0" in screen())
                result["exit"] = parent.wait(timeout=5)
                result["parent_resumed_while_cmd_alive"] = K.WaitForSingleObject(child, 0) == 258
                result["stdout_screen"] = screen()
                assert result["parent_resumed_while_cmd_alive"] and result["exit"] == 0
            else:
                waiter = open_process(pid if native else until(lambda: loader_pid(parent.pid)))

                def waiting():
                    assert parent.poll() is None and K.WaitForSingleObject(waiter, 0) == 258
                    assert "PARENT_RESUMED_EXIT=" not in screen()

                time.sleep(0.3)
                waiting()
                for command, expected in [
                    ("echo INPUT_EDIT_X\bY\r", "INPUT_EDIT_Y"),
                    ("(\recho MULTI_A\recho MULTI_B\r)\r", "MULTI_B"),
                ]:
                    result["input"].append(command)
                    keys(command)
                    until(lambda: expected in screen().splitlines())
                    waiting()
                # Signal delivery is distinct from typing U+0003 into a cooked
                # line buffer. Test at an empty prompt, as on native cmd too.
                if signal:
                    result["input"].append("[GenerateConsoleCtrlEvent CTRL_C_EVENT at empty prompt]")
                    need(K.GenerateConsoleCtrlEvent(0, 0))
                    time.sleep(0.3)
                    waiting()
                result["input"].append("echo AFTER_CTRL_C\r")
                keys("echo AFTER_CTRL_C\r")
                until(lambda: "AFTER_CTRL_C" in screen().splitlines())
                waiting()
                result["input"].append("exit /b 37\r")
                keys("exit /b 37\r")
                result["exit"] = parent.wait(timeout=15)
                need(K.WaitForSingleObject(waiter, 15000) == 0)
                code = W.DWORD()
                need(K.GetExitCodeProcess(waiter, ctypes.byref(code)))
                result["waiter_exit"] = code.value
                need(K.WaitForSingleObject(child, 15000) == 0)
                need(K.GetExitCodeProcess(child, ctypes.byref(code)))
                result["child_exit"] = code.value
                result["stdout_screen"] = screen()
                assert result["waiter_exit"] == result["child_exit"] == 37
                if signal:
                    # PowerShell -Command cancels the enclosing script on Ctrl+C,
                    # even with native cmd: it waits for cmd, then exits 1.
                    assert result["exit"] == 1
                else:
                    assert result["exit"] == 37 and "PARENT_RESUMED_EXIT=37" in screen()
                result["parent_resumed_while_cmd_alive"] = False
        result["status"] = "PASS"
    except Exception as error:
        result["error"] = repr(error)
        try:
            result["stdout_screen"] = screen()
        except Exception:
            pass
    finally:
        # Only handles opened for this worker's newly created test processes.
        if child:
            if K.WaitForSingleObject(child, 0) == 258:
                K.TerminateProcess(child, 125)
                K.WaitForSingleObject(child, 5000)
            K.CloseHandle(child)
        if waiter:
            if K.WaitForSingleObject(waiter, 1000) == 258:
                K.TerminateProcess(waiter, 125)
            K.CloseHandle(waiter)
        if parent and parent.poll() is None:
            parent.terminate()
            parent.wait(timeout=5)
        (FIX / f"{case}.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if result["status"] == "PASS" else 1


def main():
    FIX.mkdir(exist_ok=True)
    for name in ("baseline", "probe"):
        package = FIX / name
        package.mkdir(exist_ok=True)
        for p in BIN.glob("*"):
            if p.is_file() and p.suffix.lower() in (".dll", ".json", ".exe"):
                shutil.copy2(p, package / p.name)
    shutil.copy2(FIX / "original/build/safetyhook-loader/bin/Release/loader.exe", FIX / "baseline/loader.exe")
    shutil.copy2(BIN / "ProbeHooks.dll", FIX / "probe/GuardCmdHooks.dll")
    records = []
    for case in ("baseline", "native", "fixed", "native-ctrl", "fixed-ctrl", "console-state"):
        info = subprocess.STARTUPINFO()
        info.dwFlags = subprocess.STARTF_USESHOWWINDOW
        info.wShowWindow = 0
        p = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--worker", case],
            cwd=ROOT,
            startupinfo=info,
            creationflags=subprocess.CREATE_NEW_CONSOLE,
            timeout=90,
        )
        result = json.loads((FIX / f"{case}.json").read_text(encoding="utf-8"))
        result["harness_exit"] = p.returncode
        records.append(result)
        print(json.dumps(result, ensure_ascii=False), flush=True)
        if p.returncode:
            break
    status = "PASS" if len(records) == 6 and all(r["harness_exit"] == 0 for r in records) else "FAIL"
    (FIX / "console-verification.json").write_text(
        json.dumps(dict(status=status, records=records), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(worker(sys.argv[2]) if len(sys.argv) == 3 and sys.argv[1] == "--worker" else main())
