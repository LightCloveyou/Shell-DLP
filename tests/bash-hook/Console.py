"""Real isolated Win32 console; never attaches to the user's terminal."""

import ctypes, importlib.util, json, os, shutil, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "build/git-bash-guard"
BIN = OUT / "native/bin/Release"
spec = importlib.util.spec_from_file_location("console_helpers", ROOT / "tests/cmd-hook/ConsoleVerify.py")
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
MESSAGE = "This script contains content that has been flagged as suspicious through a policy setting"


def env():
    e = os.environ.copy()
    e.update(
        PATH=str(OUT / "tests") + r";E:\Git\usr\bin;E:\Git\mingw64\bin;" + e["PATH"],
        TERM="dumb",
        PS1="GUARD_BASH_PROMPT> ",
        PS2="CONTINUE> ",
        MSYS2_ARG_CONV_EXCL="*",
    )
    return e


def worker():
    result = {"status": "FAIL", "input": []}
    parent = None
    child = None
    waiter = None
    try:
        before = c.console_state()
        quote = lambda p: "'" + str(p).replace("'", "''") + "'"
        launch = f"& {quote(BIN/'bash-loader.exe')} 'E:\\Git\\usr\\bin\\bash.exe' --noprofile --norc -i; $code=$LASTEXITCODE; Write-Output ('PARENT_RESUMED=' + $code); exit $code"
        cmd = [shutil.which("pwsh"), "-NoLogo", "-NoProfile", "-Command", launch]
        result["argv"] = cmd
        parent = subprocess.Popen(cmd, cwd=ROOT, env=env())
        loader = c.until(lambda: c.loader_pid(parent.pid, "bash-loader.exe"))
        pid = c.until(lambda: c.loader_pid(loader, "bash.exe"))
        child = c.open_process(pid)
        waiter = c.open_process(loader)
        c.until(lambda: "GUARD_BASH_PROMPT>" in c.screen())
        remote = c.W.BOOL(True)
        c.need(c.K.CheckRemoteDebuggerPresent(child, ctypes.byref(remote)))
        result["debugger_attached"] = bool(remote.value)
        assert not remote.value

        def send(s):
            result["input"].append(s)
            c.keys(s)

        send("echo INTERCEPT_FAILED; curl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/\r")
        c.until(lambda: MESSAGE in c.screen())
        assert "TRANSFER_EXECUTED" not in c.screen()
        send('printf "AFTER_BLOCK\\n"\r')
        c.until(lambda: "AFTER_BLOCK" in c.screen().splitlines())
        send('printf "EDIT_OKX\b\\n"\r')
        c.until(lambda: "EDIT_OK" in c.screen().splitlines())
        assert parent.poll() is None and "PARENT_RESUMED=" not in c.screen()
        send("exit 37\r")
        result["exit"] = parent.wait(timeout=30)
        result["screen"] = c.screen()
        result["after"] = c.console_state()
        result["before"] = before
        assert result["exit"] == 37 and "PARENT_RESUMED=37" in result["screen"]
        assert result["after"] == before
        result["status"] = "PASS"
    except Exception as e:
        result["error"] = repr(e)
        try:
            result["screen"] = c.screen()
        except Exception:
            pass
    finally:
        for h in [child, waiter]:
            if h:
                if c.K.WaitForSingleObject(h, 0) == 258:
                    c.K.TerminateProcess(h, 125)
                    c.K.WaitForSingleObject(h, 5000)
                c.K.CloseHandle(h)
        if parent and parent.poll() is None:
            parent.terminate()
            parent.wait(timeout=10)
        (OUT / "console-verification.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    return result["status"] == "PASS"


def modules():
    result = {"status": "FAIL"}
    p = None
    h = None
    try:
        cmd = [
            str(BIN / "bash-loader.exe"),
            r"E:\Git\usr\bin\bash.exe",
            "--noprofile",
            "--norc",
            "-c",
            'printf "READY\\n"; read -r answer; printf "%s" "$answer"',
        ]
        p = subprocess.Popen(
            cmd, env=env(), cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        assert p.stdout.readline() == "READY\n"
        pid = c.until(lambda: c.loader_pid(p.pid, "bash.exe"))
        h = c.K.OpenProcess(0x100000 | 0x1000 | 0x0400 | 0x0010, False, pid)
        c.need(h)
        remote = c.W.BOOL(True)
        c.need(c.K.CheckRemoteDebuggerPresent(h, ctypes.byref(remote)))
        ps = ctypes.WinDLL("psapi", use_last_error=True)
        ps.EnumProcessModulesEx.argtypes = [
            c.W.HANDLE,
            ctypes.POINTER(c.W.HMODULE),
            c.W.DWORD,
            ctypes.POINTER(c.W.DWORD),
            c.W.DWORD,
        ]
        ps.GetModuleFileNameExW.argtypes = [c.W.HANDLE, c.W.HMODULE, c.W.LPWSTR, c.W.DWORD]
        array = (c.W.HMODULE * 1024)()
        needed = c.W.DWORD()
        c.need(ps.EnumProcessModulesEx(h, array, ctypes.sizeof(array), ctypes.byref(needed), 3))
        paths = []
        for m in array[: needed.value // ctypes.sizeof(c.W.HMODULE)]:
            buf = ctypes.create_unicode_buffer(32768)
            c.need(ps.GetModuleFileNameExW(h, m, buf, 32768))
            paths.append(buf.value)
        names = {Path(n).name.lower() for n in paths}
        result.update(modules=paths, debugger_attached=bool(remote.value))
        assert (
            "guardbashhooks.dll" in names
            and not names.intersection(
                {"coreclr.dll", "hostfxr.dll", "clrjit.dll", "guardcmdpolicy.dll", "nethost.dll"}
            )
            and not remote.value
        ), result
        stdout, stderr = p.communicate("END", timeout=20)
        result.update(stdin="END (EOF)", stdout=stdout, stderr=stderr, exit=p.returncode)
        assert p.returncode == 0 and stdout == "END" and not stderr, result
        result = dict(
            status="PASS",
            argv=cmd,
            debugger_attached=bool(remote.value),
            modules=paths,
            stdout="READY\n" + stdout,
            stderr=stderr,
            exit=p.returncode,
        )
    except Exception as e:
        result["error"] = repr(e)
    finally:
        if h:
            c.K.CloseHandle(h)
        if p and p.poll() is None:
            p.terminate()
            p.wait(timeout=10)
        (OUT / "modules-verification.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
        )
    return result["status"] == "PASS"


if __name__ == "__main__":
    if "--worker" in sys.argv:
        sys.exit(0 if worker() else 1)
    info = subprocess.STARTUPINFO()
    info.dwFlags = subprocess.STARTF_USESHOWWINDOW
    info.wShowWindow = 0
    p = subprocess.run(
        [sys.executable, __file__, "--worker"],
        cwd=ROOT,
        startupinfo=info,
        creationflags=subprocess.CREATE_NEW_CONSOLE,
        timeout=90,
    )
    print((OUT / "console-verification.json").read_text(encoding="utf-8"))
    ok = modules()
    print((OUT / "modules-verification.json").read_text(encoding="utf-8"))
    sys.exit(0 if p.returncode == 0 and ok else 1)
