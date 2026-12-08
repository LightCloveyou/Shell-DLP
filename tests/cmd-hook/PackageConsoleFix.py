"""Verify the console-fix source diff and execute/reverse its binary rollback."""

from pathlib import Path
import difflib
import hashlib
import json
import subprocess
import sys
import uuid

root = Path(__file__).resolve().parents[2]
build = root / "build/safetyhook-loader"
fix = build / "console-fix"
original = fix / "original"
manifest = json.loads((original / "manifest.json").read_text(encoding="utf-8-sig"))
console = json.loads((fix / "console-verification.json").read_text(encoding="utf-8"))
integration = json.loads((build / "verification/verification.json").read_text(encoding="utf-8"))
assert console["status"] == integration["status"] == "PASS"
records = []
added = [
    "tests/cmd-hook/ConsoleVerify.py",
    "tests/cmd-hook/PackageConsoleFix.py",
    "scripts/Rollback-GuardCmdConsoleFix.ps1",
]
changed = [
    i["Path"]
    for i in manifest
    if not i["Path"].startswith("build/") and (root / i["Path"]).read_bytes() != (original / i["Path"]).read_bytes()
]
patch = fix / "console-fix.patch"
pieces = []
for file in changed + added:
    before = (original / file).read_text(encoding="utf-8-sig") if file in changed else ""
    after = (root / file).read_text(encoding="utf-8-sig")
    pieces.extend(
        difflib.unified_diff(
            before.splitlines(True),
            after.splitlines(True),
            fromfile="a/" + file if file in changed else "/dev/null",
            tofile="b/" + file,
        )
    )
patch.write_text("".join(pieces), encoding="utf-8", newline="\n")


def run(name, args):
    p = subprocess.run(args, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    item = dict(
        name=name,
        command=subprocess.list2cmdline([str(a) for a in args]),
        input=None,
        stdout=p.stdout.decode("utf-8", errors="replace"),
        stderr=p.stderr.decode("utf-8", errors="replace"),
        exit=p.returncode,
    )
    records.append(item)
    print(json.dumps(item, ensure_ascii=False), flush=True)
    assert p.returncode == 0, item


shadow = fix / ("patch-check-" + uuid.uuid4().hex[:8])
shadow.mkdir()
for file in changed:
    path = shadow / file
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text((original / file).read_text(encoding="utf-8-sig"), encoding="utf-8", newline="\n")
args = ["git", "apply", "--unsafe-paths", "--directory=" + shadow.as_posix()]
run("console-fix-patch-check", args + ["--check", str(patch)])
run("console-fix-patch-apply", args + [str(patch)])
for file in changed + added:
    assert (shadow / file).read_text(encoding="utf-8-sig") == (root / file).read_text(encoding="utf-8-sig")

# Restore the actual prior binary/workflow, verify the early-return behavior in
# an isolated console, then reapply every fixed byte for delivery in finally.
current = {i["Path"]: (root / i["Path"]).read_bytes() for i in manifest}
try:
    run("console-fix-rollback", ["pwsh", "-NoProfile", "-File", str(root / added[2])])
    for item in manifest:
        assert hashlib.sha256((root / item["Path"]).read_bytes()).hexdigest().upper() == item["Sha256"]
    info = subprocess.STARTUPINFO()
    info.dwFlags = subprocess.STARTF_USESHOWWINDOW
    info.wShowWindow = 0
    command = [sys.executable, str(root / added[0]), "--worker", "rollback"]
    p = subprocess.run(command, cwd=root, startupinfo=info, creationflags=subprocess.CREATE_NEW_CONSOLE, timeout=60)
    rollback = json.loads((fix / "rollback.json").read_text(encoding="utf-8"))
    rollback["harness_command"] = subprocess.list2cmdline(command)
    rollback["harness_exit"] = p.returncode
    records.append(rollback)
    assert p.returncode == 0 and rollback["parent_resumed_while_cmd_alive"]
finally:
    for file, data in current.items():
        (root / file).write_bytes(data)
for file, data in current.items():
    assert (root / file).read_bytes() == data
run("console-fix-rollback-check", ["pwsh", "-NoProfile", "-File", str(root / added[2]), "-CheckOnly"])
report = dict(
    status="PASS",
    console=console,
    integration=integration,
    rollback_and_patch=records,
    changed_files=changed,
    added_files=added,
)
paths = [build / "bin/Release/loader.exe", patch, root / added[2], root / "shell/cmd.exe"]
report["artifacts"] = [
    dict(path=str(p), sha256=hashlib.sha256(p.read_bytes()).hexdigest(), bytes=p.stat().st_size) for p in paths
]
path = fix / "verification.json"
path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
assert json.loads(path.read_text(encoding="utf-8"))["status"] == "PASS"
print("PASS console fix: patch applied, rollback behavior exercised, fixed binary reapplied")
