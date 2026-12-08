"""Create a source patch, apply it to a shadow tree, and exercise rollback."""

from pathlib import Path
import difflib
import hashlib
import json
import shutil
import subprocess
import uuid

root = Path(__file__).resolve().parents[2]
out = root / "build/safetyhook-loader"
verification = out / "verification/verification.json"
report = json.loads(verification.read_text(encoding="utf-8"))
assert report["status"] == "PASS"
records = report["records"]
old = {"scripts/Build-GuardCmd.ps1": "Build-GuardCmd.ps1", "docs/cmd-preflight.md": "cmd-preflight.md"}
files = sorted(
    [p.relative_to(root).as_posix() for p in (root / "src/cmd-hook").glob("*") if p.is_file()]
    + [p.relative_to(root).as_posix() for p in (root / "tests/cmd-hook").glob("*") if p.is_file()]
    + list(old)
    + [
        "scripts/Build-GuardCmdHook.ps1",
        "scripts/Rollback-GuardCmdHook.ps1",
        "scripts/Rollback-GuardCmdConsoleFix.ps1",
        "docs/cmd-safetyhook-loader.md",
    ]
)
patch = out / "changes.patch"
pieces = []
for file in files:
    before = (out / "original" / old[file]).read_text(encoding="utf-8-sig") if file in old else ""
    after = (root / file).read_text(encoding="utf-8-sig")
    pieces.extend(
        difflib.unified_diff(
            before.splitlines(True),
            after.splitlines(True),
            fromfile="a/" + file if file in old else "/dev/null",
            tofile="b/" + file,
        )
    )
patch.write_text("".join(pieces), encoding="utf-8", newline="\n")


def run(name, args):
    p = subprocess.run(args, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=90)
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


shadow = out / "verification" / ("patch-check-" + uuid.uuid4().hex[:8])
shadow.mkdir()
for file, backup in old.items():
    p = shadow / file
    p.parent.mkdir(parents=True, exist_ok=True)
    # Normalize the baseline to LF for the portable source patch.
    p.write_text((out / "original" / backup).read_text(encoding="utf-8-sig"), encoding="utf-8", newline="\n")
args = ["git", "apply", "--unsafe-paths", "--directory=" + shadow.as_posix()]
run("patch-check", args + ["--check", str(patch)])
run("patch-apply-shadow", args + [str(patch)])
for file in files:
    assert (shadow / file).read_text(encoding="utf-8-sig") == (root / file).read_text(encoding="utf-8-sig"), file
records.append(dict(name="patch-reopened-compared", files=len(files), result="PASS"))

# Actually restore the pre-change workflow, test it, and reapply the current
# workflow for delivery. Do not remove any files or touch the user's .git state.
current = {file: (root / file).read_bytes() for file in old}
try:
    run("rollback-executed", ["pwsh", "-NoProfile", "-File", str(root / "scripts/Rollback-GuardCmdHook.ps1")])
    for file, backup in old.items():
        assert (root / file).read_bytes() == (out / "original" / backup).read_bytes(), file
    records.append(dict(name="rollback-files-reopened", result="PASS"))
finally:
    for file, data in current.items():
        (root / file).write_bytes(data)
run(
    "rollback-check-only",
    ["pwsh", "-NoProfile", "-File", str(root / "scripts/Rollback-GuardCmdHook.ps1"), "-CheckOnly"],
)
for file, data in current.items():
    assert (root / file).read_bytes() == data

artifacts = [
    out / "bin/Release/loader.exe",
    out / "bin/Release/GuardCmdHooks.dll",
    patch,
    root / "scripts/Rollback-GuardCmdHook.ps1",
    root / "shell/cmd.exe",
]
report["artifacts"] = [
    {"path": str(p), "sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "bytes": p.stat().st_size} for p in artifacts
]
report["source_files"] = files
report["build"] = dict(command="pwsh -NoProfile -File scripts/Build-GuardCmd.ps1", exit=0, log=str(out / "build.log"))
verification.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
assert json.loads(verification.read_text(encoding="utf-8"))["status"] == "PASS"
print("PASS patch, rollback, artifacts reopened and verified")
