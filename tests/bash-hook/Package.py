"""Verify source patch replay, artifact hashes, actual rollback and re-enable."""

import difflib, hashlib, json, os, shutil, subprocess, sys, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "build/git-bash-guard"
BIN = OUT / "native/bin/Release"


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


records = []


def run(cmd, cwd=ROOT, env=None):
    p = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        errors="replace",
        timeout=90,
    )
    r = dict(
        argv=[str(x) for x in cmd],
        command=subprocess.list2cmdline([str(x) for x in cmd]),
        cwd=str(cwd),
        stdin=None,
        stdout=p.stdout,
        stderr=p.stderr,
        exit=p.returncode,
    )
    records.append(r)
    assert p.returncode == 0, r
    return r


def main():
    cmdHashes = {
        "loader.exe": "0de73de5be22f261b90b61defdac490e21d4ad26530a17094faee142afb70199",
        "GuardCmdHooks.dll": "fe45f94878afef077f89231ea7c5cc2ead6aa971d280c15d7b313952f6937213",
        "GuardCmdPolicy.dll": "36aacdb05e9ed45852573223093bf25f91472dd08ecda2c89d9783cc51e080ef",
    }
    for name, expected in cmdHashes.items():
        assert sha(ROOT / "build/safetyhook-loader/bin/Release" / name) == expected, (
            name,
            sha(ROOT / "build/safetyhook-loader/bin/Release" / name),
            expected,
        )
    originals = {}
    for name in ["bash.exe", "msys-2.0.dll"]:
        original = Path(r"E:\Git\usr\bin") / name
        backup = OUT / "original" / name
        assert sha(original) == sha(backup)
        originals[str(original)] = {"sha256": sha(original), "backup": str(backup)}
    (OUT / "original/manifest.json").write_text(json.dumps(originals, indent=2), encoding="utf-8")
    paths = sorted(
        [
            *list((ROOT / "src/bash-hook").glob("*")),
            *list((ROOT / "tests/bash-hook").glob("*.py")),
            ROOT / "tests/bash-hook/TransferProbe.cpp",
            ROOT / "tests/bash-hook/.gitignore",
            ROOT / "scripts/Build-GuardBashHook.ps1",
            ROOT / "scripts/Start-GuardGitBash.ps1",
            ROOT / "docs/git-bash-safetyhook.md",
        ]
    )
    patch = []
    sourceHashes = {}
    stage = OUT / "stage"
    for p in paths:
        if not p.is_file():
            continue
        rel = p.relative_to(ROOT).as_posix()
        text = p.read_text(encoding="utf-8-sig")
        sourceHashes[rel] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        staged = stage / rel
        staged.parent.mkdir(parents=True, exist_ok=True)
        staged.write_bytes(text.encode("utf-8"))
        patch.append(f"diff --git a/{rel} b/{rel}\nnew file mode 100644\n")
        patch.extend(difflib.unified_diff([], text.splitlines(True), fromfile="/dev/null", tofile="b/" + rel))
    patchPath = OUT / "git-bash-guard.patch"
    patchPath.write_bytes("".join(patch).encode("utf-8"))
    replay = OUT / ("patch-check-" + uuid.uuid4().hex[:8])
    replay.mkdir()
    assert replay.resolve().is_relative_to(OUT.resolve())
    apply = ["git", "apply", "--unsafe-paths", "--directory=" + replay.as_posix()]
    run([*apply, "--check", str(patchPath)])
    run([*apply, str(patchPath)])
    for rel, digest in sourceHashes.items():
        assert sha(replay / rel) == digest
    binaries = {name: sha(BIN / name) for name in ["bash-loader.exe", "GuardBashHooks.dll"]}
    manifest = dict(binaries=binaries, sources=sourceHashes, unchanged_cmd=cmdHashes, originals=originals)
    (OUT / "package-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    for name in binaries:
        shutil.copy2(BIN / name, stage / name)
    for file in [
        "verification.json",
        "console-verification.json",
        "modules-verification.json",
        "extra-verification.json",
    ]:
        r = json.loads((OUT / file).read_text(encoding="utf-8"))
        assert r["status"] == "PASS", (file, r.get("error"))
    pwsh = shutil.which("pwsh")
    rollback = OUT / "Rollback.ps1"
    env = os.environ.copy()
    env["PATH"] = str(OUT / "tests") + r";E:\Git\usr\bin;E:\Git\mingw64\bin;" + env["PATH"]
    env["MSYS2_ARG_CONV_EXCL"] = "*"
    command = "curl --data PS7GUARD_TEST_SECRET http://127.0.0.1:9/"
    bash = r"E:\Git\usr\bin\bash.exe"
    run([pwsh, "-NoLogo", "-NoProfile", "-File", str(rollback)])
    try:
        assert not (BIN / "bash-loader.exe").exists() and not (BIN / "GuardBashHooks.dll").exists()
        result = run([bash, "--noprofile", "--norc", "-c", command], env=env)
        assert "TRANSFER_EXECUTED" in result["stdout"] and not result["stderr"]
    finally:
        run([pwsh, "-NoLogo", "-NoProfile", "-File", str(rollback), "-Enable"])
    for name, digest in binaries.items():
        assert sha(BIN / name) == digest
    # Blocked commands have a nonzero status; record it rather than treating it as
    # a harness error. The local curl stand-in cannot make a network connection.
    cmd = [str(BIN / "bash-loader.exe"), bash, "--noprofile", "--norc", "-c", command]
    p = subprocess.run(
        cmd, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", timeout=30
    )
    records.append(
        dict(
            argv=cmd,
            command=subprocess.list2cmdline(cmd),
            cwd=str(ROOT),
            stdin=None,
            stdout=p.stdout,
            stderr=p.stderr,
            exit=p.returncode,
        )
    )
    assert (
        "TRANSFER_EXECUTED" not in p.stdout and "AMSI_RESULT_BLOCKED_BY_ADMIN_BEGIN" in p.stderr and p.returncode != 0
    )
    normal = run([str(BIN / "bash-loader.exe"), bash, "--noprofile", "--norc", "-c", "printf ALLOWED"], env=env)
    assert normal["stdout"] == "ALLOWED" and not normal["stderr"]
    for name, digest in cmdHashes.items():
        assert sha(ROOT / "build/safetyhook-loader/bin/Release" / name) == digest
    return dict(
        status="PASS",
        manifest=manifest,
        patch=str(patchPath),
        patch_replay=str(replay),
        rollback=str(rollback),
        records=records,
    )


if __name__ == "__main__":
    try:
        r = main()
    except Exception as e:
        r = dict(status="FAIL", error=repr(e), records=records)
    (OUT / "packaging.json").write_text(json.dumps(r, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in r.items() if k not in ("records", "manifest")}, ensure_ascii=False, indent=2))
    sys.exit(r["status"] != "PASS")
