#!/usr/bin/env python3
"""Stage a new Alpha003 tree and preserve Alpha002 byte-for-byte."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat
import sys

PAYLOAD=("blackbox.py","prepare_upgrade.py","install.sh","dragonhub-guardian-blackbox.service",
         "dragonhub-guardian-telemetry.service","test_blackbox.py","README.md","example-crash.log","TEST-RESULTS.txt")
REQUIRED=("nvidia-blackwell-stabilize.sh","nvidia-blackwell-monitor.sh","system-health-scan.sh",
          "systemd/nvidia-blackwell-stabilize.service")

def manifest(folder):
    entries={}
    for p in sorted(folder.rglob("*")):
        mode=p.lstat().st_mode
        if stat.S_ISDIR(mode):
            continue
        if not stat.S_ISREG(mode):
            raise ValueError(f"Refusing symlink/special file: {p}")
        entries[str(p.relative_to(folder))]={"sha256":hashlib.sha256(p.read_bytes()).hexdigest(),
                                             "size":p.stat().st_size}
    return entries

def stage(source, target, payload):
    source=source.resolve(strict=True)
    target=target.resolve()
    if target.exists() or source in target.parents or target==source:
        raise ValueError("Output must be a fresh directory outside Alpha002")
    for name in REQUIRED:
        if not (source/name).is_file():
            raise ValueError(f"Missing expected Alpha002 file: {name}")
    before=manifest(source)
    target.mkdir(parents=True)
    try:
        shutil.copytree(source,target/"Alpha002-preserved",copy_function=shutil.copy2)
        after=manifest(target/"Alpha002-preserved")
        if before!=after or before!=manifest(source):
            raise ValueError("Source changed during copy or verification failed")
        (target/"ALPHA002-MANIFEST.json").write_text(json.dumps(before,indent=2)+"\n")
        for name in PAYLOAD:
            shutil.copy2(payload/name,target/name)
    except BaseException:
        shutil.rmtree(target)
        raise
    print(f"Preserved and verified {len(before)} Alpha002 files; new project: {target}")

def verify(target):
    saved=json.loads((target/"ALPHA002-MANIFEST.json").read_text())
    actual=manifest(target/"Alpha002-preserved")
    if saved!=actual:
        raise ValueError("Preserved Alpha002 source differs from its manifest")
    print(f"Verified {len(saved)} preserved Alpha002 files")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",type=Path)
    p.add_argument("--output",type=Path)
    p.add_argument("--verify-preserved",type=Path)
    a=p.parse_args()
    try:
        if a.verify_preserved:
            verify(a.verify_preserved)
        elif a.source and a.output:
            stage(a.source,a.output,Path(__file__).resolve().parent)
        else:
            p.error("provide --source and --output, or --verify-preserved")
    except (ValueError,OSError) as exc:
        print(f"ERROR: {exc}",file=sys.stderr)
        return 1
    return 0

if __name__=="__main__":
    sys.exit(main())
