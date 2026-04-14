#!/usr/bin/env python3
"""
Verify that extract_sandbox_profiles.py produces the same .bin and operations.txt
as what's already in profiles/, by re-extracting from .work/sandbox-process/.

Uses the pre-existing kernelcache and sandbox kext files rather than re-downloading
firmware.
"""

import hashlib
import sys
import traceback
from pathlib import Path
from concurrent.futures import ProcessPoolExecutor, as_completed

REPO = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO / "scripts"))
from extract_sandbox_profiles import (
    SandboxExtractor,
    extract_sandbox_kext_from_kernel,
    get_sb_ops_count,
    pick_kernelcache,
)

WORK_DIR = REPO / ".work" / "sandbox-process"
PROFILES_DIR = REPO / "profiles"

# build prefix → iOS major
BUILD_TO_IOS = {
    "19A346": 15, "19C56": 15, "19E241": 15, "19H12": 15,
    "20A362": 16, "20C65": 16, "20F66": 16,
    "21A329": 17, "21C62": 17, "21F79": 17,
    "22A3354": 18, "22D63": 18, "22G86": 18,
    "23A341": 26, "23C55": 26,
}


def md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def verify_one(target_name: str) -> tuple[str, str, list[str]]:
    """Returns (target_name, status, detail_lines)."""
    details = []
    build = target_name.split("__")[0]
    ios_major = BUILD_TO_IOS.get(build)
    if ios_major is None:
        return target_name, "skip", [f"Unknown build {build}"]

    work_target = WORK_DIR / target_name
    profile_target = PROFILES_DIR / target_name

    if not work_target.exists():
        return target_name, "skip", [f"No work dir: {work_target}"]
    if not profile_target.exists():
        return target_name, "skip", [f"No profile dir: {profile_target}"]

    # Find kernelcache
    kernel_dir = work_target / "kernel"
    sb_dir = work_target / "sandbox"

    try:
        kernelcache = pick_kernelcache(kernel_dir)
    except FileNotFoundError as e:
        return target_name, "fail", [f"No kernelcache: {e}"]

    # Extract sandbox kext
    try:
        sandbox_kext, code_start, code_size = extract_sandbox_kext_from_kernel(
            kernelcache, sb_dir
        )
    except Exception as e:
        return target_name, "fail", [f"Kext extraction failed: {e}"]

    details.append(f"kext={sandbox_kext.name} code_start={code_start:#x} code_size={code_size:#x}")

    # Run emulation to extract collections
    try:
        extractor = SandboxExtractor(sandbox_kext, ios_major, code_start, code_size)
    except Exception as e:
        return target_name, "fail", [f"Disassembly failed: {e}"]

    all_ok = True

    # 1) builtin_collection
    try:
        builtin = extractor.get_named_collection("builtin collection")
        ref = (profile_target / "builtin_collection.bin").read_bytes()
        if builtin == ref:
            details.append(f"builtin_collection.bin: MATCH ({len(builtin)} bytes)")
        else:
            details.append(f"builtin_collection.bin: DIFFER (new={len(builtin)} old={len(ref)} new_md5={md5(builtin)} old_md5={md5(ref)})")
            all_ok = False
    except Exception as e:
        details.append(f"builtin_collection.bin: ERROR ({e})")
        all_ok = False

    # 2) platform_collection
    try:
        platform = extractor.get_platform_collection()
        ref = (profile_target / "platform_collection.bin").read_bytes()
        if platform == ref:
            details.append(f"platform_collection.bin: MATCH ({len(platform)} bytes)")
        else:
            details.append(f"platform_collection.bin: DIFFER (new={len(platform)} old={len(ref)} new_md5={md5(platform)} old_md5={md5(ref)})")
            all_ok = False
    except Exception as e:
        details.append(f"platform_collection.bin: ERROR ({e})")
        all_ok = False

    # 3) extra collection (protobox or autobox)
    extra_label = "autobox collection" if ios_major >= 18 else "protobox collection"
    extra_stem = extra_label.replace(" ", "_")
    try:
        extra = extractor.get_named_collection(extra_label)
        ref_path = profile_target / f"{extra_stem}.bin"
        if ref_path.exists():
            ref = ref_path.read_bytes()
            if extra == ref:
                details.append(f"{extra_stem}.bin: MATCH ({len(extra)} bytes)")
            else:
                details.append(f"{extra_stem}.bin: DIFFER (new={len(extra)} old={len(ref)} new_md5={md5(extra)} old_md5={md5(ref)})")
                all_ok = False
        else:
            details.append(f"{extra_stem}.bin: no reference (extracted {len(extra)} bytes)")
    except Exception as e:
        details.append(f"{extra_stem}.bin: ERROR ({e})")
        all_ok = False

    # 4) operations.txt
    try:
        if builtin:
            sb_ops_count = get_sb_ops_count(builtin)
        else:
            sb_ops_count = None
        operations = extractor.get_operations()
        if sb_ops_count and len(operations) >= sb_ops_count:
            operations = operations[:sb_ops_count]
        new_ops = "\n".join(operations) + "\n"
        ref_ops = (profile_target / "operations.txt").read_text()
        if new_ops == ref_ops:
            details.append(f"operations.txt: MATCH ({len(operations)} ops)")
        else:
            new_lines = new_ops.strip().splitlines()
            old_lines = ref_ops.strip().splitlines()
            details.append(f"operations.txt: DIFFER (new={len(new_lines)} old={len(old_lines)})")
            all_ok = False
    except Exception as e:
        details.append(f"operations.txt: ERROR ({e})")
        all_ok = False

    status = "pass" if all_ok else "fail"
    return target_name, status, details


def main():
    targets = sorted([d.name for d in WORK_DIR.iterdir() if d.is_dir() and not d.name.startswith(".")])
    print(f"Verifying extraction for {len(targets)} targets (parallel)\n")

    results = {}
    with ProcessPoolExecutor() as pool:
        futures = {pool.submit(verify_one, t): t for t in targets}
        for fut in as_completed(futures):
            name, status, details = fut.result()
            results[name] = (status, details)
            tag = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP"}[status]
            print(f"[{tag}] {name}")
            for d in details:
                print(f"       {d}")

    # Summary
    pass_count = sum(1 for s, _ in results.values() if s == "pass")
    fail_count = sum(1 for s, _ in results.values() if s == "fail")
    skip_count = sum(1 for s, _ in results.values() if s == "skip")
    print(f"\n{'='*50}")
    print(f"RESULTS: {pass_count} pass, {fail_count} fail, {skip_count} skip, {len(targets)} total")
    if fail_count:
        print("\nFailed targets:")
        for name in sorted(results):
            status, details = results[name]
            if status == "fail":
                print(f"  {name}:")
                for d in details:
                    print(f"    {d}")
    print(f"{'='*50}")
    return 0 if fail_count == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
