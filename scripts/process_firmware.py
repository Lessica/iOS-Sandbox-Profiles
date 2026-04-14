#!/usr/bin/env python3
"""
Extract and decompile sandbox profiles from IPSW/OTA firmware files.

Uses the ``ipsw`` CLI to pull the kernelcache and sandbox kext, emulates
the kext to recover binary sandbox collections, then invokes sandblaster's
``reverse_sandbox.py`` to produce human-readable ``.sb`` files.

Examples
--------
Single firmware::

    python scripts/process_firmware.py single \\
        --input /Volumes/HighPoint/Firmwares/iPhone12,1_26.2_23C55_Restore.ipsw \\
        --output profiles/23C55__iPhone12,1

Batch (driven by targets.txt)::

    python scripts/process_firmware.py batch \\
        --firmwares-dir /Volumes/HighPoint/Firmwares \\
        --targets targets.txt \\
        --output profiles
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

# ---------------------------------------------------------------------------
# Resolve repo layout so sibling modules and sandblaster are importable.
# ---------------------------------------------------------------------------
_SCRIPTS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SCRIPTS_DIR.parent
REVERSE_SANDBOX_DIR = _REPO_ROOT / "third_party" / "sandblaster" / "reverse-sandbox"

# Allow ``from extract_sandbox_profiles import …``
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from extract_sandbox_profiles import (  # noqa: E402
    SandboxExtractor,
    extract_sandbox_kext_from_kernel,
    get_sb_ops_count,
    pick_kernelcache,
    run_cmd,
)


# ---------------------------------------------------------------------------
# Filename → (version, build) helpers
# ---------------------------------------------------------------------------

# OTA:  <version>_<build>_<device>_OTA_<hash>.{zip,aea}
_RE_OTA = re.compile(
    r"^(?P<ver>\d+(?:\.\d+)*)_(?P<build>[0-9A-Za-z]+)_.*_OTA_"
)
# IPSW: <devices>_<version>_<build>_Restore.ipsw
_RE_IPSW = re.compile(
    r"^.+_(?P<ver>\d+(?:\.\d+)*)_(?P<build>[0-9A-Za-z]+)_Restore\.ipsw$"
)


def parse_version_from_filename(name: str) -> tuple[str, str] | None:
    """Return ``(version, build)`` parsed from a firmware filename, or *None*."""
    for pat in (_RE_OTA, _RE_IPSW):
        m = pat.match(name)
        if m:
            return m.group("ver"), m.group("build")
    return None


# ---------------------------------------------------------------------------
# Core extraction pipeline
# ---------------------------------------------------------------------------

def extract_collections(
    firmware: Path,
    work_dir: Path,
) -> tuple[int, dict[str, bytes], list[str]]:
    """Extract binary sandbox collections & operations list from a firmware.

    Returns ``(ios_major, {collection_name: bytes}, operations)``.
    """
    kernel_dir = work_dir / "kernel"
    sb_dir = work_dir / "sandbox"
    kernel_dir.mkdir(parents=True, exist_ok=True)
    sb_dir.mkdir(parents=True, exist_ok=True)

    # 1 – kernelcache ---------------------------------------------------
    print(f"  Extracting kernelcache from {firmware.name} ...")
    run_cmd(["ipsw", "extract", "--kernel", "-o", str(kernel_dir), str(firmware)])
    kernelcache = pick_kernelcache(kernel_dir)
    print(f"  Kernelcache: {kernelcache.name}")

    # 2 – sandbox kext --------------------------------------------------
    print("  Extracting com.apple.security.sandbox kext ...")
    sandbox_kext, code_start, code_size = extract_sandbox_kext_from_kernel(
        kernelcache, sb_dir
    )
    if code_start:
        print(f"  Non-fileset kernel: using kernelcache directly")
        print(f"    code range: 0x{code_start:x}..0x{code_start+code_size:x}")
    else:
        print(f"  Sandbox kext: {sandbox_kext}")

    # 3 – iOS major version from filename -------------------------------
    parsed = parse_version_from_filename(firmware.name)
    if parsed is None:
        raise RuntimeError(
            f"Cannot determine version/build from filename: {firmware.name}"
        )
    version_str, _build = parsed
    version_major = int(version_str.split(".")[0])

    # 4 – emulate kext to recover blobs ---------------------------------
    print("  Disassembling & emulating sandbox kext (may take a while) ...")
    extractor = SandboxExtractor(sandbox_kext, version_major, code_start, code_size)

    collections: dict[str, bytes] = {}
    collections["builtin_collection"] = extractor.get_named_collection(
        "builtin collection"
    )
    collections["platform_collection"] = extractor.get_platform_collection()
    extra_label = (
        "autobox collection" if version_major >= 18 else "protobox collection"
    )
    collections[extra_label.replace(" ", "_")] = extractor.get_named_collection(
        extra_label
    )

    # 5 – operations list -----------------------------------------------
    sb_ops_count = get_sb_ops_count(collections["builtin_collection"])
    operations = extractor.get_operations()
    if len(operations) < sb_ops_count:
        raise RuntimeError(
            f"Too few operations: got {len(operations)}, need >= {sb_ops_count}"
        )
    operations = operations[:sb_ops_count]
    print(
        f"  {len(operations)} sandbox operations, "
        f"{len(collections)} collections extracted"
    )
    return version_major, collections, operations


# ---------------------------------------------------------------------------
# Decompilation via reverse_sandbox.py
# ---------------------------------------------------------------------------

def decompile_collection(
    collection_bin: Path,
    operations_file: Path,
    release_major: int,
    out_dir: Path,
    python_bin: str = sys.executable,
) -> bool:
    """Run ``reverse_sandbox.py`` on one collection binary.

    Returns *True* on success.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    # reverse_sandbox.py runs with cwd=REVERSE_SANDBOX_DIR, so all paths
    # must be absolute to avoid "file not found" errors.
    cmd = [
        python_bin,
        "reverse_sandbox.py",
        "-r",
        str(release_major),
        "-o",
        str(operations_file.resolve()),
        str(collection_bin.resolve()),
        "-d",
        str(out_dir.resolve()),
    ]
    log_file = out_dir / "reverse.log"
    with log_file.open("w", encoding="utf-8", errors="replace") as fp:
        proc = subprocess.run(
            cmd,
            cwd=str(REVERSE_SANDBOX_DIR),
            text=True,
            errors="replace",
            stdout=fp,
            stderr=subprocess.STDOUT,
        )
    return proc.returncode == 0


# ---------------------------------------------------------------------------
# Single-firmware pipeline  (extract → decompile)
# ---------------------------------------------------------------------------

def process_single(
    firmware: Path,
    output_dir: Path,
    work_dir: Path | None = None,
    python_bin: str = sys.executable,
    keep_work: bool = False,
    force: bool = False,
) -> bool:
    """Full pipeline for one firmware → ``.sb`` files under *output_dir*.

    Returns *True* when all collections decompile successfully.
    """
    done_file = output_dir / ".done"
    if done_file.exists() and not force:
        print(f"  Already done ({done_file}), skipping.  Use --force to redo.")
        return True

    output_dir.mkdir(parents=True, exist_ok=True)

    managed_tmp = work_dir is None
    if managed_tmp:
        work_dir = Path(tempfile.mkdtemp(prefix="sandbox_work_"))
    else:
        work_dir.mkdir(parents=True, exist_ok=True)

    try:
        version_major, collections, operations = extract_collections(
            firmware, work_dir
        )

        # Persist intermediate artefacts ------------------------------------
        ops_file = output_dir / "operations.txt"
        ops_file.write_text("\n".join(operations) + "\n")

        for name, data in collections.items():
            (output_dir / f"{name}.bin").write_bytes(data)

        # Decompile each collection -----------------------------------------
        all_ok = True
        for name in collections:
            bin_path = output_dir / f"{name}.bin"
            sb_out = output_dir / name
            print(f"  Decompiling {name} ...")
            ok = decompile_collection(
                bin_path, ops_file, version_major, sb_out, python_bin
            )
            if ok:
                print(f"    -> {sb_out}")
            else:
                print(f"    FAILED (see {sb_out / 'reverse.log'})")
                all_ok = False

        # Metadata ----------------------------------------------------------
        metadata = {
            "source_firmware": str(firmware),
            "ios_major": version_major,
            "operations_count": len(operations),
            "collections": list(collections.keys()),
        }
        (output_dir / "metadata.json").write_text(
            json.dumps(metadata, indent=2, ensure_ascii=False) + "\n"
        )

        if all_ok:
            done_file.write_text("ok\n")
        return all_ok

    finally:
        if managed_tmp and not keep_work:
            shutil.rmtree(work_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Batch mode  (targets.txt driven)
# ---------------------------------------------------------------------------

def parse_targets(targets_file: Path) -> list[tuple[str, str]]:
    """Parse *targets.txt*.

    Each non-empty, non-comment line:  ``<build>__<devices>``

    Returns a list of ``(build, target_name)`` pairs.
    """
    results: list[tuple[str, str]] = []
    for raw in targets_file.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        build = line.split("__", 1)[0]
        results.append((build, line))
    return results


def find_firmware_for_build(
    firmwares_dir: Path,
    build: str,
) -> Path | None:
    """Return the first ``.ipsw`` or ``.zip`` in *firmwares_dir* whose name
    contains ``_<build>_``.  ``.aea`` files are skipped (not supported by
    ``ipsw extract``)."""
    supported_exts = {".ipsw", ".zip"}
    for p in sorted(firmwares_dir.iterdir()):
        if p.name.startswith("."):
            continue
        if (
            p.is_file()
            and p.suffix.lower() in supported_exts
            and f"_{build}_" in p.name
        ):
            return p
    return None


def _run_one_target(
    fw: Path,
    target_name: str,
    target_out: Path,
    fw_work: Path,
    python_bin: str,
    force: bool,
) -> tuple[str, str, str]:
    """Worker function executed in a child process.

    Returns ``(target_name, status, detail)`` where *status* is one of
    ``ok``, ``warn``, ``fail``.
    """
    try:
        success = process_single(
            fw, target_out, fw_work, python_bin, force=force
        )
        if success:
            return (target_name, "ok", "")
        else:
            return (target_name, "warn", "partial – some collections failed")
    except Exception as e:
        target_out.mkdir(parents=True, exist_ok=True)
        (target_out / "error.log").write_text(str(e) + "\n")
        first_line = str(e).splitlines()[0] if str(e) else repr(e)
        return (target_name, "fail", first_line)


def batch_process(
    firmwares_dir: Path,
    targets_file: Path,
    output_dir: Path,
    work_dir: Path,
    python_bin: str,
    force: bool = False,
    jobs: int = 1,
) -> int:
    targets = parse_targets(targets_file)
    # Process newest first (targets.txt is old→new, so reverse)
    targets.reverse()
    output_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    ok = 0
    skipped = 0
    failed = 0

    # Pre-filter: resolve firmware paths and skip what we can early
    runnable: list[tuple[str, Path, Path, Path]] = []
    for build, target_name in targets:
        target_out = output_dir / target_name
        done_file = target_out / ".done"

        if done_file.exists() and not force:
            print(f"[SKIP] {target_name} (already done)")
            skipped += 1
            continue

        fw = find_firmware_for_build(firmwares_dir, build)
        if fw is None:
            print(f"[SKIP] {target_name} (no firmware found for build {build})")
            skipped += 1
            continue

        fw_work = work_dir / target_name
        runnable.append((target_name, fw, target_out, fw_work))

    if not runnable:
        print(f"\nDone.  ok={ok}  skipped={skipped}  failed={failed}")
        return 0

    effective_jobs = min(jobs, len(runnable))
    print(f"\nProcessing {len(runnable)} targets with {effective_jobs} workers (newest first)\n")

    if effective_jobs <= 1:
        for target_name, fw, target_out, fw_work in runnable:
            print(f"[RUN ] {target_name}  <-  {fw.name}")
            tname, status, detail = _run_one_target(
                fw, target_name, target_out, fw_work, python_bin, force
            )
            if status == "ok":
                print(f"[ OK ] {tname}")
                ok += 1
            elif status == "warn":
                print(f"[WARN] {tname} ({detail})")
                ok += 1
            else:
                print(f"[FAIL] {tname}: {detail}")
                failed += 1
    else:
        futures = {}
        with ProcessPoolExecutor(max_workers=effective_jobs) as pool:
            for target_name, fw, target_out, fw_work in runnable:
                print(f"[SUBMIT] {target_name}  <-  {fw.name}")
                fut = pool.submit(
                    _run_one_target,
                    fw, target_name, target_out, fw_work, python_bin, force,
                )
                futures[fut] = target_name

            for fut in as_completed(futures):
                tname, status, detail = fut.result()
                if status == "ok":
                    print(f"[ OK ] {tname}")
                    ok += 1
                elif status == "warn":
                    print(f"[WARN] {tname} ({detail})")
                    ok += 1
                else:
                    print(f"[FAIL] {tname}: {detail}")
                    failed += 1

    print(f"\nDone.  ok={ok}  skipped={skipped}  failed={failed}")
    return 0 if failed == 0 else 2


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> int:
    parser = argparse.ArgumentParser(
        description="Extract and decompile sandbox profiles from IPSW/OTA firmware.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = parser.add_subparsers(dest="command")

    # -- single -------------------------------------------------------------
    p_single = sub.add_parser(
        "single",
        help="Process one firmware file",
    )
    p_single.add_argument(
        "--input", "-i", required=True, help="Path to IPSW or OTA .zip file"
    )
    p_single.add_argument(
        "--output", "-o", required=True, help="Output directory for .sb files"
    )
    p_single.add_argument(
        "--work-dir", default=None, help="Working directory (default: auto temp)"
    )
    p_single.add_argument(
        "--keep-work",
        action="store_true",
        help="Preserve intermediate files in work-dir",
    )
    p_single.add_argument("--force", action="store_true", help="Re-process even if .done exists")
    p_single.add_argument("--python-bin", default=sys.executable)

    # -- batch --------------------------------------------------------------
    p_batch = sub.add_parser(
        "batch",
        help="Process all targets listed in targets.txt",
    )
    p_batch.add_argument(
        "--firmwares-dir",
        default="/Volumes/HighPoint/Firmwares",
        help="Directory containing IPSW/OTA firmware files",
    )
    p_batch.add_argument(
        "--targets",
        default="targets.txt",
        help="Path to targets.txt (format: <build>__<devices> per line)",
    )
    p_batch.add_argument(
        "--output", "-o", default="profiles", help="Output base directory"
    )
    p_batch.add_argument(
        "--work-dir",
        default=".work/sandbox-process",
        help="Working directory for intermediate artefacts",
    )
    p_batch.add_argument(
        "--jobs", "-j", type=int, default=1,
        help="Number of parallel workers (default: 1)",
    )
    p_batch.add_argument(
        "--force", action="store_true", help="Re-process even if .done exists"
    )
    p_batch.add_argument("--python-bin", default=sys.executable)

    args = parser.parse_args()

    if args.command == "single":
        fw = Path(args.input)
        if not fw.exists():
            print(f"Error: firmware not found: {fw}", file=sys.stderr)
            return 1
        work = Path(args.work_dir) if args.work_dir else None
        success = process_single(
            fw,
            Path(args.output),
            work,
            args.python_bin,
            keep_work=args.keep_work,
            force=args.force,
        )
        return 0 if success else 2

    if args.command == "batch":
        tf = Path(args.targets)
        if not tf.exists():
            print(f"Error: targets file not found: {tf}", file=sys.stderr)
            return 1
        return batch_process(
            firmwares_dir=Path(args.firmwares_dir),
            targets_file=tf,
            output_dir=Path(args.output),
            work_dir=Path(args.work_dir),
            python_bin=args.python_bin,
            force=args.force,
            jobs=args.jobs,
        )

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
