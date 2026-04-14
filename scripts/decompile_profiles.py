#!/usr/bin/env python3

from __future__ import annotations

import argparse
import concurrent.futures
import shlex
import subprocess
import sys
from pathlib import Path


def parse_major(version_build: str) -> int | None:
    """Extract iOS major version from a directory name.

    Supports two naming styles:
      - Build number:  "20A362__iPhone…"  → build prefix 20 → iOS 16
      - Version string: "16.0__iPhone…"   → iOS 16
    """
    import re

    head = version_build.split("__", 1)[0]  # e.g. "20A362" or "16.0"
    if not head:
        return None

    # Try plain integer / version string first (e.g. "16" or "16.0")
    try:
        return int(head.split(".", 1)[0])
    except ValueError:
        pass

    # Build-number style: leading digits are the Darwin-based build major.
    # Mapping: build_major - 4 = iOS major  (19→15, 20→16, …, 23→19)
    m = re.match(r"(\d+)", head)
    if m:
        build_major = int(m.group(1))
        ios_major = build_major - 4
        if ios_major >= 10:  # sanity: iOS 10+
            return ios_major
    return None


def run_reverse(
    *,
    reverse_dir: Path,
    python_bin: str,
    release_major: int,
    operations_file: Path,
    collection_file: Path,
    out_dir: Path,
    c_output: bool,
    macho_output: bool,
    nonbinary_default_mode: str,
    log_file: Path,
) -> tuple[int, list[str]]:
    cmd = [
        python_bin,
        "reverse_sandbox.py",
        "-r",
        str(release_major),
        "-o",
        str(operations_file),
    ]
    if c_output:
        cmd.append("-c")
    if macho_output:
        cmd.append("-m")
    cmd.extend([str(collection_file), "-d", str(out_dir)])

    with log_file.open("w", encoding="utf-8", errors="replace") as fp:
        fp.write(f"$ {' '.join(shlex.quote(x) for x in cmd)}\n")
        fp.flush()
        proc = subprocess.run(
            cmd,
            cwd=str(reverse_dir),
            text=True,
            errors="replace",
            stdout=fp,
            stderr=subprocess.STDOUT,
        )
        fp.write(f"rc={proc.returncode}\n")
    return proc.returncode, cmd


def process_mode(
    *,
    reverse_dir: Path,
    python_bin: str,
    release_major: int,
    operations_file: Path,
    collection_file: Path,
    out_dir: Path,
    c_output: bool,
    macho_output: bool,
    nonbinary_default_mode: str,
    force: bool,
) -> tuple[bool, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    done_file = out_dir / ".done"
    err_file = out_dir / "error.log"
    log_file = out_dir / "reverse.log"

    if done_file.exists() and not force:
        return True, "skip"

    # Remove stale .done early so an interrupted re-run won't appear complete.
    if done_file.exists():
        done_file.unlink()

    rc, cmd = run_reverse(
        reverse_dir=reverse_dir,
        python_bin=python_bin,
        release_major=release_major,
        operations_file=operations_file,
        collection_file=collection_file,
        out_dir=out_dir,
        c_output=c_output,
        macho_output=macho_output,
        nonbinary_default_mode=nonbinary_default_mode,
        log_file=log_file,
    )
    if rc == 0:
        if err_file.exists():
            err_file.unlink()
        # Clean up any leftover .tmp files from atomic writes
        for tmp in out_dir.rglob("*.tmp"):
            tmp.unlink(missing_ok=True)
        done_file.write_text("ok\n")
        return True, "ok"

    first_line = "reverse_sandbox failed"
    if log_file.exists():
        lines = log_file.read_text(errors="replace").splitlines()
        for line in reversed(lines):
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("$ ") or stripped.startswith("rc="):
                continue
            first_line = stripped
            break
    err_file.write_text(first_line + "\n")
    return False, first_line


def process_target(
    *,
    target: Path,
    args: argparse.Namespace,
    reverse_dir: Path,
    only_collections: set[str],
) -> tuple[str, list[str]]:
    lines: list[str] = []
    major = parse_major(target.name)
    if major is None:
        lines.append(f"[SKIP] {target.name} (cannot parse iOS major)")
        return "skip", lines
    if major < args.min_major:
        lines.append(f"[SKIP] {target.name} (major {major} < {args.min_major})")
        return "skip", lines

    operations = target / "operations.txt"
    if not operations.exists():
        lines.append(f"[SKIP] {target.name} (missing operations.txt)")
        return "skip", lines

    bins = sorted(target.glob("*_collection.bin"))
    if only_collections:
        bins = [b for b in bins if b.stem in only_collections]
    if not bins:
        lines.append(f"[SKIP] {target.name} (no *_collection.bin)")
        return "skip", lines

    lines.append(f"[RUN ] {target.name} (major={major})")
    target_failed = False
    for bin_file in bins:
        stem = bin_file.stem
        out_dir = target / stem
        done, msg = process_mode(
            reverse_dir=reverse_dir,
            python_bin=args.python_bin,
            release_major=major,
            operations_file=operations,
            collection_file=bin_file,
            out_dir=out_dir,
            c_output=False,
            macho_output=False,
            nonbinary_default_mode=args.nonbinary_default_mode,
            force=args.force,
        )
        if done:
            lines.append(f"  [SBPL] {stem}: {msg}")
        else:
            lines.append(f"  [FAIL] {stem}: {msg}")
            target_failed = True

        if args.c_output or args.macho_output:
            cm_dir = target / stem / "c_macho"
            done, msg = process_mode(
                reverse_dir=reverse_dir,
                python_bin=args.python_bin,
                release_major=major,
                operations_file=operations,
                collection_file=bin_file,
                out_dir=cm_dir,
                c_output=True,
                macho_output=bool(args.macho_output),
                nonbinary_default_mode=args.nonbinary_default_mode,
                force=args.force,
            )
            if done:
                suffix = "C+MachO" if args.macho_output else "C"
                lines.append(f"  [{suffix}] {stem}: {msg}")
            else:
                lines.append(f"  [FAIL] {stem} c/macho: {msg}")
                target_failed = True

    return ("fail" if target_failed else "ok"), lines


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Batch decompile extracted sandbox collection bins to readable outputs."
    )
    parser.add_argument("--profiles-dir", default="profiles", help="Profiles root directory")
    parser.add_argument(
        "--sandblaster-dir",
        default="third_party/sandblaster",
        help="Sandblaster repository directory",
    )
    parser.add_argument("--python-bin", default=sys.executable, help="Python executable for reverse_sandbox.py")
    parser.add_argument("--min-major", type=int, default=16, help="Only process iOS major >= this value")
    parser.add_argument("--max-targets", type=int, default=0, help="Process at most N version_build directories")
    parser.add_argument("--workers", type=int, default=1, help="Number of targets to process in parallel")
    parser.add_argument("--force", action="store_true", help="Re-run even when output .done exists")
    parser.add_argument("--c-output", action="store_true", help="Also generate C output mode")
    parser.add_argument("--macho-output", action="store_true", help="Also generate Mach-O output mode (implies --c-output)")
    parser.add_argument(
        "--nonbinary-default-mode",
        choices=["conservative", "deny", "strict"],
        default="conservative",
        help="Forwarded to reverse_sandbox.py for non allow/deny default terminals",
    )
    parser.add_argument("--only-target", action="append", default=[], help="Only process specific version_build (repeatable)")
    parser.add_argument("--only-collection", action="append", default=[], help="Only process specific collection stem, e.g. autobox_collection")
    args = parser.parse_args()

    profiles_dir = Path(args.profiles_dir).resolve()
    reverse_dir = (Path(args.sandblaster_dir).resolve() / "reverse-sandbox")
    if not reverse_dir.exists():
        raise FileNotFoundError(f"reverse-sandbox not found: {reverse_dir}")

    only = set(args.only_target)
    only_collections = set(args.only_collection)
    targets = [p for p in sorted(profiles_dir.iterdir()) if p.is_dir() and not p.name.startswith(".")]
    if only:
        targets = [p for p in targets if p.name in only]
    if args.max_targets > 0:
        targets = targets[: args.max_targets]

    ok = 0
    skip = 0
    fail = 0
    workers = max(1, args.workers)
    if workers == 1:
        for target in targets:
            status, lines = process_target(
                target=target,
                args=args,
                reverse_dir=reverse_dir,
                only_collections=only_collections,
            )
            for line in lines:
                print(line)
            if status == "ok":
                ok += 1
            elif status == "skip":
                skip += 1
            else:
                fail += 1
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [
                executor.submit(
                    process_target,
                    target=target,
                    args=args,
                    reverse_dir=reverse_dir,
                    only_collections=only_collections,
                )
                for target in targets
            ]
            for future in concurrent.futures.as_completed(futures):
                status, lines = future.result()
                for line in lines:
                    print(line)
                if status == "ok":
                    ok += 1
                elif status == "skip":
                    skip += 1
                else:
                    fail += 1

    print(f"\nDone. ok={ok} skipped={skip} failed={fail}")
    return 0 if fail == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
