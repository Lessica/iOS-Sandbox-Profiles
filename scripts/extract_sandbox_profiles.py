#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import unicorn
import unicorn.arm64_const


IOS18_HEADER = struct.Struct("<HHBBBBBBHHH")
TAG_PTR_MASK = 0xFFFF000000000000


class CommandError(RuntimeError):
    pass


def run_cmd(cmd: list[str], cwd: Path | None = None) -> str:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
    )
    output = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0:
        raise CommandError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{output}")
    return output


def parse_version_build(name: str) -> tuple[str, str] | None:
    patterns = [
        re.compile(r"^(?P<version>\d+(?:\.\d+)*)_(?P<build>[0-9A-Za-z]+)_.*_OTA_.*\.(?:zip|aea)$"),
        re.compile(r"^.+_(?P<version>\d+(?:\.\d+)*)_(?P<build>[0-9A-Za-z]+)_Restore\.ipsw$"),
    ]
    for p in patterns:
        m = p.match(name)
        if m:
            return m.group("version"), m.group("build")
    return None


def firmware_candidates(root: Path) -> Iterable[Path]:
    exts = {".ipsw", ".zip", ".aea"}
    for p in sorted(root.iterdir()):
        if p.name.startswith("."):
            continue
        if p.is_file() and p.suffix.lower() in exts:
            yield p


def pick_kernelcache(extract_dir: Path) -> Path:
    preferred = sorted(extract_dir.rglob("kernelcache.release*"))
    if preferred:
        return preferred[0]
    fallback = sorted(extract_dir.rglob("kernelcache*"))
    if fallback:
        return fallback[0]
    raise FileNotFoundError(f"No kernelcache found under {extract_dir}")


def pick_sandbox_kext(out_dir: Path) -> Path:
    direct = out_dir / "com.apple.security.sandbox"
    if direct.exists():
        return direct
    alt = sorted(out_dir.rglob("com.apple.security.sandbox"))
    if alt:
        return alt[0]
    raise FileNotFoundError(f"No com.apple.security.sandbox found under {out_dir}")


def _find_kext_code_range_in_kernelcache(
    kernelcache: Path,
    bundle_id: str = "com.apple.security.sandbox",
) -> tuple[int, int]:
    """For non-MH_FILESET kernelcaches, locate a kext's code range.

    Returns ``(code_start_vmaddr, code_byte_size)``.

    The kext's Mach-O is embedded at the address listed in
    ``__PRELINK_INFO.__kmod_start[ModuleIndex]``.  Its ``__TEXT_EXEC.__text``
    section gives us the exact code boundaries.
    """
    data = kernelcache.read_bytes()

    # --- helpers ----------------------------------------------------------
    def _sections(segname: str) -> dict:
        ncmds = struct.unpack_from('<I', data, 16)[0]
        off = 32
        for _ in range(ncmds):
            cmd, csz = struct.unpack_from('<II', data, off)
            if cmd == 0x19:  # LC_SEGMENT_64
                nm = data[off+8:off+24].split(b'\x00')[0].decode('ascii')
                if nm == segname:
                    ns = struct.unpack_from('<I', data, off+64)[0]
                    res = {}
                    so = off + 72
                    for _ in range(ns):
                        sn = data[so:so+16].split(b'\x00')[0].decode('ascii')
                        sa, ss, soff = struct.unpack_from('<QQI', data, so+32)
                        res[sn] = (sa, ss, soff)
                        so += 80
                    return res
            off += csz
        return {}

    def _vmaddr_to_fileoff(vmaddr: int) -> int | None:
        ncmds = struct.unpack_from('<I', data, 16)[0]
        off = 32
        for _ in range(ncmds):
            cmd, csz = struct.unpack_from('<II', data, off)
            if cmd == 0x19:
                va, vs, fo, fs = struct.unpack_from('<QQQQ', data, off+24)
                if va <= vmaddr < va + vs and fs > 0:
                    return fo + (vmaddr - va)
            off += csz
        return None

    # --- parse PRELINK_INFO plist -----------------------------------------
    pi = _sections('__PRELINK_INFO')
    _, info_sz, info_off = pi.get('__info', (0, 0, 0))
    if not info_off:
        raise RuntimeError('__PRELINK_INFO.__info not found')

    raw = data[info_off:info_off + info_sz].rstrip(b'\x00')
    idx = raw.find(b'</plist>')
    if idx >= 0:
        raw = raw[:idx + len(b'</plist>')]
    if not raw.startswith(b'<?xml') and not raw.startswith(b'<plist'):
        raw = b'<plist version="1.0">' + raw + b'</plist>'
    root = ET.fromstring(raw)
    top_dict = root.find('dict')
    if top_dict is None:
        raise RuntimeError('Cannot parse PRELINK_INFO plist')

    module_index: int | None = None
    found_key = False
    for child in top_dict:
        if found_key and child.tag == 'array':
            for d in child:
                if d.tag != 'dict':
                    continue
                children = list(d)
                bid = ''
                midx = -1
                for i in range(0, len(children) - 1, 2):
                    if children[i].tag != 'key':
                        continue
                    k = children[i].text or ''
                    v = children[i + 1]
                    if k == 'CFBundleIdentifier' and v.tag == 'string':
                        bid = v.text or ''
                    elif k == 'ModuleIndex' and v.tag == 'integer':
                        t = (v.text or '0').strip()
                        midx = int(t, 16) if t.startswith('0x') else int(t)
                if bid == bundle_id and midx >= 0:
                    module_index = midx
                    break
            break
        if child.tag == 'key' and child.text == '_PrelinkInfoDictionary':
            found_key = True

    if module_index is None:
        raise RuntimeError(f'{bundle_id} not found in PRELINK_INFO')

    # --- resolve __kmod_start[module_index] → embedded Mach-O -------------
    _, ks_sz, ks_off = pi.get('__kmod_start', (0, 0, 0))
    if not ks_off or module_index * 8 >= ks_sz:
        raise RuntimeError('__kmod_start lookup failed')
    raw_ptr = struct.unpack_from('<Q', data, ks_off + module_index * 8)[0]
    kext_vmaddr = raw_ptr | TAG_PTR_MASK
    kext_foff = _vmaddr_to_fileoff(kext_vmaddr)
    if kext_foff is None:
        raise RuntimeError(f'Cannot resolve kext vmaddr 0x{kext_vmaddr:x}')

    # --- parse the embedded kext Mach-O header ----------------------------
    magic = struct.unpack_from('<I', data, kext_foff)[0]
    if magic != 0xFEEDFACF:
        raise RuntimeError(f'Expected Mach-O magic at 0x{kext_foff:x}, got 0x{magic:x}')
    ncmds = struct.unpack_from('<I', data, kext_foff + 16)[0]
    lc_off = kext_foff + 32  # past mach_header_64
    code_start = 0
    code_size = 0
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from('<II', data, lc_off)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[lc_off+8:lc_off+24].split(b'\x00')[0].decode('ascii')
            if segname == '__TEXT_EXEC':
                nsects = struct.unpack_from('<I', data, lc_off+64)[0]
                so = lc_off + 72
                for _ in range(nsects):
                    sn = data[so:so+16].split(b'\x00')[0].decode('ascii')
                    saddr, ssize = struct.unpack_from('<QQ', data, so+32)
                    if sn == '__text':
                        # saddr has PAC tag; resolve with TAG_PTR_MASK
                        code_start = saddr | TAG_PTR_MASK
                        code_size = ssize
                    so += 80
        lc_off += csz

    if not code_start or not code_size:
        raise RuntimeError('__TEXT_EXEC.__text not found in embedded kext Mach-O')

    return code_start, code_size


def extract_sandbox_kext_from_kernel(
    kernelcache: Path, out_dir: Path,
) -> tuple[Path, int, int]:
    """Extract sandbox kext from a kernelcache.

    Returns ``(macho_path, code_start, code_size)``:

    * For **MH_FILESET** kernelcaches (iOS 16+), ``macho_path`` is the
      extracted standalone kext and ``code_start == code_size == 0`` (meaning
      *disassemble the whole __TEXT_EXEC.__text section*).
    * For **non-FILESET** (merged) kernelcaches (iOS ≤15), ``macho_path``
      is the kernelcache itself and ``(code_start, code_size)`` delimit the
      sandbox kext's code within it.
    """
    try:
        run_cmd(
            [
                "ipsw",
                "kernel",
                "extract",
                "--output",
                str(out_dir),
                str(kernelcache),
                "com.apple.security.sandbox",
            ]
        )
        return pick_sandbox_kext(out_dir), 0, 0
    except CommandError as e:
        msg = str(e)
        if "kernelcache type is not MH_FILESET" not in msg:
            raise
    # Non-MH_FILESET fallback: use entire kernelcache + kext code range
    code_start, code_size = _find_kext_code_range_in_kernelcache(kernelcache)
    return kernelcache, code_start, code_size


def disassemble_text_section(
    macho: Path,
    code_start: int = 0,
    code_size: int = 0,
) -> list[str]:
    """Disassemble the kext's ``__TEXT_EXEC.__text``.

    When *code_start* and *code_size* are both 0 the entire section is
    disassembled (MH_FILESET / standalone kext path).  Otherwise only the
    specified range is disassembled via ``--vaddr`` + ``--count``
    (non-FILESET path where *macho* is the full kernelcache).
    """
    if code_start and code_size:
        inst_count = code_size // 4
        out = run_cmd([
            "ipsw", "--no-color", "macho", "disass", str(macho),
            "--vaddr", hex(code_start), "--count", str(inst_count),
        ])
    else:
        out = run_cmd([
            "ipsw", "--no-color", "macho", "disass", str(macho),
            "-x", "__TEXT_EXEC.__text",
        ])
    return out.splitlines()


def macho_read_data(macho: Path, addr: int, size: int) -> bytes:
    return subprocess.check_output(
        ["ipsw", "--no-color", "macho", "dump", str(macho), f"{addr:#x}", "--size", str(size), "--bytes"]
    )


def parse_disass_lines(lines: list[str]) -> tuple[int, bytes]:
    base = 0
    code = b""
    for l in lines:
        parts = l.split("  ", 2)
        if len(parts) < 3:
            continue  # skip label lines like "sub_..:" or "loc_..:"
        addr, op, _ = parts
        if base == 0:
            base = int(addr.replace(":", ""), 16)
        code += bytes.fromhex(op)
    if base == 0 or not code:
        raise ValueError("No code parsed from disassembly lines")
    return base, code


class AArch64Emu:
    def __init__(self, start: int, code: bytes):
        self.start = start
        self.code = code
        base = start & ~0x3FFFF
        self.uc = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        self.uc.mem_map(base, 0x40000)
        self.uc.mem_write(start, code)

    def run(self) -> None:
        self.uc.emu_start(self.start, self.start + len(self.code))


@dataclass
class SandboxExtractor:
    kext: Path
    version_major: int
    code_start: int = 0
    code_size: int = 0

    def __post_init__(self) -> None:
        self.dis = disassemble_text_section(self.kext, self.code_start, self.code_size)
        self.platform_base_addr: int | None = None

    @staticmethod
    def _nop_line(line: str) -> str:
        addr, _, dis = line.split("  ", 2)
        return f"{addr}  1f 20 03 d5   nop ; {dis.replace(' ', '_')}"

    def _find_profile_load_lines(self, profile_name: str) -> list[str]:
        found_name = False
        lines: list[str] = []
        new_label_marks = ("; loc_", " b\t", "cbz\t")
        skip_insts = ("pacia\t", "pacibsp", "b.ne\t", "ldaddal\t", "autda\t", "blraa\t")
        for l in self.dis:
            new_label = any(m in l for m in new_label_marks)
            if new_label and not found_name:
                lines = []
                continue
            if f'"{profile_name}"' in l:
                found_name = True
            elif any(m in l for m in skip_insts):
                l = self._nop_line(l)
            elif " bl\t" in l:
                if found_name:
                    break
                l = self._nop_line(l)
            lines.append(l)
        if not lines:
            raise RuntimeError(f"Could not find loader code for profile: {profile_name}")
        return lines

    def _find_platform_load_lines(self) -> list[str]:
        lines: list[str] = []
        found_builtin = False
        found_bl_after_builtin = False
        non_fileset = self.code_start != 0
        skip_insts = ("cbnz\t", "cbz\t", "pacia\t", "pacibsp", "autda\t", "retab")
        for l in self.dis:
            if found_bl_after_builtin:
                if non_fileset:
                    # Non-fileset: stop at the second bl (platform init call)
                    # and NOP conditional branches / PAC instructions
                    if " bl\t" in l:
                        break
                    if any(m in l for m in skip_insts):
                        l = self._nop_line(l)
                    lines.append(l)
                else:
                    lines.append(l)
                    if "stp" in l:
                        break
            if found_builtin and " bl\t" in l:
                found_bl_after_builtin = True
                continue
            if '"builtin collection"' in l:
                found_builtin = True
                continue
        if not lines:
            raise RuntimeError("Could not locate platform loader code")
        return lines

    def get_operations(self) -> list[str]:
        if self.code_start:
            return self._get_operations_from_binary()
        out = run_cmd(["strings", str(self.kext)])
        found_default = False
        ops: list[str] = []
        for line in out.splitlines():
            if line == "default":
                found_default = True
            if found_default:
                if '"' in line or " " in line or "%" in line or ":" in line:
                    break
                ops.append(line)
        if not ops:
            raise RuntimeError("Could not extract sandbox operations from strings")
        return ops

    def _get_operations_from_binary(self) -> list[str]:
        """Extract sandbox operations from a non-fileset kernelcache binary.

        In non-fileset kernelcaches the kext's strings are merged into the
        kernel's shared ``__cstring`` section.  ``"default"`` appears elsewhere
        in the binary (sysctl context) so we locate the contiguous block of
        operation names starting from ``"appleevent-send"`` and prepend
        ``"default"`` which is always operation index 0.
        """
        with open(self.kext, "rb") as f:
            blob = f.read()
        marker = b"appleevent-send\x00"
        idx = blob.find(marker)
        if idx < 0:
            raise RuntimeError("Could not find 'appleevent-send' in kernelcache")
        ops: list[str] = ["default"]
        pos = idx
        while pos < len(blob):
            end = blob.find(b"\x00", pos)
            if end < 0:
                break
            s = blob[pos:end].decode("ascii", errors="replace")
            if not s or any(c in s for c in '" %:{}()'):
                break
            if len(s) > 60:
                break
            ops.append(s)
            pos = end + 1
        if len(ops) < 10:
            raise RuntimeError(
                f"Too few operations extracted from kernelcache ({len(ops)})"
            )
        return ops

    def get_platform_collection(self) -> bytes:
        addr, code = parse_disass_lines(self._find_platform_load_lines())
        emu = AArch64Emu(addr, code)

        if self.code_start:
            # Non-fileset: platform init args are in registers (x1=data, w2=size)
            def hook_unmapped(uc, _access, target_addr, _size, _value, _user_data):
                uc.mem_map(target_addr & ~0x3FFF, 0x4000)
                return True

            emu.uc.hook_add(unicorn.UC_HOOK_MEM_READ_UNMAPPED, hook_unmapped)
            emu.uc.hook_add(unicorn.UC_HOOK_MEM_WRITE_UNMAPPED, hook_unmapped)
            emu.run()
            ref = emu.uc.reg_read(unicorn.arm64_const.UC_ARM64_REG_X1)
            size = emu.uc.reg_read(unicorn.arm64_const.UC_ARM64_REG_X2)
            if not ref or not size:
                raise RuntimeError("Could not capture platform collection ref/size from registers")
            return macho_read_data(self.kext, ref, size)
        else:
            # MH_FILESET: platform data is written to unmapped memory via stp
            def hook_unmapped_write(uc, _access, target_addr, _size, _value, _user_data):
                self.platform_base_addr = target_addr
                uc.mem_map(target_addr & ~0x3FFF, 0x4000)
                return True

            emu.uc.hook_add(unicorn.UC_HOOK_MEM_WRITE_UNMAPPED, hook_unmapped_write)
            emu.run()
            if self.platform_base_addr is None:
                raise RuntimeError("Platform profile base was not captured")

            header = emu.uc.mem_read(self.platform_base_addr, 0x10)
            ref = int.from_bytes(header[:8], byteorder="little")
            size = int.from_bytes(header[8:], byteorder="little")
            return macho_read_data(self.kext, ref, size)

    def get_named_collection(self, name: str) -> bytes:
        addr, code = parse_disass_lines(self._find_profile_load_lines(name))
        emu = AArch64Emu(addr, code)

        def hook_unmapped(uc, _access, target_addr, _size, _value, _user_data):
            uc.mem_map(target_addr & ~0x3FFF, 0x4000)
            return True

        emu.uc.hook_add(unicorn.UC_HOOK_MEM_READ_UNMAPPED, hook_unmapped)
        emu.uc.hook_add(unicorn.UC_HOOK_MEM_WRITE_UNMAPPED, hook_unmapped)
        emu.run()
        ref = emu.uc.reg_read(unicorn.arm64_const.UC_ARM64_REG_X2)
        size = emu.uc.reg_read(unicorn.arm64_const.UC_ARM64_REG_X3)
        if not ref or not size:
            raise RuntimeError(f"Could not capture ref/size for {name}")
        return macho_read_data(self.kext, ref, size)


def get_sb_ops_count(binary_profile: bytes) -> int:
    if len(binary_profile) < IOS18_HEADER.size:
        raise ValueError("Profile too small to parse iOS18+ header")
    unpacked = IOS18_HEADER.unpack(binary_profile[: IOS18_HEADER.size])
    return int(unpacked[2])


def process_firmware(
    firmware: Path,
    version: str,
    build: str,
    out_root: Path,
    work_root: Path,
) -> dict:
    target = out_root / f"{version}_{build}"
    target.mkdir(parents=True, exist_ok=True)

    fw_work = work_root / firmware.stem
    kernel_dir = fw_work / "kernel"
    sb_dir = fw_work / "sandbox"
    kernel_dir.mkdir(parents=True, exist_ok=True)
    sb_dir.mkdir(parents=True, exist_ok=True)

    run_cmd(["ipsw", "extract", "--kernel", "-o", str(kernel_dir), str(firmware)])
    kernelcache = pick_kernelcache(kernel_dir)
    sandbox_kext, code_start, code_size = extract_sandbox_kext_from_kernel(
        kernelcache, sb_dir
    )

    version_major = int(version.split(".")[0])
    extractor = SandboxExtractor(sandbox_kext, version_major, code_start, code_size)

    builtin = extractor.get_named_collection("builtin collection")
    platform = extractor.get_platform_collection()
    collection_name = "autobox collection" if version_major >= 18 else "protobox collection"
    extra = extractor.get_named_collection(collection_name)

    sb_ops_count = get_sb_ops_count(builtin)
    operations = extractor.get_operations()
    if len(operations) < sb_ops_count:
        raise RuntimeError(
            f"operations too short: got={len(operations)} expected_at_least={sb_ops_count}"
        )
    operations = operations[:sb_ops_count]

    (target / "operations.txt").write_text("\n".join(operations) + "\n")
    (target / "builtin_collection.bin").write_bytes(builtin)
    (target / "platform_collection.bin").write_bytes(platform)
    normalized = collection_name.replace(" ", "_")
    (target / f"{normalized}.bin").write_bytes(extra)

    metadata = {
        "source_firmware": str(firmware),
        "version": version,
        "build": build,
        "version_build": f"{version}_{build}",
        "kernelcache": str(kernelcache),
        "sandbox_kext": str(sandbox_kext),
        "operations_count": len(operations),
        "collection_files": [
            "builtin_collection.bin",
            "platform_collection.bin",
            f"{normalized}.bin",
        ],
    }
    (target / "metadata.json").write_text(json.dumps(metadata, indent=2, ensure_ascii=False) + "\n")
    (target / ".done").write_text("ok\n")
    return metadata


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Batch extract sandbox profile collections from IPSW/OTA firmwares."
    )
    parser.add_argument(
        "--firmwares-dir",
        default="/Volumes/HighPoint/Firmwares",
        help="Directory containing IPSW/OTA firmware files",
    )
    parser.add_argument(
        "--output-dir",
        default="profiles",
        help="Output base directory",
    )
    parser.add_argument(
        "--work-dir",
        default=".work/sandbox-extract",
        help="Working directory for temporary extraction artifacts",
    )
    parser.add_argument(
        "--max-files",
        type=int,
        default=0,
        help="Process at most N files (0 means all)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-process outputs even if <output>/<version>_<build>/.done exists",
    )
    parser.add_argument(
        "--decompile-readable",
        action="store_true",
        help="After extraction, run scripts/decompile_profiles.py for each successful target",
    )
    parser.add_argument(
        "--decompile-c-output",
        action="store_true",
        help="When --decompile-readable is set, also generate C output",
    )
    parser.add_argument(
        "--decompile-macho-output",
        action="store_true",
        help="When --decompile-readable is set, also generate Mach-O output (implies C output)",
    )
    parser.add_argument(
        "--decompile-retry",
        type=int,
        default=2,
        help="Retry count passed to decompile_profiles.py",
    )
    parser.add_argument(
        "--sandblaster-dir",
        default="third_party/sandblaster",
        help="Path to sandblaster repository (used by decompile step)",
    )
    parser.add_argument(
        "--python-bin",
        default=sys.executable,
        help="Python executable used for helper scripts",
    )
    args = parser.parse_args()

    firmware_root = Path(args.firmwares_dir)
    output_root = Path(args.output_dir).resolve()
    work_root = Path(args.work_dir).resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    work_root.mkdir(parents=True, exist_ok=True)

    ok = 0
    skipped = 0
    failed = 0
    seen_targets: set[str] = set()
    repo_root = Path(__file__).resolve().parents[1]
    decompile_script = repo_root / "scripts" / "decompile_profiles.py"

    files = list(firmware_candidates(firmware_root))
    if args.max_files > 0:
        files = files[: args.max_files]

    for fw in files:
        parsed = parse_version_build(fw.name)
        if not parsed:
            print(f"[SKIP] {fw.name} (cannot parse version/build)")
            skipped += 1
            continue

        version, build = parsed
        target_name = f"{version}_{build}"

        if fw.suffix.lower() == ".aea":
            print(f"[SKIP] {fw.name} (.aea is not directly supported by ipsw extract)")
            skipped += 1
            continue

        if target_name in seen_targets:
            print(f"[SKIP] {fw.name} (duplicate target {target_name} in this run)")
            skipped += 1
            continue
        seen_targets.add(target_name)

        done_file = output_root / target_name / ".done"
        if done_file.exists() and not args.force:
            print(f"[SKIP] {fw.name} ({target_name} already done)")
            skipped += 1
            continue

        print(f"[RUN ] {fw.name} -> {target_name}")
        try:
            meta = process_firmware(fw, version, build, output_root, work_root)
            print(
                f"[ OK ] {target_name} ops={meta['operations_count']} "
                f"files={','.join(meta['collection_files'])}"
            )
            if args.decompile_readable:
                cmd = [
                    args.python_bin,
                    str(decompile_script),
                    "--profiles-dir",
                    str(output_root),
                    "--sandblaster-dir",
                    args.sandblaster_dir,
                    "--python-bin",
                    args.python_bin,
                    "--min-major",
                    "0",
                    "--retry",
                    str(args.decompile_retry),
                    "--only-target",
                    target_name,
                ]
                if args.decompile_c_output or args.decompile_macho_output:
                    cmd.append("--c-output")
                if args.decompile_macho_output:
                    cmd.append("--macho-output")
                run_cmd(cmd, cwd=repo_root)
                print(f"[ OK ] {target_name} readable output generated")
            ok += 1
        except Exception as e:
            failed += 1
            err_dir = output_root / target_name
            err_dir.mkdir(parents=True, exist_ok=True)
            (err_dir / "error.log").write_text(str(e) + "\n")
            first_line = str(e).splitlines()[0]
            print(f"[FAIL] {fw.name} ({target_name}): {first_line}")

    print(f"\nDone. ok={ok} skipped={skipped} failed={failed}")
    return 0 if failed == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
