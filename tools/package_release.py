#!/usr/bin/env python3
"""Deterministic release archiver, binary auditor, and checksum generator for UVRIP.

Uses only the Python 3 standard library so it works identically across Linux,
macOS, and Windows release runners without third-party packages.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

SEMVER_RE = re.compile(r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$")
FORBIDDEN_WINDOWS_DLL_RE = re.compile(
    r"^(?:vcruntime|msvcp|concrt|msvcr(?!t\.dll$)).*\.dll$",
    re.IGNORECASE,
)
GLIBC_SYMBOL_RE = re.compile(r"\bGLIBC_(\d+(?:\.\d+)+)\b")

# 2024-01-01T00:00:00Z (>= 1980-01-01 required by ZIP timestamps)
DEFAULT_MTIME = 1704067200
MAX_BINARY_BYTES = 256 * 1024 * 1024
PE_MACHINE_AMD64 = 0x8664
ELF_MACHINE_X86_64 = 62
MACHO_MAGIC_64_LE = 0xFEEDFACF
MACHO_CPU_TYPE_X86_64 = 0x01000007
MACHO_CPU_TYPE_ARM64 = 0x0100000C


@dataclasses.dataclass(frozen=True)
class TargetSpec:
    target: str
    platform: str
    archive_format: str
    binary: str

    def archive_name(self, version: str) -> str:
        ext = "zip" if self.archive_format == "zip" else "tar.gz"
        return f"uvrip-v{version}-{self.platform}.{ext}"

    def folder_name(self, version: str) -> str:
        return f"uvrip-v{version}-{self.platform}"

    def entry_path(self, version: str) -> str:
        return f"{self.folder_name(version)}/{self.binary}"


TARGETS: dict[str, TargetSpec] = {
    "aarch64-apple-darwin": TargetSpec(
        target="aarch64-apple-darwin",
        platform="macos-arm64",
        archive_format="tar.gz",
        binary="uvrip",
    ),
    "x86_64-apple-darwin": TargetSpec(
        target="x86_64-apple-darwin",
        platform="macos-x86_64",
        archive_format="tar.gz",
        binary="uvrip",
    ),
    "x86_64-pc-windows-msvc": TargetSpec(
        target="x86_64-pc-windows-msvc",
        platform="windows-x86_64",
        archive_format="zip",
        binary="uvrip.exe",
    ),
    "x86_64-unknown-linux-gnu": TargetSpec(
        target="x86_64-unknown-linux-gnu",
        platform="linux-x86_64",
        archive_format="tar.gz",
        binary="uvrip",
    ),
}

PLATFORM_TO_TARGET: dict[str, str] = {
    spec.platform: target for target, spec in TARGETS.items()
}


def resolve_target(name: str) -> TargetSpec:
    if name in TARGETS:
        return TARGETS[name]
    if name in PLATFORM_TO_TARGET:
        return TARGETS[PLATFORM_TO_TARGET[name]]
    supported = ", ".join(sorted(TARGETS))
    raise ValueError(f"Unsupported target {name!r}. Expected one of: {supported}")


def validate_version(version: str) -> str:
    if not SEMVER_RE.match(version):
        raise ValueError(f"Invalid version {version!r}; expected canonical x.y.z")
    parts = [int(part) for part in version.split(".")]
    if any(part > 0xFFFFFFFF for part in parts):
        raise ValueError(f"Version component exceeds u32 range: {version!r}")
    return version


def parse_version_tuple(text: str) -> tuple[int, ...]:
    if not re.fullmatch(r"\d+(?:\.\d+)+", text):
        raise ValueError(f"Invalid version tuple {text!r}")
    return tuple(int(part) for part in text.split("."))


def resolve_mtime(explicit_mtime: int | None = None) -> int:
    if explicit_mtime is not None:
        mtime = explicit_mtime
    elif "SOURCE_DATE_EPOCH" in os.environ:
        mtime = int(os.environ["SOURCE_DATE_EPOCH"])
    else:
        mtime = DEFAULT_MTIME
    # ZIP format cannot represent timestamps before 1980-01-01T00:00:00Z.
    if mtime < 315532800:
        raise ValueError(f"Timestamp {mtime} is before 1980-01-01 (unsupported by ZIP)")
    return mtime


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_pe_imports(data: bytes) -> dict[str, object]:
    """Parse normal and delay-load PE import tables from executable bytes."""
    length = len(data)

    def require_bounds(offset: int, size: int, limit: int = length) -> None:
        if offset < 0 or size < 0 or offset + size > limit:
            raise ValueError("Invalid PE executable: truncated or out-of-bounds data")

    def u16(offset: int) -> int:
        require_bounds(offset, 2)
        return struct.unpack_from("<H", data, offset)[0]

    def u32(offset: int) -> int:
        require_bounds(offset, 4)
        return struct.unpack_from("<I", data, offset)[0]

    def u64(offset: int) -> int:
        require_bounds(offset, 8)
        return struct.unpack_from("<Q", data, offset)[0]

    require_bounds(0, 64)
    if u16(0) != 0x5A4D:
        raise ValueError("Invalid PE executable: missing DOS signature")
    pe = u32(0x3C)
    if pe < 64:
        raise ValueError("Invalid PE executable: PE header overlaps DOS header")
    require_bounds(pe, 24)
    if u32(pe) != 0x00004550:
        raise ValueError("Invalid PE executable: missing PE signature")

    machine = u16(pe + 4)
    section_count = u16(pe + 6)
    optional = pe + 24
    optional_size = u16(pe + 20)
    require_bounds(optional, optional_size)
    if optional_size < 2:
        raise ValueError("Invalid PE executable: missing optional header")

    magic = u16(optional)
    if magic == 0x20B:
        pe_plus = True
        directory_offset = 112
    elif magic == 0x10B:
        pe_plus = False
        directory_offset = 96
    else:
        raise ValueError("Invalid PE executable: unsupported optional header")

    if optional_size < directory_offset:
        raise ValueError("Invalid PE executable: truncated optional header")
    directory_count = u32(optional + directory_offset - 4)
    if directory_count > (optional_size - directory_offset) // 8:
        raise ValueError("Invalid PE executable: data directories exceed optional header")

    header_size = u32(optional + 60)
    section_offset = optional + optional_size
    require_bounds(section_offset, section_count * 40)
    if section_count == 0 or header_size < section_offset + section_count * 40 or header_size > length:
        raise ValueError("Invalid PE executable: invalid header or section count")

    image_base = u64(optional + 24) if pe_plus else u32(optional + 28)
    sections: list[tuple[int, int, int, int]] = []
    for index in range(section_count):
        at = section_offset + index * 40
        virtual_size = u32(at + 8)
        rva = u32(at + 12)
        raw_size = u32(at + 16)
        raw = u32(at + 20)
        require_bounds(raw, raw_size)
        size = max(virtual_size, raw_size)
        if rva + size > 0x100000000 or (size and rva < header_size) or (raw_size and raw < header_size):
            raise ValueError("Invalid PE executable: invalid section bounds")
        for existing_rva, _, _, existing_size in sections:
            if size and existing_size and rva < existing_rva + existing_size and existing_rva < rva + size:
                raise ValueError("Invalid PE executable: overlapping section RVAs")
        sections.append((rva, raw, raw_size, size))

    def map_rva(rva: int, size: int) -> tuple[int, int]:
        if rva == 0 or rva + size > 0x100000000:
            raise ValueError("Invalid PE executable: invalid RVA")
        if rva < header_size:
            require_bounds(rva, size, header_size)
            return rva, header_size
        for sec_rva, sec_raw, sec_raw_size, sec_size in sections:
            if sec_rva <= rva < sec_rva + sec_size:
                rel = rva - sec_rva
                if rel + size > sec_raw_size:
                    raise ValueError("Invalid PE executable: RVA has no file-backed section")
                return sec_raw + rel, sec_raw + sec_raw_size
        raise ValueError("Invalid PE executable: RVA not mapped to any section")

    def read_dll_name(rva: int) -> str:
        offset, end = map_rva(rva, 1)
        cursor = offset
        while cursor < end and data[cursor] != 0:
            byte = data[cursor]
            if byte < 0x21 or byte > 0x7E or byte in (47, 92):
                raise ValueError("Invalid PE executable: invalid DLL name")
            cursor += 1
        if cursor == offset or cursor == end:
            raise ValueError("Invalid PE executable: empty or unterminated DLL name")
        return data[offset:cursor].decode("ascii")

    def read_import_table(dir_index: int, entry_width: int, delayed: bool) -> list[str]:
        if directory_count <= dir_index:
            return []
        entry = optional + directory_offset + dir_index * 8
        rva = u32(entry)
        size = u32(entry + 4)
        if rva == 0 and size == 0:
            return []
        if rva == 0 or size < entry_width:
            raise ValueError("Invalid PE executable: invalid import directory")
        offset, _ = map_rva(rva, size)
        imports: list[str] = []
        cursor = offset
        while cursor + entry_width <= offset + size:
            fields = [u32(cursor + i * 4) for i in range(entry_width // 4)]
            if all(val == 0 for val in fields):
                return imports
            name_rva = fields[1] if delayed else fields[3]
            if delayed:
                if fields[0] not in (0, 1):
                    raise ValueError("Invalid PE executable: unknown delay-import attributes")
                if fields[0] == 0:
                    converted = name_rva - image_base
                    if converted <= 0 or converted > 0xFFFFFFFF:
                        raise ValueError("Invalid PE executable: invalid delay-import name VA")
                    name_rva = converted
            imports.append(read_dll_name(name_rva))
            cursor += entry_width
        raise ValueError("Invalid PE executable: unterminated import directory")

    normal_imports = read_import_table(1, 20, delayed=False)
    delay_imports = read_import_table(13, 32, delayed=True)
    all_imports = sorted({name.lower() for name in (*normal_imports, *delay_imports)})
    return {
        "format": "PE32+" if pe_plus else "PE32",
        "machine": machine,
        "imports": all_imports,
        "normal_imports": normal_imports,
        "delay_imports": delay_imports,
    }


def audit_windows_pe(binary_path: Path, expected_machine: int = PE_MACHINE_AMD64) -> dict[str, object]:
    info = parse_pe_imports(binary_path.read_bytes())
    if info["machine"] != expected_machine:
        raise ValueError(
            f"Unexpected PE machine 0x{info['machine']:04x} for {binary_path}; "
            f"expected 0x{expected_machine:04x}"
        )
    forbidden = [name for name in info["imports"] if FORBIDDEN_WINDOWS_DLL_RE.match(name)]
    if forbidden:
        raise ValueError(
            f"Windows executable {binary_path} imports dynamic Visual C++ runtime DLLs: "
            f"{', '.join(forbidden)}. Build with +crt-static."
        )
    return info


def parse_objdump_glibc_versions(output: str) -> list[tuple[int, ...]]:
    versions = {parse_version_tuple(match.group(1)) for match in GLIBC_SYMBOL_RE.finditer(output)}
    return sorted(versions)


def _pad_version(version: tuple[int, ...], width: int) -> tuple[int, ...]:
    return version + (0,) * (width - len(version))


def check_glibc_versions(
    versions: list[tuple[int, ...]],
    max_glibc: tuple[int, ...] = (2, 35),
) -> tuple[int, ...] | None:
    if not versions:
        return None
    highest = max(versions, key=lambda v: _pad_version(v, max(len(v), len(max_glibc))))
    width = max(len(highest), len(max_glibc))
    if _pad_version(highest, width) > _pad_version(max_glibc, width):
        highest_str = ".".join(str(p) for p in highest)
        max_str = ".".join(str(p) for p in max_glibc)
        raise ValueError(
            f"Linux binary requires GLIBC_{highest_str}, exceeding allowed ceiling GLIBC_{max_str}"
        )
    return highest


def audit_linux_elf(binary_path: Path, max_glibc: tuple[int, ...] = (2, 35)) -> dict[str, object]:
    header = binary_path.read_bytes()[:64]
    if len(header) < 20 or header[:4] != b"\x7fELF":
        raise ValueError(f"Not a valid ELF binary: {binary_path}")
    if header[4] != 2 or header[5] != 1:
        raise ValueError(f"Expected 64-bit little-endian ELF binary: {binary_path}")
    e_machine = struct.unpack_from("<H", header, 18)[0]
    if e_machine != ELF_MACHINE_X86_64:
        raise ValueError(
            f"Unexpected ELF e_machine {e_machine} for {binary_path}; expected {ELF_MACHINE_X86_64}"
        )

    objdump = shutil.which("objdump")
    if objdump is None:
        raise RuntimeError("objdump is required to verify Linux glibc symbol versions")
    output = subprocess.check_output([objdump, "-T", str(binary_path)], text=True)
    versions = parse_objdump_glibc_versions(output)
    highest = check_glibc_versions(versions, max_glibc=max_glibc)
    return {
        "format": "ELF64",
        "machine": e_machine,
        "max_glibc_found": ".".join(str(p) for p in highest) if highest else None,
    }


def parse_lipo_archs(output: str) -> list[str]:
    return [token for token in output.strip().split() if token]


def parse_otool_libraries(output: str) -> list[str]:
    libraries: list[str] = []
    lines = output.splitlines()
    for line in lines[1:]:
        stripped = line.strip()
        if not stripped:
            continue
        path = stripped.split(" (", 1)[0].strip()
        if path:
            libraries.append(path)
    return libraries


def check_macos_libraries(libraries: list[str]) -> list[str]:
    disallowed = [
        lib
        for lib in libraries
        if not (lib.startswith("/usr/lib/") or lib.startswith("/System/Library/Frameworks/"))
    ]
    if disallowed:
        raise ValueError(
            f"macOS binary links non-system libraries: {', '.join(disallowed)}"
        )
    return libraries


def audit_macos_macho(binary_path: Path, target: str) -> dict[str, object]:
    header = binary_path.read_bytes()[:16]
    if len(header) < 8:
        raise ValueError(f"Truncated Mach-O binary: {binary_path}")
    magic, cpu_type = struct.unpack_from("<II", header, 0)
    if magic != MACHO_MAGIC_64_LE:
        raise ValueError(
            f"Expected single-arch 64-bit Mach-O binary (0x{MACHO_MAGIC_64_LE:08x}), "
            f"got 0x{magic:08x} for {binary_path}"
        )
    expected_cpu = (
        MACHO_CPU_TYPE_ARM64 if target == "aarch64-apple-darwin" else MACHO_CPU_TYPE_X86_64
    )
    expected_arch = "arm64" if target == "aarch64-apple-darwin" else "x86_64"
    if cpu_type != expected_cpu:
        raise ValueError(
            f"Mach-O CPU type 0x{cpu_type:08x} does not match {target} (expected 0x{expected_cpu:08x})"
        )

    result: dict[str, object] = {"format": "Mach-O 64", "arch": expected_arch}
    if sys.platform == "darwin":
        lipo_out = subprocess.check_output(["lipo", "-archs", str(binary_path)], text=True)
        archs = parse_lipo_archs(lipo_out)
        if archs != [expected_arch]:
            raise ValueError(
                f"lipo reported architectures {archs} for {binary_path}; expected [{expected_arch}]"
            )
        subprocess.check_call(
            ["codesign", "--verify", "--strict", str(binary_path)],
            stdout=subprocess.DEVNULL,
        )
        otool_out = subprocess.check_output(["otool", "-L", str(binary_path)], text=True)
        libs = check_macos_libraries(parse_otool_libraries(otool_out))
        result["codesigned"] = True
        result["libraries"] = libs
    return result


def audit_binary(
    binary_path: Path,
    spec: TargetSpec,
    max_glibc: tuple[int, ...] = (2, 35),
) -> dict[str, object]:
    if not binary_path.is_file() or binary_path.is_symlink():
        raise ValueError(f"Expected regular binary file: {binary_path}")
    size = binary_path.stat().st_size
    if size <= 0 or size > MAX_BINARY_BYTES:
        raise ValueError(
            f"Binary size {size} out of allowed bounds (1..{MAX_BINARY_BYTES}): {binary_path}"
        )
    if spec.target == "x86_64-pc-windows-msvc":
        return audit_windows_pe(binary_path)
    if spec.target == "x86_64-unknown-linux-gnu":
        return audit_linux_elf(binary_path, max_glibc=max_glibc)
    return audit_macos_macho(binary_path, spec.target)


def quickstart_text(version: str, spec: TargetSpec) -> str:
    if spec.target == "x86_64-pc-windows-msvc":
        commands = (
            "  .\\uvrip.exe drives\n"
            "  .\\uvrip.exe scan --device E:\n"
            "  .\\uvrip.exe rip --device E: --title 0 --output .\\rips\n"
            "  .\\uvrip.exe scan --device mock:// --mock-titles 2\n"
            "  .\\uvrip.exe --help\n"
        )
        extra = ""
    elif spec.target == "x86_64-unknown-linux-gnu":
        commands = (
            "  ./uvrip drives\n"
            "  ./uvrip scan --device /dev/sr0\n"
            "  ./uvrip rip --device /dev/sr0 --title 0 --output ./rips\n"
            "  ./uvrip scan --device mock:// --mock-titles 2\n"
            "  ./uvrip --help\n"
        )
        extra = ""
    else:
        commands = (
            "  ./uvrip drives\n"
            "  ./uvrip scan --device /dev/disk4\n"
            "  ./uvrip rip --device /dev/disk4 --title 0 --output ./rips\n"
            "  ./uvrip scan --device mock:// --mock-titles 2\n"
            "  ./uvrip --help\n"
        )
        extra = (
            "\nIf macOS Gatekeeper blocks a browser-downloaded archive, clear quarantine first:\n"
            "  xattr -dr com.apple.quarantine ./uvrip\n"
        )

    return (
        f"UVRIP v{version} ({spec.platform})\n"
        "MIT-licensed Blu-ray to Matroska CLI.\n\n"
        "Quick start:\n"
        f"{commands}"
        f"{extra}\n"
        "Documentation and source: https://github.com/redharp/uvrip\n"
        "License: MIT (see LICENSE and THIRD_PARTY_NOTICES.md)\n"
    )


def _atomic_write_bytes(target_path: Path, payload: bytes) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=target_path.parent, prefix=".tmp-uvrip-")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def package_release(
    *,
    target: str,
    version: str,
    binary_path: Path,
    out_dir: Path,
    repo_root: Path,
    mtime: int | None = None,
    max_glibc: tuple[int, ...] = (2, 35),
    skip_audit: bool = False,
) -> dict[str, object]:
    spec = resolve_target(target)
    validate_version(version)
    resolved_mtime = resolve_mtime(mtime)

    if not binary_path.is_file() or binary_path.is_symlink():
        raise ValueError(f"Binary does not exist or is not a regular file: {binary_path}")
    binary_bytes = binary_path.read_bytes()
    if len(binary_bytes) == 0 or len(binary_bytes) > MAX_BINARY_BYTES:
        raise ValueError(f"Binary size {len(binary_bytes)} out of bounds")

    audit_result: dict[str, object] | None = None
    if not skip_audit:
        audit_result = audit_binary(binary_path, spec, max_glibc=max_glibc)

    license_path = repo_root / "LICENSE"
    notices_path = repo_root / "THIRD_PARTY_NOTICES.md"
    if not license_path.is_file() or not notices_path.is_file():
        raise FileNotFoundError(
            f"Expected LICENSE and THIRD_PARTY_NOTICES.md under {repo_root}"
        )

    folder = spec.folder_name(version)
    members: list[tuple[str, bytes, int]] = sorted(
        [
            (f"{folder}/LICENSE", license_path.read_bytes(), 0o644),
            (
                f"{folder}/QUICKSTART.txt",
                quickstart_text(version, spec).encode("utf-8"),
                0o644,
            ),
            (f"{folder}/THIRD_PARTY_NOTICES.md", notices_path.read_bytes(), 0o644),
            (f"{folder}/{spec.binary}", binary_bytes, 0o755),
        ],
        key=lambda item: item[0],
    )

    buffer = io.BytesIO()
    if spec.archive_format == "zip":
        dt = datetime.datetime.fromtimestamp(resolved_mtime, tz=datetime.timezone.utc)
        zip_date_time = (dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)
        with zipfile.ZipFile(
            buffer, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
        ) as archive:
            for member_name, payload, mode in members:
                info = zipfile.ZipInfo(filename=member_name, date_time=zip_date_time)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3  # Unix attributes
                info.external_attr = (0o100000 | mode) << 16
                archive.writestr(info, payload)
    else:
        with gzip.GzipFile(
            filename="", mode="wb", fileobj=buffer, compresslevel=9, mtime=0
        ) as gz_stream:
            with tarfile.open(
                fileobj=gz_stream, mode="w", format=tarfile.USTAR_FORMAT
            ) as tar:
                for member_name, payload, mode in members:
                    tar_info = tarfile.TarInfo(name=member_name)
                    tar_info.size = len(payload)
                    tar_info.mode = mode
                    tar_info.mtime = resolved_mtime
                    tar_info.uid = 0
                    tar_info.gid = 0
                    tar_info.uname = ""
                    tar_info.gname = ""
                    tar_info.type = tarfile.REGTYPE
                    tar.addfile(tar_info, io.BytesIO(payload))

    archive_bytes = buffer.getvalue()
    archive_name = spec.archive_name(version)
    out_path = out_dir / archive_name
    _atomic_write_bytes(out_path, archive_bytes)

    return {
        "target": spec.target,
        "platform": spec.platform,
        "archive": archive_name,
        "archive_path": str(out_path),
        "format": spec.archive_format,
        "archive_sha256": hashlib.sha256(archive_bytes).hexdigest(),
        "archive_size": len(archive_bytes),
        "entry": spec.entry_path(version),
        "sha256": hashlib.sha256(binary_bytes).hexdigest(),
        "binary_size": len(binary_bytes),
        "audit": audit_result,
    }


def generate_checksums(
    dist_dir: Path,
    version: str,
    *,
    allow_partial: bool = False,
) -> dict[str, str]:
    validate_version(version)
    expected_names = sorted(spec.archive_name(version) for spec in TARGETS.values())
    checksums: dict[str, str] = {}
    missing: list[str] = []
    for name in expected_names:
        archive_path = dist_dir / name
        if not archive_path.is_file():
            missing.append(name)
            continue
        checksums[name] = sha256_file(archive_path)

    if missing and not allow_partial:
        raise FileNotFoundError(
            f"Missing release archives in {dist_dir}: {', '.join(missing)}"
        )
    if not checksums:
        raise FileNotFoundError(f"No release archives found for v{version} in {dist_dir}")

    lines = [f"{checksums[name]}  {name}\n" for name in sorted(checksums)]
    _atomic_write_bytes(dist_dir / "SHA256SUMS", "".join(lines).encode("utf-8"))
    return checksums


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Package, audit, and checksum UVRIP release archives."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    pkg = sub.add_parser("package", help="Audit and deterministically package one platform binary")
    pkg.add_argument("--target", required=True, help="Rust target triple or platform slug")
    pkg.add_argument("--version", required=True, help="Canonical x.y.z version (without v prefix)")
    pkg.add_argument("--binary", required=True, type=Path, help="Path to built uvrip[.exe] binary")
    pkg.add_argument("--out-dir", required=True, type=Path, help="Output directory for archive")
    pkg.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root containing LICENSE and THIRD_PARTY_NOTICES.md",
    )
    pkg.add_argument("--max-glibc", default="2.35", help="Maximum allowed Linux GLIBC version")
    pkg.add_argument(
        "--skip-audit",
        action="store_true",
        help="Skip platform binary audit (for synthetic test fixtures only)",
    )

    aud = sub.add_parser("audit", help="Audit a built platform binary without packaging")
    aud.add_argument("--target", required=True, help="Rust target triple or platform slug")
    aud.add_argument("--binary", required=True, type=Path, help="Path to built uvrip[.exe] binary")
    aud.add_argument("--max-glibc", default="2.35", help="Maximum allowed Linux GLIBC version")

    sums = sub.add_parser("checksums", help="Generate canonical SHA256SUMS for release archives")
    sums.add_argument("--dist-dir", required=True, type=Path, help="Directory containing archives")
    sums.add_argument("--version", required=True, help="Canonical x.y.z version (without v prefix)")
    sums.add_argument(
        "--allow-partial",
        action="store_true",
        help="Allow fewer than all 4 release archives to be present",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "package":
            result = package_release(
                target=args.target,
                version=args.version,
                binary_path=args.binary,
                out_dir=args.out_dir,
                repo_root=args.repo_root,
                max_glibc=parse_version_tuple(args.max_glibc),
                skip_audit=args.skip_audit,
            )
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "audit":
            spec = resolve_target(args.target)
            result = audit_binary(
                args.binary,
                spec,
                max_glibc=parse_version_tuple(args.max_glibc),
            )
            print(json.dumps(result, indent=2))
            return 0
        if args.command == "checksums":
            checksums = generate_checksums(
                args.dist_dir,
                args.version,
                allow_partial=args.allow_partial,
            )
            print(json.dumps(checksums, indent=2))
            return 0
    except Exception as exc:  # noqa: BLE001
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
