#!/usr/bin/env python3
"""Unit tests for tools/package_release.py."""

from __future__ import annotations

import hashlib
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import package_release as pr  # noqa: E402


def build_synthetic_pe32_plus(
    normal_dlls: list[str],
    delay_dlls: list[str] | None = None,
    *,
    machine: int = pr.PE_MACHINE_AMD64,
) -> bytes:
    """Build a minimal valid PE32+ executable with normal and optional delay-load imports."""
    delay_dlls = delay_dlls or []
    header_size = 0x200
    rdata_rva = 0x1000
    rdata_raw = header_size

    # Lay out .rdata: normal import descriptors, delay descriptors, then DLL strings.
    norm_table_size = (len(normal_dlls) + 1) * 20 if normal_dlls else 0
    delay_table_offset = norm_table_size
    delay_table_size = (len(delay_dlls) + 1) * 32 if delay_dlls else 0
    strings_offset = delay_table_offset + delay_table_size

    rdata = bytearray(strings_offset)
    norm_rvas: list[int] = []
    for name in normal_dlls:
        norm_rvas.append(rdata_rva + len(rdata))
        rdata.extend(name.encode("ascii") + b"\x00")
    delay_rvas: list[int] = []
    for name in delay_dlls:
        delay_rvas.append(rdata_rva + len(rdata))
        rdata.extend(name.encode("ascii") + b"\x00")

    for idx, name_rva in enumerate(norm_rvas):
        # IMAGE_IMPORT_DESCRIPTOR: 5 u32 fields, Name RVA is field 3 (offset 12).
        struct.pack_into("<5I", rdata, idx * 20, 0, 0, 0, name_rva, 0)

    for idx, name_rva in enumerate(delay_rvas):
        # ImgDelayDescr (dlattrRva = 1): 8 u32 fields, szName RVA is field 1 (offset 4).
        struct.pack_into("<8I", rdata, delay_table_offset + idx * 32, 1, name_rva, 0, 0, 0, 0, 0, 0)

    # Pad .rdata to 0x200 alignment.
    if len(rdata) < 0x200:
        rdata.extend(b"\x00" * (0x200 - len(rdata)))

    image = bytearray(header_size + len(rdata))
    # DOS header
    struct.pack_into("<H", image, 0, 0x5A4D)
    pe_offset = 0x80
    struct.pack_into("<I", image, 0x3C, pe_offset)

    # PE signature + COFF header (24 bytes)
    optional_size = 240  # 112 + 16 * 8 data directories
    struct.pack_into("<IHHIIIHH", image, pe_offset, 0x00004550, machine, 1, 0, 0, 0, optional_size, 0x22)

    # Optional header PE32+
    opt = pe_offset + 24
    struct.pack_into("<H", image, opt, 0x20B)
    struct.pack_into("<Q", image, opt + 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", image, opt + 60, header_size)  # SizeOfHeaders
    struct.pack_into("<I", image, opt + 108, 16)  # NumberOfRvaAndSizes

    dir_base = opt + 112
    if norm_table_size:
        struct.pack_into("<II", image, dir_base + 1 * 8, rdata_rva, norm_table_size)
    if delay_table_size:
        struct.pack_into("<II", image, dir_base + 13 * 8, rdata_rva + delay_table_offset, delay_table_size)

    # Single section header (.rdata)
    sec = opt + optional_size
    image[sec : sec + 8] = b".rdata\x00\x00"
    struct.pack_into("<IIII", image, sec + 8, len(rdata), rdata_rva, len(rdata), rdata_raw)

    image[rdata_raw : rdata_raw + len(rdata)] = rdata
    return bytes(image)


def build_synthetic_macho(cpu_type: int, magic: int = pr.MACHO_MAGIC_64_LE) -> bytes:
    return struct.pack("<IIII", magic, cpu_type, 0, 2) + b"\x00" * 64


class PackageReleaseTests(unittest.TestCase):
    def test_windows_zip_layout_and_determinism(self) -> None:
        pe_bytes = build_synthetic_pe32_plus(["KERNEL32.dll", "msvcrt.dll"])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "uvrip.exe"
            binary.write_bytes(pe_bytes)
            out1 = root / "out1"
            out2 = root / "out2"

            res1 = pr.package_release(
                target="x86_64-pc-windows-msvc",
                version="0.2.1",
                binary_path=binary,
                out_dir=out1,
                repo_root=REPO_ROOT,
            )
            res2 = pr.package_release(
                target="windows-x86_64",
                version="0.2.1",
                binary_path=binary,
                out_dir=out2,
                repo_root=REPO_ROOT,
            )

            archive1 = Path(res1["archive_path"])
            archive2 = Path(res2["archive_path"])
            self.assertEqual(archive1.name, "uvrip-v0.2.1-windows-x86_64.zip")
            self.assertEqual(archive1.read_bytes(), archive2.read_bytes())
            self.assertEqual(res1["archive_sha256"], res2["archive_sha256"])
            self.assertEqual(res1["sha256"], hashlib.sha256(pe_bytes).hexdigest())

            with zipfile.ZipFile(archive1, "r") as zf:
                names = zf.namelist()
                self.assertEqual(
                    names,
                    [
                        "uvrip-v0.2.1-windows-x86_64/LICENSE",
                        "uvrip-v0.2.1-windows-x86_64/QUICKSTART.txt",
                        "uvrip-v0.2.1-windows-x86_64/THIRD_PARTY_NOTICES.md",
                        "uvrip-v0.2.1-windows-x86_64/uvrip.exe",
                    ],
                )
                self.assertEqual(zf.read("uvrip-v0.2.1-windows-x86_64/uvrip.exe"), pe_bytes)
                bin_info = zf.getinfo("uvrip-v0.2.1-windows-x86_64/uvrip.exe")
                self.assertEqual((bin_info.external_attr >> 16) & 0o777, 0o755)
                self.assertIn(".\\uvrip.exe", zf.read("uvrip-v0.2.1-windows-x86_64/QUICKSTART.txt").decode())

    def test_unix_tar_gz_layout_and_determinism(self) -> None:
        macho_bytes = build_synthetic_macho(pr.MACHO_CPU_TYPE_ARM64)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "uvrip"
            binary.write_bytes(macho_bytes)
            out1 = root / "out1"
            out2 = root / "out2"

            res1 = pr.package_release(
                target="aarch64-apple-darwin",
                version="0.2.1",
                binary_path=binary,
                out_dir=out1,
                repo_root=REPO_ROOT,
                skip_audit=True,
            )
            res2 = pr.package_release(
                target="macos-arm64",
                version="0.2.1",
                binary_path=binary,
                out_dir=out2,
                repo_root=REPO_ROOT,
                skip_audit=True,
            )

            archive1 = Path(res1["archive_path"])
            archive2 = Path(res2["archive_path"])
            self.assertEqual(archive1.name, "uvrip-v0.2.1-macos-arm64.tar.gz")
            self.assertEqual(archive1.read_bytes(), archive2.read_bytes())

            with tarfile.open(archive1, "r:gz") as tf:
                members = tf.getmembers()
                self.assertEqual(
                    [m.name for m in members],
                    [
                        "uvrip-v0.2.1-macos-arm64/LICENSE",
                        "uvrip-v0.2.1-macos-arm64/QUICKSTART.txt",
                        "uvrip-v0.2.1-macos-arm64/THIRD_PARTY_NOTICES.md",
                        "uvrip-v0.2.1-macos-arm64/uvrip",
                    ],
                )
                for member in members:
                    self.assertEqual(member.uid, 0)
                    self.assertEqual(member.gid, 0)
                    self.assertEqual(member.mtime, pr.DEFAULT_MTIME)
                    self.assertTrue(member.isreg())
                bin_member = tf.getmember("uvrip-v0.2.1-macos-arm64/uvrip")
                self.assertEqual(bin_member.mode, 0o755)
                extracted = tf.extractfile(bin_member)
                assert extracted is not None
                self.assertEqual(extracted.read(), macho_bytes)

    def test_pe_audit_rejects_dynamic_vc_runtime_dlls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean_path = root / "clean.exe"
            clean_path.write_bytes(build_synthetic_pe32_plus(["KERNEL32.dll", "bcrypt.dll", "msvcrt.dll"]))
            info = pr.audit_windows_pe(clean_path)
            self.assertEqual(info["imports"], ["bcrypt.dll", "kernel32.dll", "msvcrt.dll"])

            for bad_dll, delayed in [
                ("VCRUNTIME140.dll", False),
                ("VCRUNTIME140_1.dll", False),
                ("MSVCP140.dll", False),
                ("CONCRT140.dll", True),
                ("MSVCR120.dll", False),
            ]:
                bad_path = root / f"bad_{bad_dll}.exe"
                if delayed:
                    bad_path.write_bytes(build_synthetic_pe32_plus(["KERNEL32.dll"], [bad_dll]))
                else:
                    bad_path.write_bytes(build_synthetic_pe32_plus(["KERNEL32.dll", bad_dll]))
                with self.assertRaisesRegex(ValueError, "dynamic Visual C\\+\\+ runtime"):
                    pr.audit_windows_pe(bad_path)

    def test_pe_audit_rejects_wrong_machine_and_corrupt_header(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            x86_path = root / "x86.exe"
            x86_path.write_bytes(build_synthetic_pe32_plus(["KERNEL32.dll"], machine=0x014C))
            with self.assertRaisesRegex(ValueError, "Unexpected PE machine"):
                pr.audit_windows_pe(x86_path)

            corrupt = root / "corrupt.exe"
            corrupt.write_bytes(b"not a PE file at all")
            with self.assertRaisesRegex(ValueError, "Invalid PE executable"):
                pr.audit_windows_pe(corrupt)

    def test_glibc_version_parser_and_ceiling(self) -> None:
        sample = """
0000000000000000      DF *UND*  0000000000000000 (GLIBC_2.2.5) memcpy
0000000000000000      DF *UND*  0000000000000000 (GLIBC_2.9)   pthread_create
0000000000000000      DF *UND*  0000000000000000 (GLIBC_2.34)  pthread_mutex_lock
0000000000000000      DF *UND*  0000000000000000 (GLIBC_2.35)  _dl_find_object
"""
        versions = pr.parse_objdump_glibc_versions(sample)
        self.assertEqual(versions, [(2, 2, 5), (2, 9), (2, 34), (2, 35)])
        self.assertEqual(pr.check_glibc_versions(versions, max_glibc=(2, 35)), (2, 35))

        newer = sample + "0000000000000000 DF *UND* 0000000000000000 (GLIBC_2.38) __isoc23_strtol\n"
        with self.assertRaisesRegex(ValueError, "GLIBC_2\\.38.*exceeding.*GLIBC_2\\.35"):
            pr.check_glibc_versions(pr.parse_objdump_glibc_versions(newer), max_glibc=(2, 35))

    def test_macos_macho_header_and_otool_lipo_parsers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            arm_bin = root / "uvrip-arm64"
            arm_bin.write_bytes(build_synthetic_macho(pr.MACHO_CPU_TYPE_ARM64))
            x64_bin = root / "uvrip-x64"
            x64_bin.write_bytes(build_synthetic_macho(pr.MACHO_CPU_TYPE_X86_64))
            fat_bin = root / "uvrip-fat"
            fat_bin.write_bytes(build_synthetic_macho(pr.MACHO_CPU_TYPE_ARM64, magic=0xCAFEBABE))

            if sys.platform != "darwin":
                self.assertEqual(pr.audit_macos_macho(arm_bin, "aarch64-apple-darwin")["arch"], "arm64")
                self.assertEqual(pr.audit_macos_macho(x64_bin, "x86_64-apple-darwin")["arch"], "x86_64")
            with self.assertRaisesRegex(ValueError, "does not match"):
                pr.audit_macos_macho(x64_bin, "aarch64-apple-darwin")
            with self.assertRaisesRegex(ValueError, "single-arch 64-bit Mach-O"):
                pr.audit_macos_macho(fat_bin, "aarch64-apple-darwin")

        self.assertEqual(pr.parse_lipo_archs("arm64\n"), ["arm64"])
        self.assertEqual(pr.parse_lipo_archs("x86_64 arm64\n"), ["x86_64", "arm64"])

        otool_ok = (
            "target/release/uvrip:\n"
            "\t/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit (compatibility version 1.0.0)\n"
            "\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1345.100.2)\n"
        )
        libs = pr.parse_otool_libraries(otool_ok)
        self.assertEqual(len(pr.check_macos_libraries(libs)), 2)

        otool_bad = otool_ok + "\t/opt/homebrew/opt/zstd/lib/libzstd.1.dylib (compatibility version 1.0.0)\n"
        with self.assertRaisesRegex(ValueError, "non-system libraries"):
            pr.check_macos_libraries(pr.parse_otool_libraries(otool_bad))

    def test_checksums_requires_all_four_targets_and_writes_sorted_sums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dist = root / "dist"
            fake_bin = root / "bin"
            fake_bin.write_bytes(b"uvrip-binary-fixture")
            for target in sorted(pr.TARGETS):
                pr.package_release(
                    target=target,
                    version="0.2.1",
                    binary_path=fake_bin,
                    out_dir=dist,
                    repo_root=REPO_ROOT,
                    skip_audit=True,
                )
            sums = pr.generate_checksums(dist, "0.2.1")
            self.assertEqual(len(sums), 4)
            lines = (dist / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
            self.assertEqual(
                [line.split("  ", 1)[1] for line in lines],
                [
                    "uvrip-v0.2.1-linux-x86_64.tar.gz",
                    "uvrip-v0.2.1-macos-arm64.tar.gz",
                    "uvrip-v0.2.1-macos-x86_64.tar.gz",
                    "uvrip-v0.2.1-windows-x86_64.zip",
                ],
            )
            (dist / "uvrip-v0.2.1-windows-x86_64.zip").unlink()
            with self.assertRaisesRegex(FileNotFoundError, "Missing release archives"):
                pr.generate_checksums(dist, "0.2.1")


if __name__ == "__main__":
    unittest.main()
