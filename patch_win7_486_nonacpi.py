"""
Windows 7 SP1 x86 -> i486 + Non-ACPI ISO Patcher (Windows, Python 3.11+)
========================================================================
Patches a Windows 7 SP1 x86 installation ISO so it boots on i486 processors
and non-ACPI (legacy BIOS) systems.

Patches applied to both sources\\boot.wim and sources\\install.wim:
  1. ntoskrnl.exe & ntkrnlpa.exe (486 CPU support):
       - Bypasses KiInitializeKernel CMPXCHG8B & RDTSC BugCheck 0x5D
         (UNSUPPORTED_PROCESSOR).
       - Adds a position-independent .i486 section hooked into KiTrap06 (#UD)
         that emulates RDTSC, CMPXCHG8B (with LOCK/FS/GS/SIB/disp), CPUID,
         RDMSR/WRMSR, MOV CR4, CMOVcc, and multi-byte NOP (0F 1F) for both
         kernel mode (Ring 0) and user mode (Ring 3).
  2. winload.exe (486 PIC HAL + Non-ACPI synthetic ACPI tables):
       - Forces halacpi.dll (8259A PIC HAL) instead of halmacpi.dll (APIC HAL)
         in OslpDetermineKernelHal because 486 CPUs have no Local APIC.
       - Hooks PcatpGetRsdp failure exit to allocate a persistent ACPI_RECLAIM
         physical page and populate minimal ACPI 1.0 tables (RSDP, RSDT, FADT,
         FACS, DSDT with PCI0/PNP0A03, PS/2 keyboard/mouse, PIC/PIT/RTC) ONLY
         when the real BIOS has no ACPI RSDP.
  3. halacpi.dll (Non-ACPI PM Timer fallback):
       - Hooks READ_PORT_ULONG so port 0 (HalpCurrentTimePort == 0 on non-ACPI
         systems) returns a monotonic 24-bit counter instead of reading port 0,
         preventing KeStallExecutionProcessor / HalpPmTimerTickCountStall hangs.
  4. drivers\\acpi.sys (Non-ACPI PM1 control fallback):
       - 1-byte relocation-safe patch in ACPIEnableInitializeACPI so acpi.sys
         treats ACPI mode as active when PM1a_CNT_BLK == 0 and SMI_CMD == 0.
  5. sources\\winsetup.dll (Setup minimum RAM bypass):
       - Bypasses the 512 MB (376 MB) minimum RAM check in
         Callback_Engine_ValidateSystemRequirements so Windows 7 Setup can
         install on low-RAM 486 systems (e.g. 256 MB).

Requirements:
  - Windows + Python 3.11+ (standard library only)
  - 7-Zip (7z.exe) installed for ISO extraction and WIM updates
"""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from iso_builder import build_bootable_iso
from nonacpi_patcher import (
    patch_acpi_sys_nonacpi,
    patch_halacpi_nonacpi,
    patch_winload_nonacpi,
)
from pe_patcher import (
    patch_imgp_validate_image_hash,
    patch_ntoskrnl_486,
    patch_pe_rdtsc_for_486,
    patch_winload_force_pic_hal,
    patch_winsetup_ram_check,
    update_pe_checksum,
)
from cpuid_patcher import patch_pe_cpuid_for_486


def find_7z(explicit: str | None = None) -> Path:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return p
        raise FileNotFoundError(f"7z.exe not found at: {p}")
    candidates = [
        shutil.which("7z"),
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
    ]
    for c in candidates:
        if c and Path(c).is_file():
            return Path(c)
    raise FileNotFoundError("7-Zip (7z.exe) not found. Install 7-Zip or pass --7z <path>.")


def read_wim_header_info(wim_path: Path) -> tuple[int, int]:
    """Return (image_count, boot_index) from a Microsoft WIM header."""
    with wim_path.open("rb") as f:
        hdr = f.read(0x80)
    if hdr[:8] != b"MSWIM\x00\x00\x00":
        raise ValueError(f"Not a valid WIM file: {wim_path}")
    image_count = struct.unpack_from("<I", hdr, 0x2C)[0]
    boot_index = struct.unpack_from("<I", hdr, 0x78)[0]
    return image_count, boot_index


def run_7z(sevenz: Path, args: list[str], cwd: Path | None = None, allow_warn: bool = False):
    cmd = [str(sevenz)] + args
    res = subprocess.run(cmd, cwd=str(cwd) if cwd else None, capture_output=True, text=True)
    # 7z exit code 1 = warning (e.g. skipped hardlink during extract); 2+ = fatal error
    if res.returncode != 0 and not (allow_warn and res.returncode == 1):
        print(res.stdout)
        print(res.stderr)
        raise RuntimeError(f"7z failed (code {res.returncode}): {' '.join(cmd)}")
    return res


def patch_bootmgr_486(bootmgr_path: Path):
    """
    Patch Windows 7 bootmgr for real i486 CPUs (without RDTSC/CPUID):
      1. Decompress the embedded LZNT1 BMCI bootmgr.exe image via ntdll!RtlDecompressBuffer.
      2. Guard the reviewed CPUID sites, then replace RDTSC (0F 31) with NOP NOP and fix BlpTimeInitialize
         so BlpTimePerformanceFrequency is non-zero (1 MHz).
      3. Recompute bootmgr.exe PE CheckSum.
      4. Recompress via ntdll!RtlCompressBuffer(LZNT1) and update the BMCI header compressed size.
    """
    import ctypes

    raw = bytearray(bootmgr_path.read_bytes())
    bmci_off = raw.find(b"BMCI")
    if bmci_off == -1:
        raise RuntimeError("BMCI header not found in bootmgr")
    comp_sz, uncomp_sz, data_rel = struct.unpack_from("<III", raw, bmci_off + 4)
    comp_off = bmci_off + data_rel
    comp_data = bytes(raw[comp_off:])

    ntdll = ctypes.windll.ntdll
    out_buf = (ctypes.c_ubyte * (uncomp_sz + 0x10000))()
    final_sz = ctypes.c_ulong(0)
    st = ntdll.RtlDecompressBuffer(2, out_buf, len(out_buf), comp_data, len(comp_data), ctypes.byref(final_sz))
    if st != 0:
        raise RuntimeError(f"RtlDecompressBuffer failed on bootmgr: {st:#x}")

    bm_exe = bytearray(out_buf[:final_sz.value])
    info_cpuid = patch_pe_cpuid_for_486(bm_exe)
    info = patch_pe_rdtsc_for_486(bm_exe)
    info_sig = patch_imgp_validate_image_hash(bm_exe)
    cs = update_pe_checksum(bm_exe)

    # Recompress with LZNT1 (format 2)
    ws_buf_sz = ctypes.c_ulong(0)
    ws_frag_sz = ctypes.c_ulong(0)
    st = ntdll.RtlGetCompressionWorkSpaceSize(2, ctypes.byref(ws_buf_sz), ctypes.byref(ws_frag_sz))
    if st != 0:
        raise RuntimeError(f"RtlGetCompressionWorkSpaceSize failed: {st:#x}")
    workspace = (ctypes.c_ubyte * ws_buf_sz.value)()
    recomp_buf = (ctypes.c_ubyte * (len(bm_exe) + 0x10000))()
    recomp_sz = ctypes.c_ulong(0)
    st = ntdll.RtlCompressBuffer(
        2,
        bytes(bm_exe),
        len(bm_exe),
        recomp_buf,
        len(recomp_buf),
        4096,
        ctypes.byref(recomp_sz),
        workspace,
    )
    if st != 0:
        raise RuntimeError(f"RtlCompressBuffer failed: {st:#x}")

    new_comp = bytes(recomp_buf[:recomp_sz.value])
    # Update BMCI header: comp_sz at bmci_off+4, uncomp_sz at bmci_off+8
    new_bm = bytearray(raw[:comp_off]) + bytearray(new_comp)
    struct.pack_into("<I", new_bm, bmci_off + 4, len(new_comp))
    struct.pack_into("<I", new_bm, bmci_off + 8, len(bm_exe))

    # Update the outer MZ/PE wrapper checksum inside bootmgr (checked by
    # winsetup!BfspValidateMappedBootManagerChecksum during Callback_UpdateBootFiles)
    outer_cs = None
    for off in range(0, min(len(new_bm) - 0x40, 0x10040)):
        if new_bm[off:off + 2] == b"MZ":
            e_lfanew = struct.unpack_from("<I", new_bm, off + 0x3C)[0]
            if (
                off + e_lfanew + 0xF8 < len(new_bm)
                and new_bm[off + e_lfanew:off + e_lfanew + 4] == b"PE\x00\x00"
                and struct.unpack_from("<H", new_bm, off + e_lfanew + 4)[0] == 0x014C
            ):
                sub = bytearray(new_bm[off:])
                outer_cs = update_pe_checksum(sub)
                new_bm[off + e_lfanew + 0x58:off + e_lfanew + 0x5C] = sub[e_lfanew + 0x58:e_lfanew + 0x5C]
                break

    bootmgr_path.write_bytes(new_bm)
    print(
        f"  + bootmgr patched (BMCI LZNT1): {info_cpuid}, {info}, {info_sig}, "
        f"inner_cs={hex(cs)}, outer_cs={hex(outer_cs) if outer_cs is not None else None}, "
        f"size={len(raw)}->{len(new_bm)}"
    )


def patch_etfsboot_legacy_2k(etfs_path: Path):
    """
    Convert 4096-byte (8-sector) Windows 7 etfsboot.com to a 2048-byte (4-sector = 1 CD sector)
    boot image compatible with legacy 1994-1996 486 Award Modular BIOS v4.50G/v4.51PG
    (e.g. Shuttle HOT-433A, Soyo 4SAW2).
    All code/data in Windows 7 etfsboot.com fits within 0x000..0x7F9; 0x800..0xFFD is zero,
    and 0xFFE..0xFFF is just the 0xAA55 signature checked at offset 0x5B (`BB FE 0F 8B 07 3D 55 AA`).
    """
    data = bytearray(etfs_path.read_bytes())
    if len(data) != 4096:
        return
    if any(b != 0 for b in data[0x800:0xFFE]):
        raise RuntimeError("Unexpected non-zero data in upper 2KB of etfsboot.com")
    pat = bytes([0xBB, 0xFE, 0x0F, 0x8B, 0x07, 0x3D, 0x55, 0xAA])
    idx = data.find(pat)
    if idx == -1:
        raise RuntimeError("Could not find 0x0FFE signature check in etfsboot.com")
    # Patch `mov bx, 0x0FFE` -> `mov bx, 0x07FE`
    data[idx + 2] = 0x07
    # Truncate to 2048 bytes and place 0x55 0xAA at 0x7FE..0x7FF
    out = bytearray(data[:2048])
    out[0x7FE] = 0x55
    out[0x7FF] = 0xAA
    etfs_path.write_bytes(out)
    print(f"  + etfsboot.com converted to 2048-byte (4-sector) Award BIOS compatible boot image (check@{hex(idx)})")


def patch_wim(wim_path: Path, sevenz: Path, scratch_dir: Path, label: str):
    """Extract, patch, and update all target binaries across every image in a WIM."""
    image_count, orig_boot_idx = read_wim_header_info(wim_path)
    print(f"\n[{label}] {wim_path.name}: {image_count} image(s), BootIndex={orig_boot_idx}")

    ref_idx = orig_boot_idx if orig_boot_idx >= 1 else 1
    ext_dir = scratch_dir / f"{label}_ext"
    upd_dir = scratch_dir / f"{label}_upd"
    for d in (ext_dir, upd_dir):
        if d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)

    # Extract reference binaries from ref_idx
    rel_targets = [
        f"{ref_idx}\\Windows\\System32\\ntoskrnl.exe",
        f"{ref_idx}\\Windows\\System32\\ntkrnlpa.exe",
        f"{ref_idx}\\Windows\\System32\\winload.exe",
        f"{ref_idx}\\Windows\\System32\\halacpi.dll",
        f"{ref_idx}\\Windows\\System32\\drivers\\acpi.sys",
        f"{ref_idx}\\Windows\\Boot\\PCAT\\bootmgr",
        f"{ref_idx}\\sources\\winsetup.dll",
    ]
    run_7z(sevenz, ["x", "-y", str(wim_path), f"-o{ext_dir}"] + rel_targets, allow_warn=True)

    src_sys32 = ext_dir / str(ref_idx) / "Windows" / "System32"
    patched_cache = scratch_dir / f"{label}_patched"
    if patched_cache.exists():
        shutil.rmtree(patched_cache)
    patched_cache.mkdir(parents=True)

    # 1. Patch ntoskrnl.exe (and ntkrnlpa.exe if present)
    nt_out = patched_cache / "ntoskrnl.exe"
    info_nt = patch_ntoskrnl_486(src_sys32 / "ntoskrnl.exe", nt_out)
    print(f"  + ntoskrnl.exe patched: {info_nt}")

    ntpa_out = None
    if (src_sys32 / "ntkrnlpa.exe").is_file():
        ntpa_out = patched_cache / "ntkrnlpa.exe"
        info_ntpa = patch_ntoskrnl_486(src_sys32 / "ntkrnlpa.exe", ntpa_out)
        print(f"  + ntkrnlpa.exe patched: {info_ntpa}")

    # 2. Patch winload.exe (486 RDTSC + sig bypass + force PIC HAL + non-ACPI synthetic tables)
    wl_data = bytearray((src_sys32 / "winload.exe").read_bytes())
    info_cpuid = patch_pe_cpuid_for_486(wl_data)
    info_rdtsc = patch_pe_rdtsc_for_486(wl_data)
    info_wlsig = patch_imgp_validate_image_hash(wl_data)
    info_pic = patch_winload_force_pic_hal(wl_data)
    info_noacpi = patch_winload_nonacpi(wl_data)
    wl_cs = update_pe_checksum(wl_data)
    wl_out = patched_cache / "winload.exe"
    wl_out.write_bytes(wl_data)
    print(f"  + winload.exe patched: {info_cpuid}, {info_rdtsc}, {info_wlsig}, {info_pic}, {info_noacpi}, checksum={hex(wl_cs)}")

    # 3. Patch halacpi.dll (non-ACPI PM Timer fallback)
    hal_out = patched_cache / "halacpi.dll"
    info_hal = patch_halacpi_nonacpi(src_sys32 / "halacpi.dll", hal_out)
    print(f"  + halacpi.dll patched: {info_hal}")

    # 4. Patch drivers\acpi.sys (non-ACPI PM1 control fallback)
    acpi_out = patched_cache / "acpi.sys"
    info_acpi = patch_acpi_sys_nonacpi(src_sys32 / "drivers" / "acpi.sys", acpi_out)
    print(f"  + acpi.sys patched:    {info_acpi}")

    # Also find DriverStore\FileRepository\acpi.inf_*\acpi.sys so windeploy PnP doesn't overwrite it!
    acpi_ds_rels: list[str] = []
    res_ds = run_7z(
        sevenz,
        ["l", "-slt", str(wim_path), f"{ref_idx}\\Windows\\System32\\DriverStore\\FileRepository\\acpi.inf_*\\acpi.sys"],
        allow_warn=True,
    )
    prefix = f"{ref_idx}\\"
    for line in res_ds.stdout.splitlines():
        if line.startswith("Path = ") and line.lower().endswith("\\acpi.sys"):
            p = line[7:]
            if p.startswith(prefix):
                acpi_ds_rels.append(p[len(prefix):])

    # 5. Patch Windows\Boot\PCAT\bootmgr if present (install.wim)
    pcat_bm_src = ext_dir / str(ref_idx) / "Windows" / "Boot" / "PCAT" / "bootmgr"
    pcat_bm_out = None
    if pcat_bm_src.is_file():
        pcat_bm_out = patched_cache / "bootmgr"
        shutil.copy2(pcat_bm_src, pcat_bm_out)
        patch_bootmgr_486(pcat_bm_out)

    # 6. Patch sources\winsetup.dll if present (boot.wim Setup image)
    winsetup_src = ext_dir / str(ref_idx) / "sources" / "winsetup.dll"
    winsetup_out = None
    if winsetup_src.is_file():
        winsetup_out = patched_cache / "winsetup.dll"
        info_ws = patch_winsetup_ram_check(winsetup_src, winsetup_out)
        print(f"  + winsetup.dll patched (RAM bypass): {info_ws}")

    # Stage patched binaries into every image index 1..image_count
    for idx in range(1, image_count + 1):
        base = upd_dir / str(idx) / "Windows" / "System32"
        (base / "Boot").mkdir(parents=True, exist_ok=True)
        (base / "drivers").mkdir(parents=True, exist_ok=True)
        shutil.copy2(nt_out, base / "ntoskrnl.exe")
        if ntpa_out is not None:
            shutil.copy2(ntpa_out, base / "ntkrnlpa.exe")
        shutil.copy2(wl_out, base / "winload.exe")
        shutil.copy2(wl_out, base / "Boot" / "winload.exe")
        shutil.copy2(hal_out, base / "halacpi.dll")
        shutil.copy2(acpi_out, base / "drivers" / "acpi.sys")
        for rel in acpi_ds_rels:
            ds_dst = upd_dir / str(idx) / rel
            ds_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(acpi_out, ds_dst)
        if pcat_bm_out is not None:
            pcat_dst = upd_dir / str(idx) / "Windows" / "Boot" / "PCAT" / "bootmgr"
            pcat_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(pcat_bm_out, pcat_dst)
        if winsetup_out is not None and idx == ref_idx:
            ws_dst = upd_dir / str(idx) / "sources" / "winsetup.dll"
            ws_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(winsetup_out, ws_dst)

    print(f"  * Updating {wim_path.name} ({image_count} image(s)) via 7-Zip...")
    run_7z(sevenz, ["u", str(wim_path), "."], cwd=upd_dir)

    # Restore original dwBootIndex if 7-Zip cleared it
    with wim_path.open("r+b") as f:
        f.seek(0x78)
        cur_idx = struct.unpack("<I", f.read(4))[0]
        if cur_idx != orig_boot_idx:
            print(f"  * Restoring WIM BootIndex: {cur_idx} -> {orig_boot_idx}")
            f.seek(0x78)
            f.write(struct.pack("<I", orig_boot_idx))


def slim_boot_wim(boot_wim: Path, sevenz: Path):
    """
    Remove files from sources\\boot.wim that are not needed for Windows 7 Setup
    so the WinPE RAMDisk uses ~42+ MiB less RAM on low-memory 486 systems:
      - Image 1 (base WinPE; only BootIndex=2 Windows Setup is booted)
      - WinRE recovery tools (sources\\recovery), DISM/servicing/CBS, WMI (wbem)
      - winsxs\\Backup & CBS hardlink mirrors (x86_microsoft-windows-*), keeping
        runtime SxS assemblies (Manifests, ManifestCache, common-controls, gdiplus)
      - PAE kernel (ntkrnlpa.exe, unused on 486), bootres.dll animation, Boot\\EFI/PXE/DVD/Fonts
      - Enterprise RAID/SCSI/SAS/FC/iSCSI/1394/Hyper-V/modern NIC drivers
    """
    orig_sz = boot_wim.stat().st_size
    _, orig_boot_idx = read_wim_header_info(boot_wim)
    ref = str(orig_boot_idx if orig_boot_idx >= 1 else 2)

    delete_patterns = [
        "1",
        f"{ref}\\sources\\recovery",
        f"{ref}\\Windows\\winsxs\\Backup",
        f"{ref}\\Windows\\winsxs\\x86_microsoft-windows-*",
        f"{ref}\\Windows\\winsxs\\x86_acpi.inf_*",
        f"{ref}\\Windows\\winsxs\\x86_dual_*",
        f"{ref}\\Windows\\winsxs\\x86_net*",
        f"{ref}\\Windows\\winsxs\\x86_ql*",
        f"{ref}\\Windows\\winsxs\\x86_adp*",
        f"{ref}\\Windows\\winsxs\\x86_elx*",
        f"{ref}\\Windows\\winsxs\\x86_mega*",
        f"{ref}\\Windows\\winsxs\\x86_lsi*",
        f"{ref}\\Windows\\winsxs\\x86_iastor*",
        f"{ref}\\Windows\\winsxs\\x86_nvraid*",
        f"{ref}\\Windows\\winsxs\\x86_sisraid*",
        f"{ref}\\Windows\\winsxs\\x86_vsmraid*",
        f"{ref}\\Windows\\winsxs\\x86_evbd*",
        f"{ref}\\Windows\\winsxs\\x86_bxvb*",
        f"{ref}\\Windows\\winsxs\\x86_amdsbs*",
        f"{ref}\\Windows\\winsxs\\x86_arc*",
        f"{ref}\\Windows\\winsxs\\x86_nfrd*",
        f"{ref}\\Windows\\winsxs\\x86_1394*",
        f"{ref}\\Windows\\winsxs\\x86_wvmbus*",
        f"{ref}\\Windows\\System32\\AdvancedInstallers",
        f"{ref}\\Windows\\System32\\wbem",
        f"{ref}\\Windows\\System32\\dbgeng.dll",
        f"{ref}\\Windows\\System32\\dbghelp.dll",
        f"{ref}\\Windows\\System32\\bootres.dll",
        f"{ref}\\Windows\\System32\\ntkrnlpa.exe",
        f"{ref}\\Windows\\System32\\config\\COMPONENTS",
        f"{ref}\\Windows\\System32\\catroot",
        f"{ref}\\Windows\\System32\\catroot2",
        f"{ref}\\Windows\\Boot\\DVD",
        f"{ref}\\Windows\\Boot\\EFI",
        f"{ref}\\Windows\\Boot\\PXE",
        f"{ref}\\Windows\\Boot\\Fonts",
        f"{ref}\\Windows\\Boot\\PCAT",
        f"{ref}\\Windows\\System32\\netshell.dll",
        f"{ref}\\Windows\\System32\\pnidui.dll",
        # Keep System32\drivers\*.sys intact because WinPE's SYSTEM hive marks them Start=0 (boot-start);
        # only prune unused enterprise/NIC packages from DriverStore\FileRepository.
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\ql*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\evbd*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\bxvb*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\adp*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\elx*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\iastor*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\mega*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\amdsbs*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\iscsi*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\1394*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\vmbus*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\lsi*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\nvraid*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\sisraid*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\vsmraid*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\arc*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\nfrd*",
        f"{ref}\\Windows\\System32\\DriverStore\\FileRepository\\net*",
    ]
    print("  * Slimming boot.wim (removing WinRE, WMI, servicing, unused drivers, Image 1)...")
    run_7z(sevenz, ["d", str(boot_wim)] + delete_patterns, allow_warn=True)

    # Ensure BootIndex is preserved
    with boot_wim.open("r+b") as f:
        f.seek(0x78)
        cur_idx = struct.unpack("<I", f.read(4))[0]
        if cur_idx != orig_boot_idx:
            f.seek(0x78)
            f.write(struct.pack("<I", orig_boot_idx))

    new_sz = boot_wim.stat().st_size
    print(
        f"  + boot.wim slimmed: {orig_sz / (1024 * 1024):.2f} MiB -> "
        f"{new_sz / (1024 * 1024):.2f} MiB "
        f"(saved {(orig_sz - new_sz) / (1024 * 1024):.2f} MiB)"
    )


def main() -> int:
    if sys.platform != "win32":
        print("Error: This script is Windows-only.", file=sys.stderr)
        return 1
    if sys.version_info < (3, 11):
        print(f"Error: Python 3.11+ required (found {sys.version.split()[0]}).", file=sys.stderr)
        return 1

    ap = argparse.ArgumentParser(
        description="Patch a Windows 7 SP1 x86 ISO to boot on i486 CPUs and non-ACPI systems."
    )
    ap.add_argument("input_iso", type=Path, help="Path to source Windows 7 SP1 x86 ISO")
    ap.add_argument("output_iso", type=Path, help="Path for patched bootable output ISO")
    ap.add_argument("--7z", dest="sevenz", default=None, help="Optional path to 7z.exe")
    ap.add_argument(
        "--boot-only",
        action="store_true",
        help="Only extract and patch boot files + sources\\boot.wim (fast WinPE/Setup test ISO)",
    )
    ap.add_argument(
        "--no-slim-boot-wim",
        action="store_true",
        help="Keep all original files in sources\\boot.wim (uses ~42 MiB more RAM in WinPE)",
    )
    ap.add_argument("--work-dir", type=Path, default=None, help="Optional working directory")
    ap.add_argument("--keep-work", action="store_true", help="Do not delete temporary working files")
    args = ap.parse_args()

    if not args.input_iso.is_file():
        print(f"Error: Input ISO not found: {args.input_iso}", file=sys.stderr)
        return 1

    sevenz = find_7z(args.sevenz)
    print(f"Using 7-Zip:   {sevenz}")
    print(f"Input ISO:     {args.input_iso}")
    print(f"Output ISO:    {args.output_iso}")
    print(f"Mode:          {'boot-only (WinPE/Setup)' if args.boot_only else 'full ISO (boot.wim + install.wim)'}")

    owns_work = args.work_dir is None
    work_dir = Path(tempfile.mkdtemp(prefix="win7_486_noacpi_")) if owns_work else args.work_dir
    iso_dir = work_dir / "iso_root"
    scratch_dir = work_dir / "scratch"
    iso_dir.mkdir(parents=True, exist_ok=True)
    scratch_dir.mkdir(parents=True, exist_ok=True)

    try:
        print("\n[1/4] Extracting source ISO...")
        if args.boot_only:
            run_7z(
                sevenz,
                [
                    "x", "-y", str(args.input_iso), f"-o{iso_dir}",
                    "bootmgr", r"boot\bcd", r"boot\etfsboot.com", r"boot\boot.sdi", r"sources\boot.wim",
                ],
            )
        else:
            run_7z(sevenz, ["x", "-y", str(args.input_iso), f"-o{iso_dir}"])

        boot_wim = iso_dir / "sources" / "boot.wim"
        if not boot_wim.is_file():
            raise FileNotFoundError(f"Missing {boot_wim} in source ISO")

        print("\n[2/4] Patching sources\\boot.wim...")
        patch_wim(boot_wim, sevenz, scratch_dir, "boot_wim")
        if not args.no_slim_boot_wim:
            slim_boot_wim(boot_wim, sevenz)

        install_wim = iso_dir / "sources" / "install.wim"
        if not args.boot_only and install_wim.is_file():
            print("\n[3/4] Patching sources\\install.wim...")
            patch_wim(install_wim, sevenz, scratch_dir, "install_wim")
        else:
            print("\n[3/4] Skipping sources\\install.wim (--boot-only).")

        etfs = iso_dir / "boot" / "etfsboot.com"
        if etfs.is_file():
            patch_etfsboot_legacy_2k(etfs)

        bm = iso_dir / "bootmgr"
        if bm.is_file():
            patch_bootmgr_486(bm)

        iso_winsetup = iso_dir / "sources" / "winsetup.dll"
        if iso_winsetup.is_file():
            info_ws = patch_winsetup_ram_check(iso_winsetup, iso_winsetup)
            print(f"  + ISO sources\\winsetup.dll patched (RAM bypass): {info_ws}")

        print(f"\n[4/4] Building bootable ISO: {args.output_iso} ...")
        build_bootable_iso(
            iso_dir,
            args.output_iso,
            boot_rel_path=r"boot\etfsboot.com",
            volume_id="WIN7_486_NOACPI",
            load_sectors=4,
            load_segment=0x07C0,
        )
        size_mib = args.output_iso.stat().st_size / (1024 * 1024)
        print(f"\nSUCCESS! Created {args.output_iso} ({size_mib:.1f} MiB)")
        print("\nTest in QEMU (486 CPU, ACPI disabled):")
        print(
            f'  "C:\\Program Files\\qemu\\qemu-system-i386.exe" '
            f'-machine pc,acpi=off -cpu 486 -m 512 -cdrom "{args.output_iso}" -boot d'
        )
        return 0
    finally:
        if owns_work and not args.keep_work:
            shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())

