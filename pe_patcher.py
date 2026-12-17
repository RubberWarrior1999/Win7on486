"""
PE32 binary patching utilities for Windows 7 SP1 x86 (ntoskrnl.exe, winload.exe, halacpi.dll, acpi.sys).
Uses Python 3.11+ standard library only (no external pefile dependency required).
"""

from __future__ import annotations
import struct
from pathlib import Path
from x86_emu_486 import build_ud_emulator


def _align(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def compute_pe_checksum(data: bytearray | bytes) -> int:
    """Standard Windows ImageHlp / PE OptionalHeader.CheckSum calculation."""
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    cksum_off = pe_off + 24 + 64
    total = 0
    n = len(data)
    # Process 16-bit words
    for i in range(0, n - (n & 1), 2):
        if i == cksum_off or i == cksum_off + 2:
            continue
        w = data[i] | (data[i + 1] << 8)
        total += w
        total = (total & 0xFFFF) + (total >> 16)
    if n & 1:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


def update_pe_checksum(data: bytearray) -> int:
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    cksum_off = pe_off + 24 + 64
    cs = compute_pe_checksum(data)
    struct.pack_into("<I", data, cksum_off, cs)
    return cs


def parse_pe_sections(data: bytes | bytearray):
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[pe_off:pe_off + 4] == b"PE\x00\x00"
    num_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    sec_align = struct.unpack_from("<I", data, pe_off + 24 + 32)[0]
    file_align = struct.unpack_from("<I", data, pe_off + 24 + 36)[0]
    sections = []
    for i in range(num_sec):
        off = sec_off + i * 40
        name = bytes(data[off:off + 8]).rstrip(b"\x00").decode("ascii", errors="replace")
        vsize, vaddr, rsize, roff, _, _, _, _, chars = struct.unpack_from("<IIIIIIHHI", data, off + 8)
        sections.append({
            "index": i,
            "hdr_off": off,
            "name": name,
            "vsize": vsize,
            "vaddr": vaddr,
            "rsize": rsize,
            "roff": roff,
            "chars": chars,
        })
    return pe_off, sec_off, sec_align, file_align, sections


def file_off_to_rva(sections: list[dict], file_off: int) -> int:
    for s in sections:
        if s["roff"] <= file_off < s["roff"] + s["rsize"]:
            return s["vaddr"] + (file_off - s["roff"])
    raise ValueError(f"File offset 0x{file_off:X} not in any section")


def rva_to_file_off(sections: list[dict], rva: int) -> int:
    for s in sections:
        span = max(s["vsize"], s["rsize"])
        if s["vaddr"] <= rva < s["vaddr"] + span:
            return s["roff"] + (rva - s["vaddr"])
    raise ValueError(f"RVA 0x{rva:X} not in any section")


def add_pe_section(data: bytearray, name: str, payload: bytes, chars: int = 0xE0000020) -> tuple[int, int]:
    """
    Append a new section to a PE32 file (stripping trailing Authenticode cert table if present).
    Returns (new_section_rva, new_section_file_off).
    """
    pe_off, sec_off, sec_align, file_align, sections = parse_pe_sections(data)
    num_sec = len(sections)

    # Strip Authenticode Security Directory (DataDirectory[4]) if present, since it sits at EOF
    dd_off = pe_off + 24 + 96
    sec_dir_off, sec_dir_sz = struct.unpack_from("<II", data, dd_off + 4 * 8)
    if sec_dir_off != 0 and sec_dir_sz != 0:
        if sec_dir_off + sec_dir_sz == len(data):
            del data[sec_dir_off:]
        struct.pack_into("<II", data, dd_off + 4 * 8, 0, 0)

    # Check space for new section header before first section raw data
    new_hdr_off = sec_off + num_sec * 40
    size_of_headers = struct.unpack_from("<I", data, pe_off + 24 + 60)[0]
    if new_hdr_off + 40 > size_of_headers:
        raise RuntimeError("No space in PE header for a new section header")

    last = max(sections, key=lambda s: s["vaddr"])
    new_vaddr = _align(last["vaddr"] + max(last["vsize"], last["rsize"]), sec_align)
    new_roff = _align(len(data), file_align)
    if len(data) < new_roff:
        data.extend(b"\x00" * (new_roff - len(data)))

    raw_size = _align(len(payload), file_align)
    virt_size = len(payload)
    data.extend(payload)
    if len(payload) < raw_size:
        data.extend(b"\x00" * (raw_size - len(payload)))

    # Write section header
    hdr = bytearray(40)
    hdr[0:8] = name.encode("ascii")[:8].ljust(8, b"\x00")
    struct.pack_into("<IIIIIIHHI", hdr, 8, virt_size, new_vaddr, raw_size, new_roff, 0, 0, 0, 0, chars)
    data[new_hdr_off:new_hdr_off + 40] = hdr

    # Update NumberOfSections and SizeOfImage
    struct.pack_into("<H", data, pe_off + 6, num_sec + 1)
    new_size_of_image = _align(new_vaddr + virt_size, sec_align)
    struct.pack_into("<I", data, pe_off + 24 + 56, new_size_of_image)
    return new_vaddr, new_roff


def find_pattern(data: bytes | bytearray, pattern: bytes, mask: bytes | None = None) -> list[int]:
    if mask is None:
        hits = []
        start = 0
        while True:
            idx = data.find(pattern, start)
            if idx == -1:
                break
            hits.append(idx)
            start = idx + 1
        return hits
    plen = len(pattern)
    hits = []
    first = pattern[0]
    start = 0
    end = len(data) - plen
    while start <= end:
        idx = data.find(first, start, end + 1)
        if idx == -1:
            break
        ok = True
        for j in range(1, plen):
            if mask[j] and data[idx + j] != pattern[j]:
                ok = False
                break
        if ok:
            hits.append(idx)
        start = idx + 1
    return hits


def patch_ntoskrnl_486(src_path: Path, dst_path: Path) -> dict:
    """
    Patch Windows 7 SP1 x86 ntoskrnl.exe (or ntkrnlpa.exe) for i486 processors:
      1. Bypass CMPXCHG8B & RDTSC BugCheck 0x5D (UNSUPPORTED_PROCESSOR) in KiInitializeKernel.
      2. Add .i486 section with #UD emulator (RDTSC, CMPXCHG8B, CPUID, RDMSR/WRMSR, CR4, CMOVcc, NOP).
      3. Hook KiTrap06 non-V86 branch to jump to .i486 emulator.
      4. Update PE header CheckSum.
    """
    data = bytearray(src_path.read_bytes())
    _, _, _, _, sections = parse_pe_sections(data)

    # 1. Bypass KiInitializeKernel CMPXCHG8B + RDTSC bugcheck
    # 84 C0 0F 89 xx xx xx xx A8 02 0F 84 xx xx xx xx
    pat_feat = bytes([0x84, 0xC0, 0x0F, 0x89, 0, 0, 0, 0, 0xA8, 0x02, 0x0F, 0x84, 0, 0, 0, 0])
    msk_feat = bytes([1,    1,    1,    1,    0, 0, 0, 0, 1,    1,    1,    1,    0, 0, 0, 0])
    hits = find_pattern(data, pat_feat, msk_feat)
    if len(hits) != 1:
        raise RuntimeError(f"Expected 1 KiInitializeKernel feature check, found {len(hits)}")
    feat_off = hits[0]
    # NOP both conditional jumps (6 bytes each)
    data[feat_off + 2:feat_off + 8] = b"\x90" * 6
    data[feat_off + 10:feat_off + 16] = b"\x90" * 6

    # 2. Locate KiTrap06 non-V86 jump:
    # F6 44 24 0A 02 0F 84 xx xx 00 00 60 B8 23 00 00 00
    pat_t6 = bytes([0xF6, 0x44, 0x24, 0x0A, 0x02, 0x0F, 0x84, 0, 0, 0x00, 0x00, 0x60, 0xB8, 0x23, 0x00, 0x00, 0x00])
    msk_t6 = bytes([1,    1,    1,    1,    1,    1,    1,    0, 0, 1,    1,    1,    1,    1,    1,    1,    1])
    hits_t6 = find_pattern(data, pat_t6, msk_t6)
    if len(hits_t6) != 1:
        raise RuntimeError(f"Expected 1 KiTrap06 entry, found {len(hits_t6)}")
    t6_off = hits_t6[0]
    je_off = t6_off + 5  # points to 0F 84 <rel32>
    je_rva = file_off_to_rva(sections, je_off)
    orig_rel = struct.unpack_from("<i", data, je_off + 2)[0]
    orig_target_rva = je_rva + 6 + orig_rel

    # Compute what the new .i486 section RVA will be
    pe_off, _, sec_align, _, sections = parse_pe_sections(data)
    last = max(sections, key=lambda s: s["vaddr"])
    sec_rva = _align(last["vaddr"] + max(last["vsize"], last["rsize"]), sec_align)

    emu_code = build_ud_emulator(orig_target_rva - sec_rva)
    actual_rva, actual_roff = add_pe_section(data, ".i486", emu_code, chars=0xE0000020)
    assert actual_rva == sec_rva

    # Patch KiTrap06 `je <rel32>` to jump to actual_rva
    new_rel = actual_rva - (je_rva + 6)
    struct.pack_into("<i", data, je_off + 2, new_rel)

    cs = update_pe_checksum(data)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_bytes(data)
    return {
        "feat_off": hex(feat_off),
        "kitrap06_je_rva": hex(je_rva),
        "orig_target_rva": hex(orig_target_rva),
        "i486_rva": hex(actual_rva),
        "emu_size": len(emu_code),
        "checksum": hex(cs),
    }


def patch_winload_force_pic_hal(data: bytearray) -> dict:
    """
    In winload!OslpDetermineKernelHal, force halacpi.dll (8259A PIC HAL)
    instead of halmacpi.dll (APIC HAL), since 486 processors have no Local APIC.
    Pattern:
      68 41 50 49 43  (push 'APIC')
      8D 45 FC        (lea eax, [ebp-4])
      50              (push eax)
      E8 ?? ?? ?? ??  (call BlUtlGetAcpiTable)
      85 C0           (test eax, eax)
      8B C7           (mov eax, edi)
      0F 8C ?? ?? ?? ?? (jl halacpi_branch)
    """
    pat = bytes([
        0x68, 0x41, 0x50, 0x49, 0x43,
        0x8D, 0x45, 0xFC,
        0x50,
        0xE8, 0, 0, 0, 0,
        0x85, 0xC0,
        0x8B, 0xC7,
        0x0F, 0x8C, 0, 0, 0, 0,
    ])
    msk = bytes([
        1, 1, 1, 1, 1,
        1, 1, 1,
        1,
        1, 0, 0, 0, 0,
        1, 1,
        1, 1,
        1, 1, 0, 0, 0, 0,
    ])
    hits = find_pattern(data, pat, msk)
    if len(hits) != 1:
        raise RuntimeError(f"Expected 1 OslpDetermineKernelHal APIC check, found {len(hits)}")
    jl_off = hits[0] + 18  # points to 0F 8C <rel32>
    orig_rel = struct.unpack_from("<i", data, jl_off + 2)[0]
    # Replace 6-byte `0F 8C rel32` with 5-byte `E9 (rel32+1)` + `90`
    data[jl_off] = 0xE9
    struct.pack_into("<i", data, jl_off + 1, orig_rel + 1)
    data[jl_off + 5] = 0x90
    return {"pic_hal_off": hex(jl_off)}


def patch_pe_rdtsc_for_486(data: bytearray) -> dict:
    """
    Replace all RDTSC (0F 31) instructions in executable sections of bootmgr.exe / winload.exe
    with NOP NOP (90 90), and ensure BlpTimeInitialize sets a non-zero frequency (1 MHz)
    so no division by BlpTimePerformanceFrequency == 0 can occur on real 486 CPUs (like 86Box iDX4).
    """
    _, _, _, _, sections = parse_pe_sections(data)
    rdtsc_count = 0
    for s in sections:
        if s["chars"] & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            start = s["roff"]
            end = start + s["rsize"]
            i = start
            while i < end - 1:
                if data[i] == 0x0F and data[i + 1] == 0x31:
                    data[i] = 0x90
                    data[i + 1] = 0x90
                    rdtsc_count += 1
                    i += 2
                else:
                    i += 1

    # In BlpTimeInitialize:
    #   2B C6 5E 1B D7 56 05 46 6B 00 00 68 8B D6 00 00
    # Change `05 46 6B 00 00` (add eax, 0x6B46) -> `B8 8B D6 00 00` (mov eax, 0xD68B)
    # and `1B D7` (sbb edx, edi) -> `31 D2` (xor edx, edx) so frequency = 1,000,000 Hz cleanly!
    pat_ti = bytes([0x2B, 0xC6, 0x5E, 0x1B, 0xD7, 0x56, 0x05, 0x46, 0x6B, 0x00, 0x00, 0x68, 0x8B, 0xD6, 0x00, 0x00])
    hits_ti = find_pattern(data, pat_ti)
    for off in hits_ti:
        data[off + 3:off + 5] = bytes([0x31, 0xD2])               # xor edx, edx
        data[off + 6:off + 11] = bytes([0xB8, 0x8B, 0xD6, 0x00, 0x00])  # mov eax, 0xD68B
    return {"rdtsc_nopped": rdtsc_count, "time_init_fixed": len(hits_ti)}


def patch_imgp_validate_image_hash(data: bytearray) -> dict:
    """
    Bypass bootmgr/winload ImgpValidateImageHash (0xc0000428 digital signature check)
    so our patched bootmgr.exe, winload.exe, ntoskrnl.exe, halacpi.dll, and acpi.sys load cleanly.
      - bootmgr.exe (_ImgpValidateImageHash@24, ret 0x18):
          8B FF 55 8B EC 83 E4 F8 81 EC 3C 01 00 00 53 8B 5D 08 56 57 8B F0 E8
      - winload.exe (_ImgpValidateImageHash@24 LTCG, ret 0x10):
          8B FF 55 8B EC 83 E4 F8 83 EC 24 53 56 57 8B F0 8B F9 E8
    """
    pat_bm = bytes([
        0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF8,
        0x81, 0xEC, 0x3C, 0x01, 0x00, 0x00, 0x53, 0x8B,
        0x5D, 0x08, 0x56, 0x57, 0x8B, 0xF0, 0xE8,
    ])
    hits_bm = find_pattern(data, pat_bm)
    if len(hits_bm) == 1:
        off = hits_bm[0]
        data[off:off + 5] = bytes([0x33, 0xC0, 0xC2, 0x18, 0x00])
        return {"sig_bypass_off": hex(off), "ret": "0x18"}

    pat_wl = bytes([
        0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF8,
        0x83, 0xEC, 0x24, 0x53, 0x56, 0x57, 0x8B, 0xF0,
        0x8B, 0xF9, 0xE8,
    ])
    hits_wl = find_pattern(data, pat_wl)
    if len(hits_wl) == 1:
        off = hits_wl[0]
        data[off:off + 5] = bytes([0x33, 0xC0, 0xC2, 0x10, 0x00])
        return {"sig_bypass_off": hex(off), "ret": "0x10"}

    raise RuntimeError(
        f"Expected 1 ImgpValidateImageHash, found bootmgr={len(hits_bm)}, winload={len(hits_wl)}"
    )


def patch_winsetup_ram_check(src_path: Path, dst_path: Path) -> dict:
    """
    Bypass the Windows 7 Setup minimum RAM check (512 MB / 376 MB threshold) in
    winsetup.dll!Callback_Engine_ValidateSystemRequirements:
      0F AC C8 14          shrd eax, ecx, 14h
      C1 E9 14             shr  ecx, 14h
      83 E0 FC             and  eax, 0FFFFFFFCh
      81 E1 FF 0F 00 00    and  ecx, 0FFFh
      89 85 D8 FE FF FF    mov  dword ptr [ebp-128h], eax
      89 8D DC FE FF FF    mov  dword ptr [ebp-124h], ecx
      77 07                ja   +7          ; -> EB 07 (always pass)
      3D 78 01 00 00       cmp  eax, 178h   ; 376 MB minimum
      72 54                jb   +54h        ; -> 90 90 (never fail)
    Relocation-safe (no absolute addresses touched).
    """
    data = bytearray(src_path.read_bytes())
    pat = bytes([
        0x0F, 0xAC, 0xC8, 0x14,
        0xC1, 0xE9, 0x14,
        0x83, 0xE0, 0xFC,
        0x81, 0xE1, 0xFF, 0x0F, 0x00, 0x00,
        0x89, 0x85, 0xD8, 0xFE, 0xFF, 0xFF,
        0x89, 0x8D, 0xDC, 0xFE, 0xFF, 0xFF,
        0x77, 0x07,
        0x3D, 0x78, 0x01, 0x00, 0x00,
        0x72, 0x54,
    ])
    hits = find_pattern(data, pat)
    if len(hits) != 1:
        raise RuntimeError(f"Expected 1 winsetup RAM check pattern, found {len(hits)}")
    off = hits[0]
    # ja +7 -> jmp +7, and jb fail -> nop nop
    data[off + 28] = 0xEB
    data[off + 35] = 0x90
    data[off + 36] = 0x90
    cs = update_pe_checksum(data)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_bytes(data)
    return {"ram_check_off": hex(off + 28), "checksum": hex(cs)}


if __name__ == "__main__":
    proj = Path(r"C:\Users\Bobby\.gemini\antigravity\scratch\win7-486-nonacpi-patcher")
    src = proj / r"work\bootwim_bins\2\Windows\System32\ntoskrnl.exe"
    dst = proj / r"work\patched\ntoskrnl.exe"
    info = patch_ntoskrnl_486(src, dst)
    print("Patched ntoskrnl.exe:", info)
