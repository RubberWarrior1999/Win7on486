"""
Non-ACPI support patcher for Windows 7 SP1 x86:
  1. Builds a minimal, spec-compliant ACPI 1.0 table set (RSDP + RSDT + FADT + FACS + DSDT)
     with PCI0 (PNP0A03), PS/2 keyboard (PNP0303), PS/2 mouse (PNP0F13), PIC/PIT/RTC.
  2. Patches winload.exe (PcatpGetRsdp) to inject these synthetic ACPI tables ONLY when
     the real BIOS has no RSDP, allocating persistent ACPI_RECLAIM physical memory.
  3. Patches halacpi.dll (HalpGetPmTimerPerfCounterValue) to emulate a monotonic 24-bit
     PM timer counter when HalpCurrentTimePort == 0 (non-ACPI hardware).
  4. Patches acpi.sys (READ_PM1_CONTROL) to report SCI_EN=1 when PM1a_CNT_BLK == 0 and
     PM1b_CNT_BLK == 0, avoiding SMI_CMD / PM1 hardware polling on non-ACPI systems.
"""

from __future__ import annotations
import struct
from pathlib import Path
from pe_patcher import (
    add_pe_section,
    file_off_to_rva,
    find_pattern,
    parse_pe_sections,
    update_pe_checksum,
    _align,
)
from x86_emu_486 import Asm


# =============================================================================
# Minimal AML / ACPI 1.0 Table Builder
# =============================================================================

def _aml_pkg_len(payload_len: int) -> bytes:
    if payload_len + 1 < 64:
        return bytes([payload_len + 1])
    total = payload_len + 2
    if total < 4096:
        return bytes([0x40 | (total & 0x0F), (total >> 4) & 0xFF])
    total = payload_len + 3
    return bytes([0x80 | (total & 0x0F), (total >> 4) & 0xFF, (total >> 12) & 0xFF])


def _aml_eisaid(s: str) -> bytes:
    assert len(s) == 7
    c0 = ord(s[0]) - 0x40
    c1 = ord(s[1]) - 0x40
    c2 = ord(s[2]) - 0x40
    b0 = ((c0 & 0x1F) << 2) | ((c1 >> 3) & 0x03)
    b1 = ((c1 & 0x07) << 5) | (c2 & 0x1F)
    prod = int(s[3:7], 16)
    b2 = (prod >> 8) & 0xFF
    b3 = prod & 0xFF
    return b"\x0C" + bytes([b0, b1, b2, b3])


def _aml_name(name4: bytes, value: bytes) -> bytes:
    assert len(name4) == 4
    return b"\x08" + name4 + value


def _aml_string(s: str) -> bytes:
    return b"\x0D" + s.encode("ascii") + b"\x00"


def _aml_buffer(data: bytes) -> bytes:
    n = len(data)
    if n < 256:
        sz = bytes([0x0A, n])
    else:
        sz = b"\x0B" + struct.pack("<H", n)
    body = sz + data
    return b"\x11" + _aml_pkg_len(len(body)) + body


def _aml_device(name4: bytes, body: bytes) -> bytes:
    assert len(name4) == 4
    inner = name4 + body
    return b"\x5B\x82" + _aml_pkg_len(len(inner)) + inner


def _aml_scope(path: bytes, body: bytes) -> bytes:
    inner = path + body
    return b"\x10" + _aml_pkg_len(len(inner)) + inner


def _res_word_space(res_type: int, min_addr: int, max_addr: int, length: int, flags: int = 0x0C, tflags: int = 0x00) -> bytes:
    # Tag 0x88 (Word Address Space), len = 13
    return struct.pack("<BHBBBHHHHH", 0x88, 13, res_type, flags, tflags, 0, min_addr, max_addr, 0, length)


def _res_dword_space(res_type: int, min_addr: int, max_addr: int, length: int, flags: int = 0x0C, tflags: int = 0x01) -> bytes:
    # Tag 0x87 (DWord Address Space), len = 23
    return struct.pack("<BHBBBIIIII", 0x87, 23, res_type, flags, tflags, 0, min_addr, max_addr, 0, length)


def _res_io16(port: int, length: int = 1) -> bytes:
    return struct.pack("<BBHHBB", 0x47, 0x01, port, port, 1, length)


def _res_irq(irq: int) -> bytes:
    return struct.pack("<BH", 0x22, 1 << irq)


def _acpi_checksum(blob: bytearray | bytes) -> int:
    return (-sum(blob)) & 0xFF


def _make_sdt(sig: bytes, rev: int, body: bytes, oem_id: bytes = b"NOACPI", oem_tbl: bytes = b"SYNTH   ") -> bytearray:
    length = 36 + len(body)
    hdr = bytearray(36)
    hdr[0:4] = sig
    struct.pack_into("<I", hdr, 4, length)
    hdr[8] = rev
    hdr[10:16] = oem_id[:6].ljust(6, b" ")
    hdr[16:24] = oem_tbl[:8].ljust(8, b" ")
    struct.pack_into("<I", hdr, 24, 1)  # OEM rev
    hdr[28:32] = b"PY7 "
    struct.pack_into("<I", hdr, 32, 1)  # Creator rev
    tbl = hdr + bytearray(body)
    tbl[9] = _acpi_checksum(tbl)
    return tbl


def build_synthetic_dsdt() -> bytearray:
    # Legacy ISA Primary IDE Channel (0x1F0-0x1F7, 0x3F6, IRQ 14) -> binds to inbox atapi.sys!
    ide0_crs = _res_io16(0x1F0, 8) + _res_io16(0x3F6, 1) + _res_irq(14) + b"\x79\x00"
    ide0 = _aml_device(
        b"IDE0",
        _aml_name(b"_HID", _aml_eisaid("PNP0600")) +
        _aml_name(b"_UID", b"\x00") +
        _aml_name(b"_CID", _aml_string("Primary_IDE_Channel")) +
        _aml_name(b"_CRS", _aml_buffer(ide0_crs))
    )

    # Legacy ISA Secondary IDE Channel (0x170-0x177, 0x376, IRQ 15) -> binds to inbox atapi.sys!
    ide1_crs = _res_io16(0x170, 8) + _res_io16(0x376, 1) + _res_irq(15) + b"\x79\x00"
    ide1 = _aml_device(
        b"IDE1",
        _aml_name(b"_HID", _aml_eisaid("PNP0600")) +
        _aml_name(b"_UID", b"\x01") +
        _aml_name(b"_CID", _aml_string("Secondary_IDE_Channel")) +
        _aml_name(b"_CRS", _aml_buffer(ide1_crs))
    )

    # PS/2 Keyboard (PNP0303)
    kbd_crs = _res_io16(0x60, 1) + _res_io16(0x64, 1) + _res_irq(1) + b"\x79\x00"
    kbd0 = _aml_device(
        b"KBD0",
        _aml_name(b"_HID", _aml_eisaid("PNP0303")) +
        _aml_name(b"_CRS", _aml_buffer(kbd_crs))
    )

    # PS/2 Mouse (PNP0F13)
    mou_crs = _res_irq(12) + b"\x79\x00"
    mou0 = _aml_device(
        b"MOU0",
        _aml_name(b"_HID", _aml_eisaid("PNP0F13")) +
        _aml_name(b"_CRS", _aml_buffer(mou_crs))
    )

    # Legacy PIC, PIT, RTC
    pic0 = _aml_device(
        b"PIC0",
        _aml_name(b"_HID", _aml_eisaid("PNP0000")) +
        _aml_name(b"_CRS", _aml_buffer(_res_io16(0x20, 2) + _res_io16(0xA0, 2) + _res_irq(2) + b"\x79\x00"))
    )
    tmr0 = _aml_device(
        b"TMR0",
        _aml_name(b"_HID", _aml_eisaid("PNP0100")) +
        _aml_name(b"_CRS", _aml_buffer(_res_io16(0x40, 4) + _res_irq(0) + b"\x79\x00"))
    )
    rtc0 = _aml_device(
        b"RTC0",
        _aml_name(b"_HID", _aml_eisaid("PNP0B00")) +
        _aml_name(b"_CRS", _aml_buffer(_res_io16(0x70, 2) + _res_irq(8) + b"\x79\x00"))
    )

    # PCI0 (PNP0A03) hosting legacy ISA/onboard devices as children so I/O ports sub-allocate cleanly
    pci_crs = (
        _res_word_space(2, 0x0000, 0x00FF, 0x0100, flags=0x0C, tflags=0x00) +  # Bus 0..255
        _res_word_space(1, 0x0000, 0x0CF7, 0x0CF8, flags=0x0C, tflags=0x03) +  # IO 0..0CF7
        _res_word_space(1, 0x0D00, 0xFFFF, 0xF300, flags=0x0C, tflags=0x03) +  # IO 0D00..FFFF
        _res_dword_space(0, 0x000A0000, 0x000BFFFF, 0x00020000, flags=0x0C, tflags=0x01) +  # VGA Mem
        _res_dword_space(0, 0xC0000000, 0xFEBFFFFF, 0x3EC00000, flags=0x0C, tflags=0x01) +  # PCI Mem
        b"\x79\x00"  # EndTag
    )
    pci0 = _aml_device(
        b"PCI0",
        _aml_name(b"_HID", _aml_eisaid("PNP0A03")) +
        _aml_name(b"_ADR", b"\x00") +
        _aml_name(b"_BBN", b"\x00") +
        _aml_name(b"_CRS", _aml_buffer(pci_crs)) +
        ide0 + ide1 + kbd0 + mou0 + pic0 + tmr0 + rtc0
    )

    sb = _aml_scope(b"\\_SB_", pci0)
    return _make_sdt(b"DSDT", 1, sb)


def build_synthetic_acpi_template() -> bytes:
    """
    Build a 2KB template containing RSDP (0x000), RSDT (0x040), FADT (0x080), FACS (0x100), DSDT (0x180).
    Runtime stub adds `base_phys` to the 4 physical pointers and updates RSDP/RSDT/FADT checksums.
    """
    buf = bytearray(0x800)  # 2048 bytes (easily fits inside the allocated 4096-byte page)

    # 0x000: RSDP (20 bytes, ACPI 1.0)
    buf[0x000:0x008] = b"RSD PTR "
    buf[0x009:0x00F] = b"NOACPI"
    buf[0x00F] = 0  # Revision 0 (ACPI 1.0)
    struct.pack_into("<I", buf, 0x010, 0x040)  # RsdtAddress offset (base_phys added at runtime)

    # 0x040: RSDT (40 bytes = 36 + 4)
    rsdt = _make_sdt(b"RSDT", 1, struct.pack("<I", 0x080))  # FADT offset
    buf[0x040:0x040 + len(rsdt)] = rsdt

    # 0x080: FADT / FACP (116 bytes, ACPI 1.0 rev 1)
    fadt_body = bytearray(116 - 36)
    struct.pack_into("<I", fadt_body, 36 - 36, 0x100)  # FirmwareCtrl (FACS offset)
    struct.pack_into("<I", fadt_body, 40 - 36, 0x180)  # Dsdt offset
    fadt_body[44 - 36] = 0       # IntModel (0 = Dual PIC)
    struct.pack_into("<H", fadt_body, 46 - 36, 9)      # SciInt = IRQ 9
    struct.pack_into("<I", fadt_body, 48 - 36, 0)      # SmiCmd = 0 (already ACPI mode)
    fadt_body[52 - 36] = 0       # AcpiEnable
    fadt_body[53 - 36] = 0       # AcpiDisable
    # PM1a/b Evt/Cnt, PM_TMR all 0 (non-ACPI hardware)
    fadt_body[88 - 36] = 4       # Pm1EvtLen
    fadt_body[89 - 36] = 2       # Pm1CntLen
    fadt_body[91 - 36] = 4       # PmTmrLen
    struct.pack_into("<I", fadt_body, 112 - 36, 0x00000001)  # Flags: WBINVD=1
    fadt = _make_sdt(b"FACP", 1, bytes(fadt_body))
    buf[0x080:0x080 + len(fadt)] = fadt

    # 0x100: FACS (64 bytes)
    buf[0x100:0x104] = b"FACS"
    struct.pack_into("<I", buf, 0x104, 64)

    # 0x180: DSDT
    dsdt = build_synthetic_dsdt()
    assert 0x180 + len(dsdt) <= len(buf)
    buf[0x180:0x180 + len(dsdt)] = dsdt

    return bytes(buf)


# =============================================================================
# 1. Patch winload.exe for non-ACPI fallback (PcatpGetRsdp)
# =============================================================================

def patch_winload_nonacpi(data: bytearray) -> dict:
    """
    Hook winload!PcatpGetRsdp failure exit (when BIOS has no RSDP):
      Allocates 1 physical page (BlMemoryAcpiReclaim = 0xD000000A), maps it via
      BlMmMapPhysicalAddress, writes our synthetic ACPI 1.0 tables with patched
      physical addresses and valid checksums, stores VA into [ebp+0x0C], returns 0.
    """
    _, _, sec_align, _, sections = parse_pe_sections(data)

    # Find PcatpGetRsdp failure exit:
    # FF 45 FC 83 7D FC 02 0F 82 ?? ?? FF FF 8B C3 5F 5E 5B C9 C2 08 00
    pat_rsdp = bytes([
        0xFF, 0x45, 0xFC,
        0x83, 0x7D, 0xFC, 0x02,
        0x0F, 0x82, 0, 0, 0xFF, 0xFF,
        0x8B, 0xC3,
        0x5F, 0x5E, 0x5B, 0xC9, 0xC2, 0x08, 0x00,
    ])
    msk_rsdp = bytes([
        1, 1, 1,
        1, 1, 1, 1,
        1, 1, 0, 0, 1, 1,
        1, 1,
        1, 1, 1, 1, 1, 1, 1,
    ])
    hits = find_pattern(data, pat_rsdp, msk_rsdp)
    if len(hits) != 1:
        raise RuntimeError(f"Expected 1 PcatpGetRsdp exit, found {len(hits)}")
    fail_off = hits[0] + 13  # points to `8B C3 5F 5E 5B C9 C2 08 00` (9 bytes!)
    fail_rva = file_off_to_rva(sections, fail_off)

    # Locate BlMmAllocatePhysicalPages (pattern: 8B FF 55 8B EC 6A 00 FF 75 1C 33 C0 FF 75 18 FF 75 14 FF 75 10 FF 75 0C FF 75 08 E8)
    pat_alloc = bytes([
        0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x6A, 0x00, 0xFF, 0x75, 0x1C, 0x33, 0xC0,
        0xFF, 0x75, 0x18, 0xFF, 0x75, 0x14, 0xFF, 0x75, 0x10, 0xFF, 0x75, 0x0C,
        0xFF, 0x75, 0x08, 0xE8,
    ])
    h_alloc = find_pattern(data, pat_alloc)
    if len(h_alloc) != 1:
        raise RuntimeError(f"Expected 1 BlMmAllocatePhysicalPages, found {len(h_alloc)}")
    alloc_rva = file_off_to_rva(sections, h_alloc[0])

    # Locate BlMmMapPhysicalAddress via its call inside BlUtlGetAcpiTable:
    # 6A 24 50 E8 ?? ?? ?? ?? 3B C3 0F 8C
    pat_map = bytes([0x6A, 0x24, 0x50, 0xE8, 0, 0, 0, 0, 0x3B, 0xC3, 0x0F, 0x8C])
    msk_map = bytes([1,    1,    1,    1,    0, 0, 0, 0, 1,    1,    1,    1])
    h_map = find_pattern(data, pat_map, msk_map)
    if len(h_map) != 1:
        raise RuntimeError(f"Expected 1 BlMmMapPhysicalAddress call in BlUtlGetAcpiTable, found {len(h_map)}")
    call_rva = file_off_to_rva(sections, h_map[0] + 3)
    map_rel = struct.unpack_from("<i", data, h_map[0] + 4)[0]
    map_rva = call_rva + 5 + map_rel

    # Compute new section .noacpi RVA
    last = max(sections, key=lambda s: s["vaddr"])
    sec_rva = _align(last["vaddr"] + max(last["vsize"], last["rsize"]), sec_align)

    tmpl = build_synthetic_acpi_template()
    a = Asm()

    # Layout of .noacpi:
    #   +0x00: jmp stub_entry (5 bytes)
    #   +0x05: align 3
    #   +0x08: cached_va (dd)
    #   +0x0C: reserved (dd)
    #   +0x10: stub code ...
    #   +tmpl: 1024-byte ACPI template
    a.jmp32("stub_entry")
    a.db(0x90, 0x90, 0x90)
    a.label("cached_va")
    a.dd(0)
    a.dd(0)

    a.label("stub_entry")
    # Preserve PcatpGetRsdp's ebp frame (ebp+0x0C = out *RsdpVa), return via pop edi/esi/ebx; leave; ret 8
    # Get section base in ebx via call $+5
    a.db(0xE8, 0x00, 0x00, 0x00, 0x00)
    delta_pos = a.pos()
    a.db(0x5B)                          # pop ebx
    a.db(0x81, 0xEB); a.dd(delta_pos)   # sub ebx, delta_pos (ebx = section base)

    # Check if already allocated
    a.db(0x8B, 0x43, 0x08)              # mov eax, [ebx+8] (cached_va)
    a.db(0x85, 0xC0)                    # test eax, eax
    a.jcc32(0x85, "ret_ok")             # jnz ret_ok

    # Allocate locals on stack: [esp+0] = phys (8 bytes), [esp+8] = va (4 bytes)
    a.db(0x83, 0xEC, 0x10)              # sub esp, 16
    a.db(0x31, 0xC0)
    a.db(0x89, 0x04, 0x24)              # phys.lo = 0
    a.db(0x89, 0x44, 0x24, 0x04)        # phys.hi = 0
    a.db(0x89, 0x44, 0x24, 0x08)        # va = 0

    # BlMmAllocatePhysicalPages(&phys, PageCount=1 (64-bit), MemoryType=0xD000000F, Attributes=0, Alignment=1)
    # Note: 0xD000000F converts to LoaderFirmwarePermanent (6) in OslpConvertMemoryDescriptor,
    # whereas 0xD000000A converted to LoaderFirmwareTemporary (5) and could be reclaimed/overwritten
    # by the kernel/boot animation before acpi.sys reads FACS/DSDT!
    a.db(0x6A, 0x01)                    # push 1 (Alignment)
    a.db(0x6A, 0x00)                    # push 0 (Attributes)
    a.db(0x68); a.dd(0xD000000F)        # push 0xD000000F (-> LoaderFirmwarePermanent)
    a.db(0x6A, 0x00)                    # push 0 (PageCount.hi)
    a.db(0x6A, 0x01)                    # push 1 (PageCount.lo)
    a.db(0x8D, 0x44, 0x24, 0x14)        # lea eax, [esp+20] (&phys)
    a.db(0x50)                          # push eax
    # PC-relative call to BlMmAllocatePhysicalPages
    a.db(0xE8)
    a.dd(alloc_rva - (sec_rva + a.pos() + 4))
    a.db(0x85, 0xC0)                    # test eax, eax
    a.jcc32(0x8C, "alloc_fail")         # jl alloc_fail

    # BlMmMapPhysicalAddress(&va, Size=0x1000, Attributes=0, Flags=0, PhysLo, PhysHi)
    # Wait: check exact arg order from BlUtlGetAcpiTable (00425969..00425977):
    #   push [ebp-0Ch] (PhysHi)
    #   push [ebp-10h] (PhysLo)
    #   push 0 (Flags)
    #   push 0 (Attributes)
    #   push Size (0x1000)
    #   push &va
    a.db(0xFF, 0x74, 0x24, 0x04)        # push [esp+4] (PhysHi)
    a.db(0xFF, 0x74, 0x24, 0x04)        # push [esp+4] (PhysLo)
    a.db(0x6A, 0x00)                    # push 0
    a.db(0x6A, 0x00)                    # push 0
    a.db(0x68); a.dd(0x1000)            # push 0x1000
    a.db(0x8D, 0x44, 0x24, 0x1C)        # lea eax, [esp+28] (&va)
    a.db(0x50)                          # push eax
    a.db(0xE8)
    a.dd(map_rva - (sec_rva + a.pos() + 4))
    a.db(0x85, 0xC0)
    a.jcc32(0x8C, "alloc_fail")

    # edi = va, edx = phys.lo
    a.db(0x8B, 0x7C, 0x24, 0x08)        # mov edi, [esp+8] (va)
    a.db(0x8B, 0x14, 0x24)              # mov edx, [esp+0] (phys.lo)

    # Zero 4096 bytes at edi
    a.db(0x57)                          # push edi
    a.db(0x31, 0xC0)                    # xor eax, eax
    a.db(0xB9); a.dd(0x400)             # mov ecx, 1024 dwords
    a.db(0xFC)                          # cld
    a.db(0xF3, 0xAB)                    # rep stosd
    a.db(0x5F)                          # pop edi

    # Copy template (0x400 bytes) from ebx + tmpl_off to edi
    a.db(0x57)                          # push edi
    a.db(0x8D, 0xB3)                    # lea esi, [ebx + tmpl_off]
    tmpl_fix_off = a.pos()
    a.dd(0)
    a.db(0xB9); a.dd(len(tmpl) // 4)    # mov ecx, len/4
    a.db(0xF3, 0xA5)                    # rep movsd
    a.db(0x5F)                          # pop edi

    # Patch the 4 physical pointers (add edx = phys.lo):
    #   RSDP.RsdtAddress at [edi + 0x010]
    #   RSDT.Entry[0]    at [edi + 0x064] (0x40 + 36)
    #   FADT.FirmwareCtrl at [edi + 0x0A4] (0x80 + 36)
    #   FADT.Dsdt        at [edi + 0x0A8] (0x80 + 40)
    a.db(0x01, 0x57, 0x10)              # add [edi+0x10], edx
    a.db(0x01, 0x57, 0x64)              # add [edi+0x64], edx
    a.db(0x01, 0x97); a.dd(0x0A4)       # add [edi+0xA4], edx
    a.db(0x01, 0x97); a.dd(0x0A8)       # add [edi+0xA8], edx

    # Recompute 8-bit checksums for:
    #   1) RSDP: start=edi+0x000, len=20, cksum_off=8
    #   2) RSDT: start=edi+0x040, len=40, cksum_off=9
    #   3) FADT: start=edi+0x080, len=116, cksum_off=9
    for tbl_off, tbl_len, ck_off in [(0x000, 20, 8), (0x040, 40, 9), (0x080, 116, 9)]:
        a.db(0x8D, 0xB7); a.dd(tbl_off)     # lea esi, [edi + tbl_off]
        a.db(0xC6, 0x46, ck_off, 0x00)      # mov byte [esi + ck_off], 0
        a.db(0xB9); a.dd(tbl_len)           # mov ecx, tbl_len
        a.db(0x31, 0xC0)                    # xor eax, eax
        lbl_sum = f"sum_{tbl_off}"
        a.label(lbl_sum)
        a.db(0x02, 0x44, 0x0E, 0xFF)        # add al, [esi + ecx - 1]
        a.db(0xE2, 0xFA)                    # loop lbl_sum (rel8 = -6)
        a.db(0xF6, 0xD8)                    # neg al
        a.db(0x88, 0x46, ck_off)            # mov [esi + ck_off], al

    # Cache va in [ebx+8]
    a.db(0x89, 0x7B, 0x08)              # mov [ebx+8], edi
    a.db(0x89, 0xF8)                    # mov eax, edi
    a.db(0x83, 0xC4, 0x10)              # add esp, 16

    a.label("ret_ok")
    a.db(0x8B, 0x55, 0x0C)              # mov edx, [ebp+0x0C]
    a.db(0x89, 0x02)                    # mov [edx], eax
    a.db(0x31, 0xC0)                    # xor eax, eax (STATUS_SUCCESS)
    a.db(0x5F, 0x5E, 0x5B, 0xC9, 0xC2, 0x08, 0x00)  # pop edi; pop esi; pop ebx; leave; ret 8

    a.label("alloc_fail")
    a.db(0x83, 0xC4, 0x10)              # add esp, 16
    a.db(0xB8); a.dd(0xC0000225)        # mov eax, STATUS_NOT_FOUND
    a.db(0x5F, 0x5E, 0x5B, 0xC9, 0xC2, 0x08, 0x00)

    # Align template to 16 bytes
    while a.pos() & 0xF:
        a.db(0x90)
    tmpl_off = a.pos()
    a.raw(tmpl)
    code = bytearray(a.finalize())
    struct.pack_into("<I", code, tmpl_fix_off, tmpl_off)

    actual_rva, _ = add_pe_section(data, ".noacpi", bytes(code), chars=0xE0000020)
    assert actual_rva == sec_rva

    # Patch PcatpGetRsdp failure exit at fail_off -> `jmp actual_rva`
    jmp_rel = actual_rva - (fail_rva + 5)
    data[fail_off] = 0xE9
    struct.pack_into("<i", data, fail_off + 1, jmp_rel)
    return {
        "rsdp_fail_rva": hex(fail_rva),
        "alloc_rva": hex(alloc_rva),
        "map_rva": hex(map_rva),
        "noacpi_rva": hex(actual_rva),
        "stub_size": len(code),
    }


# =============================================================================
# 2. Patch halacpi.dll for non-ACPI PM Timer fallback
# =============================================================================

def patch_halacpi_nonacpi(src_path: Path, dst_path: Path) -> dict:
    """
    Hook halacpi!READ_PORT_ULONG directly:
      8B 54 24 04   mov edx, [esp+4]
      ED            in  eax, dx
      C2 04 00      ret 4
    If port == 0 (non-ACPI HalpCurrentTimePort == 0), return a monotonic 24-bit
    counter (incrementing by 0x40 per read) so HalpGetPmTimerPerfCounterValue,
    HalpPmTimerTickCountStall, KeStallExecutionProcessor, and HaliAcpiTimerCarry
    all advance smoothly without hanging.
    If port != 0, execute `in eax, dx; ret 4` normally (100% compatible with ACPI).
    """
    data = bytearray(src_path.read_bytes())
    _, _, sec_align, _, sections = parse_pe_sections(data)

    # Exact 8-byte body of halacpi!READ_PORT_ULONG
    pat = bytes([0x8B, 0x54, 0x24, 0x04, 0xED, 0xC2, 0x04, 0x00])
    hits = find_pattern(data, pat)
    if len(hits) != 1:
        raise RuntimeError(f"Expected 1 halacpi!READ_PORT_ULONG, found {len(hits)}")
    fn_off = hits[0]
    fn_rva = file_off_to_rva(sections, fn_off)

    last = max(sections, key=lambda s: s["vaddr"])
    sec_rva = _align(last["vaddr"] + max(last["vsize"], last["rsize"]), sec_align)

    a = Asm()
    # +0x00: jmp entry (5 bytes), +0x05: align 3, +0x08: sw_pmtmr (dd)
    a.jmp32("entry")
    a.db(0x90, 0x90, 0x90)
    a.label("sw_pmtmr")
    a.dd(0x00001000)

    a.label("entry")
    a.db(0x8B, 0x54, 0x24, 0x04)        # mov edx, [esp+4]
    a.db(0x85, 0xD2)                    # test edx, edx
    a.jcc8(0x74, "emulate_pmtmr")
    a.db(0xED)                          # in eax, dx
    a.db(0xC2, 0x04, 0x00)              # ret 4

    a.label("emulate_pmtmr")
    a.db(0xE8, 0x00, 0x00, 0x00, 0x00)
    dpos = a.pos()
    a.db(0x59)                          # pop ecx
    a.db(0x81, 0xE9); a.dd(dpos)        # sub ecx, dpos
    a.db(0x8B, 0x41, 0x08)              # mov eax, [ecx+8]
    a.db(0x83, 0xC0, 0x40)              # add eax, 0x40
    a.db(0x25); a.dd(0x00FFFFFF)        # and eax, 0x00FFFFFF (24-bit PM timer)
    a.db(0x89, 0x41, 0x08)              # mov [ecx+8], eax
    a.db(0xC2, 0x04, 0x00)              # ret 4

    code = a.finalize()
    actual_rva, _ = add_pe_section(data, ".noacpi", code, chars=0xE0000020)
    assert actual_rva == sec_rva

    # Patch READ_PORT_ULONG -> jmp actual_rva
    data[fn_off] = 0xE9
    struct.pack_into("<i", data, fn_off + 1, actual_rva - (fn_rva + 5))
    cs = update_pe_checksum(data)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_bytes(data)
    return {
        "read_port_rva": hex(fn_rva),
        "noacpi_rva": hex(actual_rva),
        "checksum": hex(cs),
    }


# =============================================================================
# 3. Patch acpi.sys for non-ACPI (READ_PM1_CONTROL returns SCI_EN=1 if no PM1)
# =============================================================================

def patch_acpi_sys_nonacpi(src_path: Path, dst_path: Path) -> dict:
    """
    In acpi!ACPIEnableInitializeACPI:
      E8 ?? ?? ?? ??   call READ_PM1_CONTROL
      A8 01            test al, 1
      75 11            jne  already_enabled
    Patch `75 11` -> `EB 11` (1-byte relocation-safe patch) so on non-ACPI systems
    with PM1a_CNT_BLK == 0 and SMI_CMD == 0, acpi.sys treats ACPI mode as already active
    and skips ACPIEnableEnterACPIMode.
    """
    data = bytearray(src_path.read_bytes())
    pat = bytes([
        0xE8, 0, 0, 0, 0,
        0xA8, 0x01,
        0x75, 0x11,
        0xA1, 0, 0, 0, 0,
        0xFF, 0x75, 0x08,
        0xC6, 0x40, 0x2C, 0x00,
    ])
    msk = bytes([
        1, 0, 0, 0, 0,
        1, 1,
        1, 1,
        1, 0, 0, 0, 0,
        1, 1, 1,
        1, 1, 1, 1,
    ])
    hits = find_pattern(data, pat, msk)
    if len(hits) != 1:
        raise RuntimeError(f"Expected 1 acpi!ACPIEnableInitializeACPI check, found {len(hits)}")
    jne_off = hits[0] + 7
    data[jne_off] = 0xEB  # jne -> jmp (relocation-safe!)

    cs = update_pe_checksum(data)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    dst_path.write_bytes(data)
    return {"acpi_enable_jne_off": hex(jne_off), "checksum": hex(cs)}
