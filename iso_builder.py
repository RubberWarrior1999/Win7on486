"""
Pure-Python ISO-9660 + Joliet + El Torito (no-emulation) bootable ISO builder.
Requires Python 3.11+ standard library only.
"""

from __future__ import annotations
import os
import struct
import time
from pathlib import Path

SECTOR = 2048


def _both16(v: int) -> bytes:
    return struct.pack("<H", v) + struct.pack(">H", v)


def _both32(v: int) -> bytes:
    return struct.pack("<I", v) + struct.pack(">I", v)


def _dir_date() -> bytes:
    t = time.gmtime()
    return bytes([t.tm_year - 1900, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec, 0])


def _pvd_date() -> bytes:
    t = time.gmtime()
    s = f"{t.tm_year:04d}{t.tm_mon:02d}{t.tm_mday:02d}{t.tm_hour:02d}{t.tm_min:02d}{t.tm_sec:02d}00".encode("ascii")
    return s + b"\x00"


def _make_dir_record(lba: int, size: int, is_dir: bool, name_bytes: bytes) -> bytes:
    rec_len = 33 + len(name_bytes)
    if rec_len & 1:
        rec_len += 1
    flags = 0x02 if is_dir else 0x00
    rec = bytearray()
    rec.append(rec_len)
    rec.append(0)  # ext attr len
    rec.extend(_both32(lba))
    rec.extend(_both32(size))
    rec.extend(_dir_date())
    rec.append(flags)
    rec.append(0)  # file unit size
    rec.append(0)  # interleave gap
    rec.extend(_both16(1))  # vol seq num
    rec.append(len(name_bytes))
    rec.extend(name_bytes)
    if len(rec) < rec_len:
        rec.append(0)
    return bytes(rec)


def _pack_dir_entries(entries: list[bytes]) -> bytes:
    out = bytearray()
    cur_sec = 0
    for rec in entries:
        if cur_sec + len(rec) > SECTOR:
            out.extend(b"\x00" * (SECTOR - cur_sec))
            cur_sec = 0
        out.extend(rec)
        cur_sec += len(rec)
    if cur_sec == 0:
        out.extend(b"\x00" * SECTOR)
    elif cur_sec < SECTOR:
        out.extend(b"\x00" * (SECTOR - cur_sec))
    return bytes(out)


class _Node:
    def __init__(self, name: str, path: Path | None, is_dir: bool, parent: _Node | None = None):
        self.name = name
        self.path = path
        self.is_dir = is_dir
        self.parent = parent
        self.children: list[_Node] = []
        self.size = 0 if is_dir else path.stat().st_size
        self.lba = 0
        self.iso_dir_lba = 0
        self.iso_dir_size = 0
        self.joliet_dir_lba = 0
        self.joliet_dir_size = 0


def _iso_name(name: str, is_dir: bool) -> bytes:
    # Microsoft oscdimg style: uppercase, no trailing dot, no ";1" version suffix
    return name.upper().encode("ascii", errors="replace")


def _joliet_name(name: str, is_dir: bool) -> bytes:
    return name.encode("utf-16-be")


def _build_path_tables(all_dirs: list[_Node], joliet: bool) -> tuple[bytes, bytes]:
    """Build ISO-9660 Type-L (little-endian) and Type-M (big-endian) Path Tables."""
    idx_map = {d: i + 1 for i, d in enumerate(all_dirs)}
    ltbl = bytearray()
    mtbl = bytearray()
    for d in all_dirs:
        if d.parent is d:
            name_b = b"\x00"
            par_idx = 1
        else:
            name_b = _joliet_name(d.name, True) if joliet else _iso_name(d.name, True)
            par_idx = idx_map[d.parent]
        lba = d.joliet_dir_lba if joliet else d.iso_dir_lba
        pad = b"\x00" if (len(name_b) & 1) else b""
        ltbl.extend(struct.pack("<BBIH", len(name_b), 0, lba, par_idx) + name_b + pad)
        mtbl.extend(struct.pack(">BBIH", len(name_b), 0, lba, par_idx) + name_b + pad)
    return bytes(ltbl), bytes(mtbl)


def _pad_sector(b: bytes) -> bytes:
    rem = len(b) % SECTOR
    return b if rem == 0 else b + b"\x00" * (SECTOR - rem)


def build_bootable_iso(
    src_dir: Path,
    out_iso: Path,
    boot_rel_path: str = r"boot\etfsboot.com",
    volume_id: str = "WIN7_486_NOACPI",
    load_sectors: int | None = None,
    load_segment: int = 0x07C0,
):
    src_dir = Path(src_dir)
    out_iso = Path(out_iso)
    boot_file = src_dir / boot_rel_path
    if not boot_file.is_file():
        raise FileNotFoundError(f"Boot image not found: {boot_file}")
    if load_sectors is None:
        load_sectors = max(1, (boot_file.stat().st_size + 511) // 512)

    # Build directory tree in ISO-9660 required Breadth-First Search (BFS) order
    # so Type-L and Type-M Path Tables are strictly level-ordered (required by Windows cdfs.sys).
    root = _Node("", src_dir, True, None)
    root.parent = root
    all_dirs: list[_Node] = [root]
    all_files: list[_Node] = []
    boot_node: _Node | None = None
    boot_resolved = boot_file.resolve()

    from collections import deque
    queue: deque[_Node] = deque([root])
    while queue:
        node = queue.popleft()
        items = sorted(node.path.iterdir(), key=lambda p: p.name.upper())
        for p in items:
            if p.is_dir():
                c = _Node(p.name, p, True, node)
                node.children.append(c)
                all_dirs.append(c)
                queue.append(c)
            elif p.is_file():
                c = _Node(p.name, p, False, node)
                node.children.append(c)
                all_files.append(c)
                if p.resolve() == boot_resolved:
                    boot_node = c
    if boot_node is None:
        raise RuntimeError("Boot file not found in directory tree")

    # Layout:
    # Sectors 0..15: System Area (zeroes)
    # Sector 16: Primary Volume Descriptor (PVD)
    # Sector 17: Boot Record Volume Descriptor (El Torito)
    # Sector 18: Supplementary Volume Descriptor (Joliet)
    # Sector 19: Volume Descriptor Set Terminator
    # Sector 20: El Torito Boot Catalog
    # Sector 21+: ISO-9660 directories, then Joliet directories, then file data
    boot_cat_lba = 20
    cur_lba = 21

    # First pass: compute directory sizes (using placeholder LBAs)
    def measure_dirs(joliet: bool):
        nonlocal cur_lba
        for d in all_dirs:
            recs = [
                _make_dir_record(0, 0, True, b"\x00"),
                _make_dir_record(0, 0, True, b"\x01"),
            ]
            for c in d.children:
                nm = _joliet_name(c.name, c.is_dir) if joliet else _iso_name(c.name, c.is_dir)
                recs.append(_make_dir_record(0, c.size, c.is_dir, nm))
            packed = _pack_dir_entries(recs)
            if joliet:
                d.joliet_dir_lba = cur_lba
                d.joliet_dir_size = len(packed)
            else:
                d.iso_dir_lba = cur_lba
                d.iso_dir_size = len(packed)
            cur_lba += len(packed) // SECTOR

    measure_dirs(joliet=False)
    measure_dirs(joliet=True)

    # Reserve LBAs for ISO-9660 and Joliet Type-L / Type-M Path Tables
    iso_ltbl, iso_mtbl = _build_path_tables(all_dirs, joliet=False)
    jol_ltbl, jol_mtbl = _build_path_tables(all_dirs, joliet=True)
    iso_ltbl_lba = cur_lba
    cur_lba += len(_pad_sector(iso_ltbl)) // SECTOR
    iso_mtbl_lba = cur_lba
    cur_lba += len(_pad_sector(iso_mtbl)) // SECTOR
    jol_ltbl_lba = cur_lba
    cur_lba += len(_pad_sector(jol_ltbl)) // SECTOR
    jol_mtbl_lba = cur_lba
    cur_lba += len(_pad_sector(jol_mtbl)) // SECTOR

    # Assign file LBAs
    for f in all_files:
        f.lba = cur_lba
        sectors = (f.size + SECTOR - 1) // SECTOR
        cur_lba += max(1, sectors) if f.size > 0 else 0

    total_sectors = cur_lba

    # Build actual directory extents
    def emit_dirs(joliet: bool) -> bytes:
        out = bytearray()
        for d in all_dirs:
            self_lba = d.joliet_dir_lba if joliet else d.iso_dir_lba
            self_sz = d.joliet_dir_size if joliet else d.iso_dir_size
            par_lba = d.parent.joliet_dir_lba if joliet else d.parent.iso_dir_lba
            par_sz = d.parent.joliet_dir_size if joliet else d.parent.iso_dir_size
            recs = [
                _make_dir_record(self_lba, self_sz, True, b"\x00"),
                _make_dir_record(par_lba, par_sz, True, b"\x01"),
            ]
            for c in d.children:
                nm = _joliet_name(c.name, c.is_dir) if joliet else _iso_name(c.name, c.is_dir)
                lba = (c.joliet_dir_lba if joliet else c.iso_dir_lba) if c.is_dir else c.lba
                sz = (c.joliet_dir_size if joliet else c.iso_dir_size) if c.is_dir else c.size
                recs.append(_make_dir_record(lba, sz, c.is_dir, nm))
            out.extend(_pack_dir_entries(recs))
        return bytes(out)

    iso_dirs_blob = emit_dirs(joliet=False)
    joliet_dirs_blob = emit_dirs(joliet=True)

    # Primary Volume Descriptor (sector 16)
    pvd = bytearray(SECTOR)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[8:40] = b" " * 32
    vid = volume_id.upper().encode("ascii")[:32].ljust(32, b" ")
    pvd[40:72] = vid
    pvd[80:88] = _both32(total_sectors)
    pvd[120:124] = _both16(1)
    pvd[124:128] = _both16(1)
    pvd[128:132] = _both16(SECTOR)
    pvd[132:140] = _both32(len(iso_ltbl))
    struct.pack_into("<I", pvd, 140, iso_ltbl_lba)
    struct.pack_into(">I", pvd, 148, iso_mtbl_lba)
    pvd[156:190] = _make_dir_record(root.iso_dir_lba, root.iso_dir_size, True, b"\x00")
    pvd[813:830] = _pvd_date()
    pvd[830:847] = _pvd_date()
    pvd[847:864] = b"0" * 16 + b"\x00"
    pvd[864:881] = b"0" * 16 + b"\x00"
    pvd[881] = 1

    # Boot Record Volume Descriptor (sector 17)
    brvd = bytearray(SECTOR)
    brvd[0] = 0
    brvd[1:6] = b"CD001"
    brvd[6] = 1
    brvd[7:39] = b"EL TORITO SPECIFICATION".ljust(32, b"\x00")
    brvd[71:75] = struct.pack("<I", boot_cat_lba)

    # Supplementary Volume Descriptor - Joliet Level 3 (sector 18)
    svd = bytearray(SECTOR)
    svd[0] = 2
    svd[1:6] = b"CD001"
    svd[6] = 1
    svd[8:40] = (" " * 16).encode("utf-16-be")
    jvid = volume_id.encode("utf-16-be")[:32].ljust(32, b"\x00")
    svd[40:72] = jvid
    svd[80:88] = _both32(total_sectors)
    svd[88:91] = b"%/E"  # UCS-2 Level 3 escape sequence
    svd[120:124] = _both16(1)
    svd[124:128] = _both16(1)
    svd[128:132] = _both16(SECTOR)
    svd[132:140] = _both32(len(jol_ltbl))
    struct.pack_into("<I", svd, 140, jol_ltbl_lba)
    struct.pack_into(">I", svd, 148, jol_mtbl_lba)
    svd[156:190] = _make_dir_record(root.joliet_dir_lba, root.joliet_dir_size, True, b"\x00")
    svd[813:830] = _pvd_date()
    svd[830:847] = _pvd_date()
    svd[847:864] = b"0" * 16 + b"\x00"
    svd[864:881] = b"0" * 16 + b"\x00"
    svd[881] = 1

    # Volume Descriptor Set Terminator (sector 19)
    vdst = bytearray(SECTOR)
    vdst[0] = 255
    vdst[1:6] = b"CD001"
    vdst[6] = 1

    # El Torito Boot Catalog (sector 20)
    bcat = bytearray(SECTOR)
    # Validation Entry (32 bytes)
    val = bytearray(32)
    val[0] = 0x01  # Header ID
    val[1] = 0x00  # Platform ID: 80x86
    val[4:28] = b"Microsoft Corporation".ljust(24, b"\x00")
    val[30] = 0x55
    val[31] = 0xAA
    s = sum(struct.unpack("<16H", val)) & 0xFFFF
    struct.pack_into("<H", val, 28, (-s) & 0xFFFF)
    bcat[0:32] = val
    # Initial/Default Entry (32 bytes)
    ent = bytearray(32)
    ent[0] = 0x88  # Bootable
    ent[1] = 0x00  # No emulation
    struct.pack_into("<H", ent, 2, load_segment)  # Explicit 0x07C0 for legacy Award 4.50/4.51 BIOS
    ent[4] = 0x00  # System type
    struct.pack_into("<H", ent, 6, load_sectors)  # 4 * 512 = 2048 bytes (1 CD sector) for Award BIOS
    struct.pack_into("<I", ent, 8, boot_node.lba)
    bcat[32:64] = ent

    out_iso.parent.mkdir(parents=True, exist_ok=True)
    with out_iso.open("wb") as fp:
        fp.write(b"\x00" * (16 * SECTOR))
        fp.write(pvd)
        fp.write(brvd)
        fp.write(svd)
        fp.write(vdst)
        fp.write(bcat)
        fp.write(iso_dirs_blob)
        fp.write(joliet_dirs_blob)
        fp.write(_pad_sector(iso_ltbl))
        fp.write(_pad_sector(iso_mtbl))
        fp.write(_pad_sector(jol_ltbl))
        fp.write(_pad_sector(jol_mtbl))
        for f in all_files:
            if f.size == 0:
                continue
            with f.path.open("rb") as src:
                rem = f.size
                while rem > 0:
                    chunk = src.read(min(1024 * 1024, rem))
                    if not chunk:
                        break
                    fp.write(chunk)
                    rem -= len(chunk)
            pad = (SECTOR - (f.size % SECTOR)) % SECTOR
            if pad:
                fp.write(b"\x00" * pad)
    return out_iso
