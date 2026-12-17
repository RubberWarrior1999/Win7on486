"""CPUID detours for pristine Windows 7 SP1 x86 6.1.7601.17514 loaders.

Only the two reviewed images are accepted. Each displaced sequence consists
of CPUID and complete position-independent instructions with no incoming
branches into its interior. No decoder or third-party runtime dependency.
"""

from __future__ import annotations
import hashlib
import struct

from pe_patcher import (
    _align, add_pe_section, parse_pe_sections, rva_to_file_off,
)
from x86_emu_486 import Asm, build_cpuid_486


_IMAGES = {
    "9fb2640c7dfa492a50d3c79e0447028d8a94aac94cc5ab63a68b594d608729b3": (
        "bootmgr.exe", (0x50C2E, 0x55888, 0x558B7)),
    "1a516bc932b16ae132cc8a59791abd28b3b343f94b522e2491409dc689c4c8d4": (
        "winload.exe", (0x483EE, 0x59888, 0x598B7)),
}
_SEQUENCES = (
    bytes.fromhex("0fa2 8b742414"),              # CPUID; mov esi,[esp+14h]
    bytes.fromhex("0fa2 33c0 81f347656e75"),      # CPUID; xor eax,eax; xor ebx,'Genu'
    bytes.fromhex("0fa2 33c9 33d2"),             # CPUID; xor ecx,ecx; xor edx,edx
)


def patch_pe_cpuid_for_486(data: bytearray) -> dict:
    """Patch before any other edits; leave data intact if validation fails.

    All branches are relative, so the added read/execute section needs no
    base relocations. Calls return before the displaced stack access runs.
    The caller updates the PE checksum after its remaining loader patches.
    """
    digest = hashlib.sha256(data).hexdigest()
    if digest not in _IMAGES:
        raise RuntimeError(
            "Unsupported CPUID loader image (need pristine SP1 x86 "
            f"6.1.7601.17514 bootmgr.exe/winload.exe): SHA-256 {digest}"
        )
    name, sites = _IMAGES[digest]
    candidate = bytearray(data)
    pe_off, _, section_align, _, sections = parse_pe_sections(candidate)
    # bootmgr's boot library still needs its certificate-table metadata.
    # The existing byte patches already change the signed image; retaining
    # this blob does not make its Authenticode signature valid again.
    security_entry = pe_off + 24 + 96 + 4 * 8
    cert_off, cert_size = struct.unpack_from("<II", candidate, security_entry)
    certificate = (bytes(candidate[cert_off:cert_off + cert_size])
                   if name == "bootmgr.exe" and cert_off and cert_size else b"")
    last = max(sections, key=lambda s: s["vaddr"])
    section_rva = _align(last["vaddr"] + max(last["vsize"], last["rsize"]), section_align)
    a = Asm()
    entries = []
    for site, original in zip(sites, _SEQUENCES):
        off = rva_to_file_off(sections, site)
        if candidate[off:off + len(original)] != original:
            raise RuntimeError(f"Unexpected CPUID sequence at {name} RVA 0x{site:X}")
        entry_rva = section_rva + a.pos()
        a.call32("cpuid")
        a.raw(original[2:])
        a.db(0xE9)
        a.dd(site + len(original) - (section_rva + a.pos() + 4))
        entries.append((site, off, original, entry_rva))
    a.label("cpuid")
    a.raw(build_cpuid_486())
    payload = a.finalize()
    actual_rva, _ = add_pe_section(candidate, ".cpuid", payload, chars=0x60000020)
    if actual_rva != section_rva:
        raise RuntimeError("Unexpected CPUID section placement")
    if certificate:
        candidate.extend(b"\x00" * (-len(candidate) % 8))
        cert_off = len(candidate)
        candidate.extend(certificate)
        struct.pack_into("<II", candidate, security_entry, cert_off, len(certificate))
    for site, off, original, entry_rva in entries:
        replacement = b"\xe9" + struct.pack("<i", entry_rva - (site + 5))
        candidate[off:off + len(original)] = replacement + b"\x90" * (len(original) - 5)
    data[:] = candidate
    return {"cpuid_guarded": len(entries), "cpuid_section_rva": hex(actual_rva)}
