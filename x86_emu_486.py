"""
Minimal, position-independent x86 32-bit #UD (Invalid Opcode) emulator for i486.
Emulates Pentium+ instructions that trigger #UD on 486 processors:
  - RDTSC (0F 31)
  - CMPXCHG8B m64 (0F C7 /1, with optional LOCK/FS/GS/SIB/disp)
  - CPUID (0F A2)
  - RDMSR (0F 32) / WRMSR (0F 30)
  - MOV r32, CR4 (0F 20 /r) / MOV CR4, r32 (0F 22 /r)
  - CMOVcc r32, r/m32 (0F 40..4F /r)
  - Multi-byte NOP (0F 1F /0)

Entry condition (jumped to from KiTrap06 when V86 bit in EFLAGS is 0):
  [esp+0] = faulting EIP
  [esp+4] = faulting CS
  [esp+8] = faulting EFLAGS
  ([esp+12] = UserESP, [esp+16] = UserSS if CPL==3)
"""

from __future__ import annotations
import struct


class Asm:
    """Tiny 32-bit x86 assembler with forward/backward label resolution."""
    def __init__(self):
        self.buf = bytearray()
        self.labels: dict[str, int] = {}
        self.fixups: list[tuple[int, str, int, int]] = []  # (offset, label, size, next_ip)

    def pos(self) -> int:
        return len(self.buf)

    def label(self, name: str):
        self.labels[name] = len(self.buf)

    def db(self, *vals: int):
        for v in vals:
            self.buf.append(v & 0xFF)

    def raw(self, b: bytes):
        self.buf.extend(b)

    def dd(self, val: int):
        self.buf.extend(struct.pack("<I", val & 0xFFFFFFFF))

    def jcc8(self, opcode: int, target: str):
        self.db(opcode)
        off = self.pos()
        self.db(0)
        self.fixups.append((off, target, 1, self.pos()))

    def jmp8(self, target: str):
        self.jcc8(0xEB, target)

    def jmp32(self, target: str):
        self.db(0xE9)
        off = self.pos()
        self.dd(0)
        self.fixups.append((off, target, 4, self.pos()))

    def jcc32(self, op2: int, target: str):
        self.db(0x0F, op2)
        off = self.pos()
        self.dd(0)
        self.fixups.append((off, target, 4, self.pos()))

    def call32(self, target: str):
        self.db(0xE8)
        off = self.pos()
        self.dd(0)
        self.fixups.append((off, target, 4, self.pos()))

    def finalize(self) -> bytes:
        for off, name, size, next_ip in self.fixups:
            if name not in self.labels:
                raise KeyError(f"Undefined label: {name}")
            rel = self.labels[name] - next_ip
            if size == 1:
                if not (-128 <= rel <= 127):
                    raise ValueError(f"Short jump to {name} out of range: {rel}")
                self.buf[off] = rel & 0xFF
            elif size == 4:
                self.buf[off:off + 4] = struct.pack("<i", rel)
        return bytes(self.buf)


def build_cpuid_486() -> bytes:
    """Guarded CPUID callable for boot code, before KiTrap06 is installed.

    EAX is the requested leaf. Return EAX/EBX/ECX/EDX; preserve EFLAGS and
    ESI/EDI/EBP. A fixed EFLAGS.ID returns zeros without executing CPUID.
    Keep native vendor/signature, cap basic leaves at 1 and expose only FPU.
    """
    a = Asm()
    a.raw(bytes.fromhex("9c 56 57 55 89c5"))  # pushfd; push esi/edi/ebp; mov ebp,eax
    a.raw(bytes.fromhex("83fd01"))           # cmp ebp,1 (unsigned)
    a.jcc32(0x87, "zero")
    # Toggle ID, read it back, and restore the original flags immediately.
    a.raw(bytes.fromhex("9c 5e 89f7 81f700002000 57 9d 9c 5f 56 9d"))
    a.raw(bytes.fromhex("31f7 f7c700002000"))
    a.jcc32(0x84, "zero")
    a.raw(bytes.fromhex("31c0 0fa2"))         # query maximum basic leaf and vendor
    a.raw(bytes.fromhex("85ed"))
    a.jcc32(0x85, "leaf1")
    a.raw(bytes.fromhex("83f801"))
    a.jcc32(0x86, "done")                   # native maximum 0 or 1
    a.db(0xB8); a.dd(1)
    a.jmp32("done")
    a.label("leaf1")
    a.raw(bytes.fromhex("85c0"))
    a.jcc32(0x84, "zero")                   # leaf 1 is not implemented
    a.db(0xB8); a.dd(1)
    a.raw(bytes.fromhex("0fa2 31db 31c9 83e201"))
    a.jmp32("done")
    a.label("zero")
    a.raw(bytes.fromhex("31c0 31db 31c9 31d2"))
    a.label("done")
    a.raw(bytes.fromhex("5d 5f 5e 9d c3"))
    return a.finalize()


def build_ud_emulator(fallback_rel_from_section_start: int) -> bytes:
    """
    Build position-independent #UD emulator machine code.
    fallback_rel_from_section_start: (RVA_of_KiTrap06_prot - RVA_of_section_start)
    """
    a = Asm()

    # Local data layout at start of section:
    #   +0x00: jmp entry (5 bytes)
    #   +0x05: align 3 bytes
    #   +0x08: tsc_lo (dd)
    #   +0x0C: tsc_hi (dd)
    a.jmp32("entry")
    a.db(0x90, 0x90, 0x90)
    a.label("tsc_lo")
    a.dd(0x00100000)
    a.label("tsc_hi")
    a.dd(0x00000000)

    # =========================================================================
    # ENTRY POINT
    # =========================================================================
    a.label("entry")
    a.db(0xFA)              # cli
    a.db(0x60)              # pushad
    a.db(0x1E)              # push ds
    a.db(0x06)              # push es
    a.db(0x0F, 0xA0)        # push fs
    a.db(0x0F, 0xA8)        # push gs
    # Reserve 8 bytes of local scratch below frame:
    #   [ebp-4] = prefix flags: bit 0 = 0x66 (op16), bits 8..15 = seg override (0 or 0x64/0x65)
    #   [ebp-8] = delta (runtime address of section start)
    a.db(0x89, 0xE5)        # mov ebp, esp
    a.db(0x6A, 0x00)        # push 0  ([ebp-4] = prefix flags)
    a.db(0x6A, 0x00)        # push 0  ([ebp-8] = section base)
    # Reserve 128 bytes of kernel stack cushion so if reading a paged-out user-mode
    # instruction/operand triggers KiTrap0E (#PF), (esp + 0x29C - Thread->InitialStack)
    # is < -0x70 and KiTrap0E does not mistake it for a trap-exit fault (STOP 0x7F, 0x0F).
    a.db(0x81, 0xEC); a.dd(0x80)  # sub esp, 0x80

    # Set flat DS/ES = 0x23 (leave FS/GS untouched so FS:/GS: memory ops work!)
    a.db(0x66, 0xB8, 0x23, 0x00)  # mov ax, 0x23
    a.db(0x8E, 0xD8)              # mov ds, ax
    a.db(0x8E, 0xC0)              # mov es, ax
    a.db(0xFC)                    # cld

    # If the faulting context had IF=1 (user mode OR kernel mode with interrupts enabled),
    # load kernel FS=0x30 (KPCR) and re-enable interrupts (sti) so both hardware interrupts
    # (HalpClockInterrupt) and KiTrap0E (#PF for paged-out user or kernel paged-pool memory)
    # work cleanly instead of bugchecking with IRQL_NOT_LESS_OR_EQUAL (0x0A, addr, 0xFF).
    a.db(0xF7, 0x45, 0x38); a.dd(0x200)  # test dword [ebp+0x38], 0x200 (EFLAGS.IF)
    a.jcc8(0x74, "skip_sti")             # jz skip_sti (caller had IF=0 -> stay cli)
    a.db(0x66, 0xB8, 0x30, 0x00)         # mov ax, 0x30 (KGDT_R0_PCR)
    a.db(0x8E, 0xE0)                     # mov fs, ax
    a.db(0xFB)                           # sti
    a.label("skip_sti")

    # Compute section start runtime address into [ebp-8]
    a.db(0xE8, 0x00, 0x00, 0x00, 0x00)  # call $+5
    delta_anchor = a.pos()
    a.db(0x58)                          # pop eax
    a.db(0x2D)                          # sub eax, delta_anchor
    a.dd(delta_anchor)
    a.db(0x89, 0x45, 0xF8)              # mov [ebp-8], eax

    # esi = faulting EIP ([ebp+0x30])
    a.db(0x8B, 0x75, 0x30)              # mov esi, [ebp+0x30]

    # -------------------------------------------------------------------------
    # Scan optional prefixes
    # -------------------------------------------------------------------------
    a.label("prefix_loop")
    a.db(0xAC)                          # lodsb  (al = [esi++])
    a.db(0x3C, 0xF0)                    # cmp al, 0xF0 (LOCK)
    a.jcc8(0x74, "prefix_loop")         # je prefix_loop
    a.db(0x3C, 0x2E)                    # cmp al, 0x2E (CS)
    a.jcc8(0x74, "prefix_loop")
    a.db(0x3C, 0x3E)                    # cmp al, 0x3E (DS)
    a.jcc8(0x74, "prefix_loop")
    a.db(0x3C, 0x26)                    # cmp al, 0x26 (ES)
    a.jcc8(0x74, "prefix_loop")
    a.db(0x3C, 0x36)                    # cmp al, 0x36 (SS)
    a.jcc8(0x74, "prefix_loop")
    a.db(0x3C, 0x66)                    # cmp al, 0x66 (op16)
    a.jcc8(0x75, "chk_fs")
    a.db(0x80, 0x4D, 0xFC, 0x01)        # or byte [ebp-4], 1
    a.jmp8("prefix_loop")

    a.label("chk_fs")
    a.db(0x3C, 0x64)                    # cmp al, 0x64 (FS)
    a.jcc8(0x75, "chk_gs")
    a.db(0xC6, 0x45, 0xFD, 0x64)        # mov byte [ebp-3], 0x64
    a.jmp8("prefix_loop")

    a.label("chk_gs")
    a.db(0x3C, 0x65)                    # cmp al, 0x65 (GS)
    a.jcc8(0x75, "chk_0f")
    a.db(0xC6, 0x45, 0xFD, 0x65)        # mov byte [ebp-3], 0x65
    a.jmp8("prefix_loop")

    # Must be 0x0F two-byte opcode
    a.label("chk_0f")
    a.db(0x3C, 0x0F)                    # cmp al, 0x0F
    a.jcc32(0x85, "fallback")           # jne fallback

    a.db(0xAC)                          # lodsb (al = second opcode byte)

    # Dispatch table
    a.db(0x3C, 0x31)                    # RDTSC
    a.jcc32(0x84, "do_rdtsc")
    a.db(0x3C, 0xC7)                    # CMPXCHG8B
    a.jcc32(0x84, "do_cmpxchg8b")
    a.db(0x3C, 0xA2)                    # CPUID
    a.jcc32(0x84, "do_cpuid")
    a.db(0x3C, 0x32)                    # RDMSR
    a.jcc32(0x84, "do_rdmsr")
    a.db(0x3C, 0x30)                    # WRMSR
    a.jcc32(0x84, "do_wrmsr")
    a.db(0x3C, 0x20)                    # MOV r32, CRn
    a.jcc32(0x84, "do_mov_from_cr")
    a.db(0x3C, 0x22)                    # MOV CRn, r32
    a.jcc32(0x84, "do_mov_to_cr")
    a.db(0x3C, 0x1F)                    # Multi-byte NOP
    a.jcc32(0x84, "do_nop_rm")
    # CMOVcc: 0x40..0x4F
    a.db(0x88, 0xC1)                    # mov cl, al
    a.db(0x24, 0xF0)                    # and al, 0xF0
    a.db(0x3C, 0x40)                    # cmp al, 0x40
    a.jcc32(0x84, "do_cmovcc")
    a.jmp32("fallback")

    # =========================================================================
    # RDTSC (0F 31)
    # =========================================================================
    a.label("do_rdtsc")
    a.db(0x8B, 0x5D, 0xF8)              # mov ebx, [ebp-8] (section base)
    a.db(0x81, 0x43, 0x08)              # add dword [ebx+8], 0x100
    a.dd(0x100)
    a.db(0x83, 0x53, 0x0C, 0x00)        # adc dword [ebx+12], 0
    a.db(0x8B, 0x43, 0x08)              # mov eax, [ebx+8]
    a.db(0x8B, 0x53, 0x0C)              # mov edx, [ebx+12]
    a.db(0x89, 0x45, 0x2C)              # mov [ebp+0x2C], eax
    a.db(0x89, 0x55, 0x24)              # mov [ebp+0x24], edx
    a.jmp32("finish")

    # =========================================================================
    # CPUID (0F A2) -> minimal family-4 fallback, unknown vendor, FPU only
    # =========================================================================
    a.label("do_cpuid")
    a.db(0x8B, 0x45, 0x2C)              # mov eax, [ebp+0x2C]
    a.db(0x85, 0xC0)                    # test eax, eax
    a.jcc8(0x75, "cpuid_1")
    # leaf 0
    a.db(0xC7, 0x45, 0x2C); a.dd(1)             # EAX = 1
    a.db(0xC7, 0x45, 0x20); a.dd(0)             # unknown vendor
    a.db(0xC7, 0x45, 0x24); a.dd(0)
    a.db(0xC7, 0x45, 0x28); a.dd(0)
    a.jmp32("finish")
    a.label("cpuid_1")
    a.db(0x83, 0xF8, 0x01)              # cmp eax, 1
    a.jcc8(0x75, "cpuid_zero")
    a.db(0xC7, 0x45, 0x2C); a.dd(0x00000400)    # EAX = family 4, unspecified model
    a.db(0xC7, 0x45, 0x20); a.dd(0)             # EBX = 0
    a.db(0xC7, 0x45, 0x28); a.dd(0)             # ECX = 0
    a.db(0xC7, 0x45, 0x24); a.dd(0x00000001)    # EDX = FPU
    a.jmp32("finish")
    a.label("cpuid_zero")
    a.db(0x31, 0xC0)                    # xor eax, eax
    a.db(0x89, 0x45, 0x2C)
    a.db(0x89, 0x45, 0x20)
    a.db(0x89, 0x45, 0x28)
    a.db(0x89, 0x45, 0x24)
    a.jmp32("finish")

    # =========================================================================
    # RDMSR (0F 32) / WRMSR (0F 30)
    # =========================================================================
    a.label("do_rdmsr")
    a.db(0x31, 0xC0)                    # xor eax, eax
    a.db(0x89, 0x45, 0x2C)              # EAX = 0
    a.db(0x89, 0x45, 0x24)              # EDX = 0
    a.label("do_wrmsr")
    a.jmp32("finish")

    # =========================================================================
    # MOV r32, CRn (0F 20 /r) / MOV CRn, r32 (0F 22 /r)
    # =========================================================================
    a.label("do_mov_from_cr")
    a.db(0xAC)                          # lodsb (ModRM)
    a.db(0x25); a.dd(7)                 # and eax, 7 (rm = dest reg)
    a.db(0x31, 0xD2)                    # xor edx, edx (value = 0)
    a.call32("set_reg")
    a.jmp32("finish")

    a.label("do_mov_to_cr")
    a.db(0x46)                          # inc esi (skip ModRM)
    a.jmp32("finish")

    # =========================================================================
    # Multi-byte NOP (0F 1F /0)
    # =========================================================================
    a.label("do_nop_rm")
    a.call32("decode_modrm")            # advances esi past ModRM/SIB/disp
    a.jmp32("finish")

    # =========================================================================
    # CMPXCHG8B m64 (0F C7 /1)
    # =========================================================================
    a.label("do_cmpxchg8b")
    a.db(0x8A, 0x06)                    # mov al, [esi] (peek ModRM)
    a.db(0x88, 0xC2)                    # mov dl, al
    a.db(0xC0, 0xEA, 0x03)              # shr dl, 3
    a.db(0x80, 0xE2, 0x07)              # and dl, 7
    a.db(0x80, 0xFA, 0x01)              # cmp dl, 1
    a.jcc32(0x85, "fallback")           # jne fallback
    a.db(0x3C, 0xC0)                    # cmp al, 0xC0 (mod == 3 invalid)
    a.jcc32(0x83, "fallback")           # jae fallback

    a.call32("decode_modrm")            # edi = EA, esi = next EIP

    # Read 64-bit [edi] into eax (lo), edx (hi) respecting FS/GS override
    a.db(0x80, 0x7D, 0xFD, 0x64)        # cmp byte [ebp-3], 0x64 (FS)
    a.jcc8(0x74, "c8b_rd_fs")
    a.db(0x80, 0x7D, 0xFD, 0x65)        # cmp byte [ebp-3], 0x65 (GS)
    a.jcc8(0x74, "c8b_rd_gs")
    # Probe both ends of the 8-byte operand for write (forces page-in / COW while IF=1
    # without modifying data), then cli so the 64-bit compare-and-swap is strictly atomic!
    a.db(0x80, 0x07, 0x00)              # add byte [edi], 0
    a.db(0x80, 0x47, 0x07, 0x00)        # add byte [edi+7], 0
    a.db(0xFA)                          # cli
    a.db(0x8B, 0x07)                    # mov eax, [edi]
    a.db(0x8B, 0x57, 0x04)              # mov edx, [edi+4]
    a.jmp8("c8b_cmp")
    a.label("c8b_rd_fs")
    a.db(0x9C, 0xFA)                    # pushfd; cli
    a.db(0x66, 0x8B, 0x45, 0x04)        # mov ax, [ebp+4] (saved FS)
    a.db(0x8E, 0xE0)                    # mov fs, ax
    a.db(0x64, 0x8B, 0x07)              # mov eax, fs:[edi]
    a.db(0x64, 0x8B, 0x57, 0x04)        # mov edx, fs:[edi+4]
    a.db(0x50)                          # push eax
    a.db(0x66, 0xB8, 0x30, 0x00)        # mov ax, 0x30
    a.db(0x8E, 0xE0)                    # mov fs, ax
    a.db(0x58, 0x9D)                    # pop eax; popfd
    a.jmp8("c8b_cmp")
    a.label("c8b_rd_gs")
    a.db(0x65, 0x8B, 0x07)              # mov eax, gs:[edi]
    a.db(0x65, 0x8B, 0x57, 0x04)        # mov edx, gs:[edi+4]

    a.label("c8b_cmp")
    a.db(0x3B, 0x45, 0x2C)              # cmp eax, [ebp+0x2C] (saved EAX)
    a.jcc8(0x75, "c8b_ne")
    a.db(0x3B, 0x55, 0x24)              # cmp edx, [ebp+0x24] (saved EDX)
    a.jcc8(0x75, "c8b_ne")

    # Equal: write ECX:EBX to [edi], set ZF=1
    a.db(0x8B, 0x5D, 0x20)              # mov ebx, [ebp+0x20]
    a.db(0x8B, 0x4D, 0x28)              # mov ecx, [ebp+0x28]
    a.db(0x80, 0x7D, 0xFD, 0x64)
    a.jcc8(0x74, "c8b_wr_fs")
    a.db(0x80, 0x7D, 0xFD, 0x65)
    a.jcc8(0x74, "c8b_wr_gs")
    a.db(0x89, 0x1F)                    # mov [edi], ebx
    a.db(0x89, 0x4F, 0x04)              # mov [edi+4], ecx
    a.jmp8("c8b_setzf")
    a.label("c8b_wr_fs")
    a.db(0x9C, 0xFA)                    # pushfd; cli
    a.db(0x66, 0x8B, 0x45, 0x04)        # mov ax, [ebp+4]
    a.db(0x8E, 0xE0)                    # mov fs, ax
    a.db(0x64, 0x89, 0x1F)
    a.db(0x64, 0x89, 0x4F, 0x04)
    a.db(0x66, 0xB8, 0x30, 0x00)        # mov ax, 0x30
    a.db(0x8E, 0xE0)                    # mov fs, ax
    a.db(0x9D)                          # popfd
    a.jmp8("c8b_setzf")
    a.label("c8b_wr_gs")
    a.db(0x65, 0x89, 0x1F)
    a.db(0x65, 0x89, 0x4F, 0x04)
    a.label("c8b_setzf")
    a.db(0x83, 0x4D, 0x38, 0x40)        # or dword [ebp+0x38], 0x40 (ZF=1)
    a.jmp32("finish")

    # Not equal: EDX:EAX = [edi], ZF=0
    a.label("c8b_ne")
    a.db(0x89, 0x45, 0x2C)              # mov [ebp+0x2C], eax
    a.db(0x89, 0x55, 0x24)              # mov [ebp+0x24], edx
    a.db(0x83, 0x65, 0x38, 0xBF)        # and dword [ebp+0x38], ~0x40 (ZF=0)
    a.jmp32("finish")

    # =========================================================================
    # CMOVcc r32, r/m32 (0F 40..4F /r)  cl = 0x40..0x4F
    # =========================================================================
    a.label("do_cmovcc")
    a.db(0x51)                          # push ecx (save opcode 0x40..0x4F)
    a.db(0x0F, 0xB6, 0x1E)              # movzx ebx, byte [esi] (peek ModRM)
    a.db(0x53)                          # push ebx (save ModRM)
    a.call32("decode_modrm")            # edi = EA (or reg idx if CF=1), CF=is_reg
    # Read source operand into edx
    a.jcc8(0x73, "cmov_src_mem")        # jnc cmov_src_mem
    a.db(0x89, 0xF8)                    # mov eax, edi
    a.call32("get_reg")                 # eax = reg val
    a.db(0x89, 0xC2)                    # mov edx, eax
    a.jmp8("cmov_eval")
    a.label("cmov_src_mem")
    a.db(0x80, 0x7D, 0xFD, 0x64)
    a.jcc8(0x74, "cmov_rd_fs")
    a.db(0x80, 0x7D, 0xFD, 0x65)
    a.jcc8(0x74, "cmov_rd_gs")
    a.db(0x8B, 0x17)                    # mov edx, [edi]
    a.jmp8("cmov_eval")
    a.label("cmov_rd_fs")
    a.db(0x9C, 0xFA)                    # pushfd; cli
    a.db(0x66, 0x8B, 0x45, 0x04)        # mov ax, [ebp+4]
    a.db(0x8E, 0xE0)                    # mov fs, ax
    a.db(0x64, 0x8B, 0x17)
    a.db(0x66, 0xB8, 0x30, 0x00)        # mov ax, 0x30
    a.db(0x8E, 0xE0)                    # mov fs, ax
    a.db(0x9D)                          # popfd
    a.jmp8("cmov_eval")
    a.label("cmov_rd_gs")
    a.db(0x65, 0x8B, 0x17)

    a.label("cmov_eval")
    a.db(0x5B)                          # pop ebx (ModRM)
    a.db(0x59)                          # pop ecx (0x40..0x4F)
    a.db(0x83, 0xE1, 0x0F)              # and ecx, 0x0F
    # Evaluate cc in ecx using saved EFLAGS ([ebp+0x38])
    a.db(0x8B, 0x45, 0x38)              # mov eax, [ebp+0x38]
    a.db(0x50)                          # push eax
    # Test condition pair (cc >> 1) by loading saved EFLAGS via push/popfd?
    # Careful: popfd would re-enable IF! Mask out IF (0x200) and TF (0x100)!
    a.db(0x25); a.dd(0xFFFFFCFF)        # and eax, ~0x300
    a.db(0x50)                          # push eax
    a.db(0x9D)                          # popfd  (now CPU flags match saved arithmetic flags!)
    a.db(0x58)                          # pop eax (discard)
    # Test cc via branch table (each entry: setcc al; jmp cmov_apply)
    # Instead, check cc & 0xE -> 8 cases, then XOR with (cc & 1)
    a.db(0x88, 0xC8)                    # mov al, cl
    a.db(0xD0, 0xE8)                    # shr al, 1
    a.db(0x3C, 0x00); a.jcc8(0x75, "cc_1"); a.db(0x0F, 0x90, 0xC0); a.jmp8("cc_done")  # O
    a.label("cc_1")
    a.db(0x3C, 0x01); a.jcc8(0x75, "cc_2"); a.db(0x0F, 0x92, 0xC0); a.jmp8("cc_done")  # B/C
    a.label("cc_2")
    a.db(0x3C, 0x02); a.jcc8(0x75, "cc_3"); a.db(0x0F, 0x94, 0xC0); a.jmp8("cc_done")  # E/Z
    a.label("cc_3")
    a.db(0x3C, 0x03); a.jcc8(0x75, "cc_4"); a.db(0x0F, 0x96, 0xC0); a.jmp8("cc_done")  # BE
    a.label("cc_4")
    a.db(0x3C, 0x04); a.jcc8(0x75, "cc_5"); a.db(0x0F, 0x98, 0xC0); a.jmp8("cc_done")  # S
    a.label("cc_5")
    a.db(0x3C, 0x05); a.jcc8(0x75, "cc_6"); a.db(0x0F, 0x9A, 0xC0); a.jmp8("cc_done")  # P
    a.label("cc_6")
    a.db(0x3C, 0x06); a.jcc8(0x75, "cc_7"); a.db(0x0F, 0x9C, 0xC0); a.jmp8("cc_done")  # L
    a.label("cc_7")
    a.db(0x0F, 0x9E, 0xC0)                                                              # LE

    a.label("cc_done")
    a.db(0x83, 0xE1, 0x01)              # and ecx, 1
    a.db(0x30, 0xC8)                    # xor al, cl
    a.db(0x84, 0xC0)                    # test al, al
    a.jcc32(0x84, "finish")             # jz finish (condition false)
    # Condition true: write edx to dest reg ((ebx >> 3) & 7)
    a.db(0xC1, 0xEB, 0x03)              # shr ebx, 3
    a.db(0x83, 0xE3, 0x07)              # and ebx, 7
    a.db(0x89, 0xD8)                    # mov eax, ebx
    # If 0x66 prefix, merge low 16 bits only
    a.db(0xF6, 0x45, 0xFC, 0x01)        # test byte [ebp-4], 1
    a.jcc8(0x74, "cmov_wr32")
    a.db(0x50)                          # push eax (reg idx)
    a.call32("get_reg")                 # eax = old reg val
    a.db(0x66, 0x89, 0xD0)              # mov ax, dx
    a.db(0x89, 0xC2)                    # mov edx, eax
    a.db(0x58)                          # pop eax (reg idx)
    a.label("cmov_wr32")
    a.call32("set_reg")
    a.jmp32("finish")

    # =========================================================================
    # FINISH (success -> advance EIP, restore, IRETD)
    # =========================================================================
    a.label("finish")
    a.db(0xFA)                          # cli before restoring frame/segments
    a.db(0x89, 0x75, 0x30)              # mov [ebp+0x30], esi (updated EIP)
    a.db(0x89, 0xEC)                    # mov esp, ebp (drop locals)
    a.db(0x0F, 0xA9)                    # pop gs
    a.db(0x0F, 0xA1)                    # pop fs
    a.db(0x07)                          # pop es
    a.db(0x1F)                          # pop ds
    a.db(0x61)                          # popad
    a.db(0xCF)                          # iretd

    # =========================================================================
    # FALLBACK (not emulated -> jump to original KiTrap06+0x472)
    # =========================================================================
    a.label("fallback")
    a.db(0xFA)                          # cli before restoring frame/segments
    a.db(0x89, 0xEC)                    # mov esp, ebp
    a.db(0x0F, 0xA9)                    # pop gs
    a.db(0x0F, 0xA1)                    # pop fs
    a.db(0x07)                          # pop es
    a.db(0x1F)                          # pop ds
    a.db(0x61)                          # popad
    # PC-relative jmp to KiTrap06+0x472
    a.db(0xE9)
    jmp_next = a.pos() + 4
    a.dd(fallback_rel_from_section_start - jmp_next)

    # =========================================================================
    # HELPER: get_reg (in: eax = 0..7; out: eax = saved reg value; preserves ecx,edx,esi,edi)
    # =========================================================================
    a.label("get_reg")
    a.db(0x83, 0xF8, 0x04)              # cmp eax, 4 (ESP)
    a.jcc8(0x74, "get_esp")
    a.db(0xF7, 0xD8)                    # neg eax
    a.db(0x8B, 0x44, 0x85, 0x2C)        # mov eax, [ebp + eax*4 + 0x2C]
    a.db(0xC3)                          # ret
    a.label("get_esp")
    a.db(0xF6, 0x45, 0x34, 0x03)        # test byte [ebp+0x34], 3 (CPL)
    a.jcc8(0x75, "get_uesp")
    a.db(0x8B, 0x45, 0x1C)              # mov eax, [ebp+0x1C]
    a.db(0x83, 0xC0, 0x0C)              # add eax, 0x0C
    a.db(0xC3)
    a.label("get_uesp")
    a.db(0x8B, 0x45, 0x3C)              # mov eax, [ebp+0x3C]
    a.db(0xC3)

    # =========================================================================
    # HELPER: set_reg (in: eax = 0..7, edx = value; preserves esi,edi)
    # =========================================================================
    a.label("set_reg")
    a.db(0x83, 0xF8, 0x04)
    a.jcc8(0x74, "set_esp")
    a.db(0xF7, 0xD8)                    # neg eax
    a.db(0x89, 0x54, 0x85, 0x2C)        # mov [ebp + eax*4 + 0x2C], edx
    a.db(0xC3)
    a.label("set_esp")
    a.db(0xF6, 0x45, 0x34, 0x03)
    a.jcc8(0x74, "set_kesp_nop")
    a.db(0x89, 0x55, 0x3C)              # mov [ebp+0x3C], edx
    a.label("set_kesp_nop")
    a.db(0xC3)

    # =========================================================================
    # HELPER: decode_modrm (in: esi -> ModRM; out: esi -> next instr, edi = EA or reg, CF=1 if reg else 0)
    # =========================================================================
    a.label("decode_modrm")
    a.db(0x31, 0xC0)                    # xor eax, eax
    a.db(0xAC)                          # lodsb (al = modrm)
    a.db(0x89, 0xC1)                    # mov ecx, eax
    a.db(0xC1, 0xE9, 0x06)              # shr ecx, 6   (ecx = mod: 0..3)
    a.db(0x83, 0xE0, 0x07)              # and eax, 7   (eax = rm: 0..7)
    a.db(0x83, 0xF9, 0x03)              # cmp ecx, 3
    a.jcc8(0x75, "dm_mem")
    a.db(0x89, 0xC7)                    # mov edi, eax
    a.db(0xF9)                          # stc (CF=1: register)
    a.db(0xC3)

    a.label("dm_mem")
    a.db(0x31, 0xFF)                    # xor edi, edi (accumulator for EA)
    a.db(0x83, 0xF8, 0x04)              # cmp eax, 4 (SIB?)
    a.jcc8(0x74, "dm_sib")
    # mod==0 && rm==5 -> disp32 only
    a.db(0x85, 0xC9)                    # test ecx, ecx
    a.jcc8(0x75, "dm_base_reg")
    a.db(0x83, 0xF8, 0x05)              # cmp eax, 5
    a.jcc8(0x75, "dm_base_reg")
    a.db(0xAD)                          # lodsd
    a.db(0x89, 0xC7)                    # mov edi, eax
    a.db(0xF8)                          # clc
    a.db(0xC3)

    a.label("dm_base_reg")
    a.call32("get_reg")
    a.db(0x89, 0xC7)                    # mov edi, eax
    a.jmp8("dm_disp")

    a.label("dm_sib")
    a.db(0x31, 0xC0)                    # xor eax, eax
    a.db(0xAC)                          # lodsb (SIB byte)
    a.db(0x50)                          # push eax (save SIB)
    # base = SIB & 7
    a.db(0x83, 0xE0, 0x07)              # and eax, 7
    a.db(0x83, 0xF8, 0x05)              # cmp eax, 5
    a.jcc8(0x75, "dm_sib_breg")
    a.db(0x85, 0xC9)                    # test ecx, ecx (mod == 0?)
    a.jcc8(0x75, "dm_sib_breg")
    # mod==0, base==5 -> disp32 instead of EBP
    a.db(0xAD)                          # lodsd
    a.db(0x01, 0xC7)                    # add edi, eax
    a.jmp8("dm_sib_idx")
    a.label("dm_sib_breg")
    a.call32("get_reg")
    a.db(0x01, 0xC7)                    # add edi, eax

    a.label("dm_sib_idx")
    a.db(0x58)                          # pop eax (SIB)
    a.db(0x89, 0xC2)                    # mov edx, eax
    a.db(0xC1, 0xEA, 0x03)              # shr edx, 3
    a.db(0x83, 0xE2, 0x07)              # and edx, 7 (index)
    a.db(0x83, 0xFA, 0x04)              # cmp edx, 4 (none)
    a.jcc8(0x74, "dm_disp")
    a.db(0x51)                          # push ecx (save mod)
    a.db(0x89, 0xC1)                    # mov ecx, eax
    a.db(0xC1, 0xE9, 0x06)              # shr ecx, 6 (scale 0..3)
    a.db(0x89, 0xD0)                    # mov eax, edx
    a.call32("get_reg")
    a.db(0xD3, 0xE0)                    # shl eax, cl
    a.db(0x01, 0xC7)                    # add edi, eax
    a.db(0x59)                          # pop ecx (restore mod)

    a.label("dm_disp")
    a.db(0x83, 0xF9, 0x01)              # cmp ecx, 1
    a.jcc8(0x75, "dm_disp32")
    a.db(0x0F, 0xBE, 0x06)              # movsx eax, byte [esi]
    a.db(0x46)                          # inc esi
    a.db(0x01, 0xC7)                    # add edi, eax
    a.db(0xF8)                          # clc
    a.db(0xC3)

    a.label("dm_disp32")
    a.db(0x83, 0xF9, 0x02)              # cmp ecx, 2
    a.jcc8(0x75, "dm_done")
    a.db(0xAD)                          # lodsd
    a.db(0x01, 0xC7)                    # add edi, eax
    a.label("dm_done")
    a.db(0xF8)                          # clc
    a.db(0xC3)

    return a.finalize()

