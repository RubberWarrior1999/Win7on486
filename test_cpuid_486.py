"""Execute generated CPUID code with explicit ID-bit / CPUID hardware models.

Developer dependency only: python -m pip install unicorn==2.1.4
Run: python -m unittest -v test_cpuid_486
These tests do not claim a complete Windows boot or real-hardware validation.
"""

import itertools
import struct
import unittest
from unittest.mock import patch

from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import (
    UC_CPU_X86_486, UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX,
    UC_X86_REG_EDX, UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP,
    UC_X86_REG_ESP, UC_X86_REG_EIP, UC_X86_REG_EFLAGS,
)

import x86_emu_486 as emu
from cpuid_patcher import patch_pe_cpuid_for_486

REGS = (UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
        UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP)
START, STACK, STOP = 0x100000, 0x200000, 0x300000
ID = 1 << 21
LEAVES = (0, 1, 2, 0x40000000, 0x80000000, 0xFFFFFFFF)


def machine(code, start=START):
    u = Uc(UC_ARCH_X86, UC_MODE_32)
    u.ctl_set_cpu_model(UC_CPU_X86_486)
    u.mem_map(start, (len(code) + 4095) & ~4095)
    u.mem_write(start, bytes(code))
    u.mem_map(STACK, 0x10000)
    u.mem_map(STOP, 4096)
    u.mem_write(STACK + 0x8000, struct.pack("<I", STOP))
    u.reg_write(UC_X86_REG_ESP, STACK + 0x8000)
    return u


class CpuidTests(unittest.TestCase):
    def test_guarded_helper(self):
        # Fixed ID=0 and fixed ID=1 both mean it cannot be toggled.
        for exists, leaf, flags, maximum, vendor in itertools.product(
            (False, True), LEAVES, (2, 0x647, 2 | ID, 0x647 | ID),
            (0, 1, 7), (b"GenuineIntel", b"AuthenticAMD"),
        ):
            with self.subTest(exists=exists, leaf=hex(leaf), flags=hex(flags),
                              maximum=maximum, vendor=vendor):
                u = machine(emu.build_cpuid_486())
                before = (leaf, 0x11223344, 0x55667788, 0xAABBCCDD,
                          0x12345678, 0x87654321, 0x10203040)
                for reg, value in zip(REGS, before):
                    u.reg_write(reg, value)
                u.reg_write(UC_X86_REG_EFLAGS, flags)
                queries = []
                previous_popfd = False
                ebx, edx, ecx = struct.unpack("<III", vendor)

                def trace(u, address, size, _):
                    nonlocal previous_popfd
                    if previous_popfd and not exists:
                        f = u.reg_read(UC_X86_REG_EFLAGS)
                        u.reg_write(UC_X86_REG_EFLAGS, (f & ~ID) | (flags & ID))
                    raw = bytes(u.mem_read(address, size))
                    previous_popfd = raw == b"\x9d"
                    if raw == b"\x0f\xa2":
                        self.assertTrue(exists, "CPUID executed with fixed ID")
                        query = u.reg_read(UC_X86_REG_EAX)
                        queries.append(query)
                        self.assertIn(query, (0, 1))
                        values = ((maximum, ebx, ecx, edx) if query == 0 else
                                  (0x421, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF))
                        for reg, value in zip(REGS, values):
                            u.reg_write(reg, value)
                        u.reg_write(UC_X86_REG_EIP, address + 2)

                u.hook_add(UC_HOOK_CODE, trace)
                u.emu_start(START, STOP, count=1000)
                expected = (0, 0, 0, 0)
                expected_queries = []
                if exists and leaf <= 1:
                    expected_queries = [0]
                    if leaf == 0:
                        expected = (min(maximum, 1), ebx, ecx, edx)
                    elif maximum:
                        expected = (0x421, 0, 0, 1)
                        expected_queries.append(1)
                self.assertEqual(tuple(u.reg_read(r) for r in REGS), expected + before[4:])
                self.assertEqual(queries, expected_queries)
                self.assertEqual(u.reg_read(UC_X86_REG_EFLAGS), flags)
                self.assertEqual(u.reg_read(UC_X86_REG_ESP), STACK + 0x8004)
                self.assertEqual(u.reg_read(UC_X86_REG_EIP), STOP)

    def test_kernel_fallback_frame(self):
        # Capture assembler labels to execute the CPUID dispatch body emitted
        # by the full backend. Windows segment loading/IRETD is outside scope.
        labels = {}
        original = emu.Asm.finalize

        def capture(a):
            labels.update(a.labels)
            return original(a)

        with patch.object(emu.Asm, "finalize", capture):
            code = emu.build_ud_emulator(0x8000)
        for base, leaf in itertools.product((START, START + 0x400000), LEAVES):
            with self.subTest(base=hex(base), leaf=hex(leaf)):
                u = machine(code, base)
                frame = STACK + 0x4000
                before = bytearray(b"\xA5" * 0x40)
                struct.pack_into("<I", before, 0x2C, leaf)
                u.mem_write(frame, bytes(before))
                u.reg_write(UC_X86_REG_EBP, frame)
                u.reg_write(UC_X86_REG_ESI, 0x1234567A)  # already advanced past 0F A2
                u.emu_start(base + labels["do_cpuid"], base + labels["finish"], count=100)
                expected = bytearray(before)
                values = ((1, 0, 0, 0) if leaf == 0 else
                          (0x400, 0, 0, 1) if leaf == 1 else (0, 0, 0, 0))
                for off, value in zip((0x2C, 0x20, 0x28, 0x24), values):
                    struct.pack_into("<I", expected, off, value)
                self.assertEqual(bytes(u.mem_read(frame, len(expected))), bytes(expected))
                self.assertEqual(u.reg_read(UC_X86_REG_ESI), 0x1234567A)
                self.assertEqual(u.reg_read(UC_X86_REG_EIP), base + labels["finish"])

    def test_unsupported_image_is_unchanged(self):
        data = bytearray(b"not a supported PE")
        before = bytes(data)
        with self.assertRaisesRegex(RuntimeError, "Unsupported CPUID loader image"):
            patch_pe_cpuid_for_486(data)
        self.assertEqual(bytes(data), before)


if __name__ == "__main__":
    unittest.main()
