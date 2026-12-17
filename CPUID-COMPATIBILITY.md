# CPUID compatibility

CPUID handling is split between boot-time direct queries and the kernel's
existing invalid-opcode handler. A kernel handler cannot protect instructions
executed before that handler is installed.

## Boot-time queries

`cpuid_patcher.py` detours three reviewed CPUID sites in each loader to a
position-independent helper in a read/execute `.cpuid` section. It accepts
these pristine Windows 7 SP1 x86 6.1.7601.17514 images by SHA-256:

| Image | SHA-256 |
| --- | --- |
| Decompressed `bootmgr.exe` payload | `9fb2640c7dfa492a50d3c79e0447028d8a94aac94cc5ab63a68b594d608729b3` |
| `winload.exe` | `1a516bc932b16ae132cc8a59791abd28b3b343f94b522e2491409dc689c4c8d4` |

The CPUID patch must run before other loader edits. Unknown hashes are rejected
without changing the supplied buffer. Adding support for another loader needs
an instruction, branch-target and relocation review for that image.

The helper toggles EFLAGS.ID (bit 21), reads it back, and restores the original
flags before issuing any native CPUID. If the bit is fixed, all four result
registers are zero and no native CPUID is executed. It preserves ESI, EDI,
EBP, ESP and the caller's EFLAGS, including arithmetic flags, DF and IF.

When native CPUID exists:

- Leaf 0 preserves the native vendor and caps the maximum basic leaf at 1.
- Leaf 1 is queried only if the native maximum permits it; it preserves the
  signature, clears EBX/ECX, and masks EDX to FPU only.
- Other leaves return zeros, including extended and hypervisor leaves.

The detours replay complete displaced instructions after the helper returns,
including the original stack-relative load. They use only relative branches
and require no new base relocations. This policy applies to the patched loader
queries; it does not intercept native CPUID elsewhere in the running system.

The `bootmgr.exe` certificate-table blob is retained at an aligned end-of-file
location, and its directory entry is updated after adding the section. Removing
that metadata caused `0xc0000098` before WIM loading in the initial DX4 boot
test; retaining it with the same CPUID helper allowed boot to reach the kernel.
The existing binary edits change the signed image, so this does not restore a
valid Authenticode signature.

## Kernel fallback

For a CPUID instruction that reaches the existing kernel `#UD` backend:

| Input EAX | Output EAX | Output EBX | Output ECX | Output EDX |
| --- | --- | --- | --- | --- |
| 0 | 1 | 0 | 0 | 0 |
| 1 | `0x00000400` | 0 | 0 | 1 (FPU) |
| Any other leaf | 0 | 0 | 0 | 0 |

This describes the existing x87-equipped 486 target. It does not identify an
actual manufacturer/model, add native CPUID to the CPU, or claim 486SX support.
The caller's saved flags are untouched by the CPUID dispatch body. The existing
trap entry, instruction decoder and return path are retained.

## Validation

Developer tests require Unicorn, separately from the standard-library-only
ISO builder:

```text
python -m pip install unicorn==2.1.4
python -m unittest -v test_cpuid_486
```

The tests execute generated 486 machine code. Fixed/toggleable ID behavior and
native CPUID results are explicit hardware models:

- 288 helper cases: fixed ID initially zero or one, native CPUID, Intel/AMD
  vendor results, basic maximum 0/1/7, six leaves, and caller flags including
  DF/IF/arithmetic flags.
- 12 kernel dispatch cases at two load addresses: exact saved-frame results,
  untouched saved flags/other frame bytes, and preserved decoded next EIP.
- Unknown-image rejection without modifying the input buffer.
- A synthetic PE regression verifies that the bootmgr certificate blob and
  directory entry survive section injection, without Microsoft test binaries.

Local integration checks also executed 72 detour cases on the two pinned
Microsoft loader images at two load addresses. They compared registers,
EFLAGS and ESP against the displaced instructions with the expected CPUID
results, checked relocation overlap and incoming branch targets, and ran the
remaining upstream loader patches. The Windows LZNT1 bootmgr round trip and
both inner/outer PE checksums passed. Microsoft binaries are not included.

A full ISO build passed WIM integrity and ISO readback checks. Independent
cold boots of that ISO reached the Windows Setup language/time/keyboard dialog
on both non-CPUID DX2 and native-CPUID DX4. Read-only checks verified the native
indicators and the loaded kernel hook/code. See [boot evidence](BOOT-TESTS.md)
for the pinned emulator build, configurations, hashes, screenshots and limits.
Standalone instruction tests do not establish every Windows segment/IRETD
transition, and emulator boots do not establish physical-hardware support.
Earlier installed-desktop evidence from the separate Windows 7/486 research
used a different patch stack.

The ID guard and conservative fallback are adapted from the Windows 7/486
research by [RubberWarrior1999](https://github.com/RubberWarrior1999/windows7-486),
specifically its `cpu.py` and `global_ud.py` implementations.
