# Win7on486

Patch a standard **Windows 7 SP1 x86** installation ISO so it can **install and run on an Intel i486 processor and non-ACPI (legacy BIOS) hardware** — tested end-to-end in 86Box (Intel iDX4-100, SiS 496 Soyo 4SAW2, 256 MB RAM) and QEMU (`-machine pc,acpi=off -cpu 486 -m 256`).

![Windows 7 Ultimate SP1 running on an Intel iDX4 486](screenshot.jpg)

---

## Requirements

- **Windows** host (uses `ntdll.dll` LZNT1 compression for `bootmgr`)
- **Python 3.11+** (standard library only — no third-party `pip` packages)
- **7-Zip** (`7z.exe`) installed for ISO extraction and WIM updates (no Administrator privileges required)
- An unmodified **Windows 7 SP1 x86** ISO (`en_windows_7_with_sp1_x86.iso`)

The CPUID loader patches currently accept the reviewed **6.1.7601.17514**
`bootmgr.exe` payload and `winload.exe` only. Other loader hashes are rejected
before CPUID edits; see [CPUID compatibility](CPUID-COMPATIBILITY.md).

The CPUID integration was cold-boot tested to the Windows Setup dialog on
DX2 without native CPUID and DX4 with native CPUID: [boot evidence](BOOT-TESTS.md).

## Usage

```
python patch_win7_486_nonacpi.py "path\to\en_windows_7_with_sp1_x86.iso" "path\to\win7_sp1_x86_486_nonacpi.iso"
```

### Optional Flags

| Flag | Description |
| --- | --- |
| `--boot-only` | Only extract/patch boot files and `sources\boot.wim` (fast ~115 MiB WinPE/Setup test ISO). |
| `--no-slim-boot-wim` | Keep all original files in `sources\boot.wim` (uses ~38 MiB more RAM in WinPE). |
| `--7z <path>` | Explicit path to `7z.exe` if not in `PATH` or `C:\Program Files\7-Zip\7z.exe`. |
| `--work-dir <path>` | Use a specific working directory instead of a temporary folder. |
| `--keep-work` | Keep extracted working files after building the ISO. |

---

## How It Works

Windows 7 SP1 x86 requires a Pentium-class CPU (`CMPXCHG8B`, `RDTSC`, `CPUID`, `RDMSR`/`WRMSR`, `CR4`, `CMOVcc`), an ACPI-compliant BIOS, and at least 512 MB of RAM for Setup. `Win7on486` patches `boot.wim`, `install.wim`, `bootmgr`, `etfsboot.com`, and `sources\winsetup.dll` automatically:

### 1. i486 CPU Support (`x86_emu_486.py`, `pe_patcher.py`)
- **CPUID before the kernel handler** (`cpuid_patcher.py`): Adds guarded queries to the three reviewed CPUID sites in each of `bootmgr.exe` and `winload.exe`. The helper tests whether EFLAGS.ID can change before executing CPUID, restores the caller's flags, and returns zero results when CPUID is unavailable. Native leaf 0 keeps the vendor with the maximum basic leaf capped at 1; native leaf 1 keeps the signature with only FPU advertised. Unsupported leaves return zeros. The kernel's CPUID `#UD` fallback reports an unspecified family-4 CPU with an unknown vendor and FPU only, without inventing an Intel DX4 identity. [Scope and validation](CPUID-COMPATIBILITY.md).
- **`bootmgr` & `winload.exe`**: Decompresses `bootmgr`'s embedded LZNT1 `BMCI` payload via `ntdll!RtlDecompressBuffer`, replaces all `RDTSC` (`0F 31`) instructions in executable sections with `NOP NOP` (avoiding recursive `#UD` traps on real 486 CPUs that spam `H` down the screen), fixes `BlpTimeInitialize` to a 1 MHz fallback frequency, bypasses `ImgpValidateImageHash` (`0xc0000428`), updates both the inner `bootmgr.exe` and outer `MZ/PE` wrapper (`0x5BF0`) checksums, and recompresses via `ntdll!RtlCompressBuffer`.
- **`ntoskrnl.exe` & `ntkrnlpa.exe`**:
  - Bypasses the `KiInitializeKernel` `CMPXCHG8B`/`RDTSC` check (`BugCheck 0x5D: UNSUPPORTED_PROCESSOR`).
  - Injects a position-independent `.i486` PE section hooked into `KiTrap06` (`#UD`) that emulates `RDTSC`, `CMPXCHG8B` (with `LOCK`/`FS:`/`GS:`/SIB/displacement), `CPUID`, `RDMSR`/`WRMSR`, `MOV CR4`, `CMOVcc`, and multi-byte `NOP` (`0F 1F`) for both kernel mode (Ring 0) and user mode (Ring 3).
  - Reserves a 128-byte kernel stack cushion (`sub esp, 0x80`) so `KiTrap0E` (`#PF`) does not misclassify paged-out user memory accesses as trap-exit faults (`STOP 0x7F, 0x0F`), loads kernel `FS = 0x30` + `sti` when the faulting context had `IF = 1`, and write-probes both ends of 8-byte `CMPXCHG8B` operands before executing the compare-and-swap atomically under `cli`.
- **Force PIC HAL**: Patches `winload!OslpDetermineKernelHal` to load `halacpi.dll` (8259A PIC HAL) instead of `halmacpi.dll` (APIC HAL), since 486 CPUs have no Local APIC (`STOP 0x5C`).

### 2. Non-ACPI Legacy BIOS Support (`nonacpi_patcher.py`)
- **Synthetic ACPI 1.0 Tables in `winload.exe`**: Hooks `winload!PcatpGetRsdp`'s failure exit so that *only* when the real BIOS has no ACPI RSDP, it allocates a persistent `LoaderFirmwarePermanent` (`0xD000000F`) physical page and populates minimal ACPI 1.0 tables (`RSDP`, `RSDT`, `FADT`, `FACS`, `DSDT`).
- **Legacy ISA/Onboard Devices in DSDT**: Exposes `PCI0` (`PNP0A03`), `IDE0` (`PNP0600`, `_UID 0`, `Primary_IDE_Channel`, `0x1F0`/`0x3F6`/IRQ 14), `IDE1` (`PNP0600`, `_UID 1`, `Secondary_IDE_Channel`, `0x170`/`0x376`/IRQ 15), PS/2 keyboard (`PNP0303`), PS/2 mouse (`PNP0F13`), PIC (`PNP0000`), PIT (`PNP0100`), and RTC (`PNP0B00`) so inbox `atapi.sys` detects onboard ISA/VLB IDE HDDs and CD-ROM drives.
- **`halacpi.dll`**: Hooks `READ_PORT_ULONG` so reads from port `0` (`HalpCurrentTimePort == 0` on non-ACPI hardware) return a monotonic 24-bit counter instead of hanging in `KeStallExecutionProcessor` / `HalpPmTimerTickCountStall`.
- **`drivers\acpi.sys` (and `DriverStore\FileRepository\acpi.inf_*\acpi.sys`)**: 1-byte relocation-safe patch (`75` → `EB`) in `ACPIEnableInitializeACPI` so `acpi.sys` treats ACPI mode as already active when `PM1a_CNT_BLK == 0` and `SMI_CMD == 0`. Also patched inside `DriverStore` so Phase 2 (`windeploy`) PnP does not overwrite it with an unpatched copy (`STOP 0xA5 (0x11, 0x6)`).

### 3. Legacy BIOS Boot, Setup RAM Bypass & Low-RAM WinPE (`iso_builder.py`, `pe_patcher.py`, `patch_win7_486_nonacpi.py`)
- **Award 4.50G/4.51PG El Torito Compatibility**: Converts `boot\etfsboot.com` from 4 KB (8 sectors) to 2 KB (4 sectors = 1 CD sector), sets explicit `load_segment=0x07C0` and `load_sectors=4`, and builds a pure-Python ISO-9660 + Joliet image with strict breadth-first (BFS) Type-L/Type-M Path Tables.
- **Setup RAM Requirement Bypass**: Relocation-safe patch in `winsetup.dll!Callback_Engine_ValidateSystemRequirements` bypassing the 512 MB (376 MB) minimum RAM check in both `boot.wim` and ISO `sources\winsetup.dll`.
- **WinPE `boot.wim` Slimming**: Removes Image 1 (base WinPE), WinRE (`sources\recovery`), WMI (`wbem`), `winsxs\Backup` and CBS hardlink mirrors (`x86_microsoft-windows-*`), `ntkrnlpa.exe` (unused on 486), `bootres.dll`, unused `Boot\*` folders, and unused enterprise RAID/SCSI/FC/NIC DriverStore packages — shrinking `boot.wim` from ~149.6 MiB down to **~111.6 MiB** (~38 MiB RAM saved in WinPE) while keeping `dism.exe` and all `Start=0` boot drivers intact.

---

## Known Issues & Quirks

- **CPU-Z Clock Speed Readout**: Tools that measure CPU frequency using `RDTSC` (such as CPU-Z showing `209738.97 MHz` in the screenshot) will report a bogus speed because the `#UD` emulator increments a synthetic 64-bit counter by `0x100` on each `RDTSC` trap rather than tracking real wall-clock cycles.
- **Minimum RAM**: While Setup's 512 MB check is bypassed and `boot.wim` is slimmed to ~112 MiB, **256 MB RAM** is still the practical minimum for running Windows 7 Setup (192 MB runs out of memory in `setup.exe` with `0xE0000100`).
- **QEMU PCI IDE Resource Conflict**: On QEMU's default `-machine pc,acpi=off`, the synthetic DSDT ISA `IDE0`/`IDE1` entries (`0x1F0`/`0x170`) conflict with QEMU's PCI PIIX3 IDE controller, so QEMU won't see the CD-ROM/HDD in WinPE (though WinPE boots cleanly). On real/emulated 486 boards without a PCI IDE controller detected by `pci.sys` (such as 86Box `Soyo 4SAW2`), `IDE0`/`IDE1` is what makes HDD and CD-ROM detection work.
- **Performance**: Because `CMPXCHG8B`, `RDTSC`, `CPUID`, and `CMOVcc` trap into `#UD` and are emulated in software, boot and installation on a real or 100%-speed-emulated i486 takes patience.
- **No ACPI Power Management / No PAE / No SSE**: As expected on an i486 non-ACPI system, software requiring SSE/SSE2/MMX/PAE will not run, and shutdown will show the legacy safe-to-power-off state rather than ACPI soft power-off.

---

## Project Structure

- `patch_win7_486_nonacpi.py` — Main CLI entry point orchestrating ISO extraction, WIM patching/slimming, `bootmgr`/`etfsboot.com` patching, and ISO rebuilding.
- `x86_emu_486.py` — Tiny x86 assembler and position-independent 32-bit `#UD` emulator for `.i486`.
- `pe_patcher.py` — PE32 section injector, checksum calculator, and binary patches (`ntoskrnl`, `winload`, `bootmgr`, `winsetup.dll`).
- `nonacpi_patcher.py` — Minimal ACPI 1.0/AML table builder and non-ACPI patches for `winload.exe`, `halacpi.dll`, and `acpi.sys`.
- `iso_builder.py` — Pure-Python ISO-9660 + Joliet + El Torito bootable ISO builder.

