# CPUID boot tests

Validation on 2026-12-17 using a full ISO built from this CPUID change, including
the fix that retains bootmgr's PE certificate-table metadata.

| CPU | Native CPUID indicator | Observed endpoint | Result |
| --- | --- | --- | --- |
| Intel i486DX2, 66.67 MHz | 0 | [Windows 7 Setup dialog](tests/boot/dx2-setup.png) | Passed; capture saved 16:43 UTC |
| Intel DX4, 100 MHz | `0x483` | [Windows 7 Setup dialog](tests/boot/dx4-setup.png) | Passed; capture saved 16:53 UTC |

Setup was observed by approximately 15 minutes after the DX2 cold start and
9 minutes after the DX4 cold start. Speed limits/fast-forward and host load
varied, so these timings are observation bounds, not benchmarks.

## Configuration and media

- Pinned local 86Box 6.0 build 9001 (`IDEfix` build), interpreter, Shuttle
  HOT-433A with Award 4.51PG BIOS,
  256 MiB RAM, S3 Trio64 PCI, ATAPI DVD and an isolated blank sparse IDE disk.
  The local build includes the earlier UMC IDE PCI-enumeration correction.
- Emulator executable SHA-256:
  `c0c07afc0a175bf6b192113b46d22e978c65362ececd9d3563ee83fe1d173af8`.
- Same full ISO in both CPU profiles, SHA-256:
  `8ce48d017b14cee6d16e09fb5737e04d059458b634d40642c523989db3b7bdb2`.
- Full build of `boot.wim` and all five `install.wim` images, with default WIM
  slimming, using the Python CLI and portable 7-Zip 26.06.
- The build input ISO was reconstructed from a preserved original DVD file
  inventory and cached files. All eight preserved extracted input hashes,
  including pristine SP1 x86 WIMs/loaders/BCD, were checked before copying.
  Its ISO container layout is not claimed identical to the original DVD.
- Both output WIMs passed wimlib metadata/data verification. The six boot-critical
  ISO files were read back and matched the build outputs byte for byte.

Read-only runtime checks tied observations to the exact process creation time
and emulator hash. They verified the native CPUID gate and its interpreter code
bytes. In both CPUs, the loaded kernel hook and emulator code also matched the tested
binary (excluding the changing synthetic TSC counter), and bugcheck data was
all zero during those kernel observations. The CPU/emulator gate was never
modified to add CPUID. [Machine-readable results](tests/boot/results.json)
include the tested media/code hashes and the selected guest CPU settings.

## Boot failure found and fixed

The first section-injection implementation removed bootmgr's certificate-table
metadata and stopped with `0xc0000098` before WIM loading. Controlled native-DX4
tests used the same WIM and minimal ISO tree:

1. Upstream bootmgr loaded the WIM and reached the kernel.
2. The new bootmgr reproduced `0xc0000098`.
3. Retaining the original certificate blob and directory entry, with the same
   CPUID helper, loaded the WIM and reached the kernel.

The production fix preserves the blob at an aligned end-of-file location and
updates its directory entry. A synthetic PE regression test checks this without
distributing Microsoft binaries. Retaining this metadata does not restore a
valid Authenticode signature after binary edits.

A separate initial build with a relative work directory produced nested WIM
updates because the builder changes working directory. That artifact was never
booted. Reproduction used absolute paths, for example:

```text
python patch_win7_486_nonacpi.py C:\media\source.iso C:\lab\patched.iso --7z C:\tools\7zip\7z.exe --work-dir C:\lab\work --keep-work
```

The first mixed DX4/DX2 run was excluded from the final CPU results after a
manual CPU change. Final profiles used independent cold boots and the same ISO.

## Scope

These are boot-to-Setup tests in an emulator. They do not establish completion
of a clean installation, installed-system desktop stability, compatibility with
every 486 board, or physical-hardware support. No Microsoft binaries/ISOs,
private RAM dumps, or host paths are included in the published evidence.
