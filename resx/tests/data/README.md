# Public test samples

This directory holds the source of the small Windows programs used by the integration tests and the tested README examples. No binaries are checked in. Each sample reproduces one technique and nothing else, and RESX only reads the compiled files; the tests never run them.

| Source | Purpose | MSVC flags |
| --- | --- | --- |
| `manual_resolver.c` | PEB export walking and XOR-encoded API names (README Example 1) | `/Od /MD` |
| `overlap_probe.asm` | Branch into an x64 instruction to expose an alternate `call` (README Example 2) | `ml64`, linked without a CRT |
| `hash_resolver.c` | ROR13 module and export hashes (README Example 3) | `/O2 /MT /GS-` |
| `anti_tamper.c` | `UpdateProcThreadAttribute` with the isolation (anti-tamper) policy `0x20024`, plus a parent-process control | `/W4 /WX /O2 /GS /guard:cf` |

## Building

`cargo test` builds the samples on first use. To build them by hand, from the repository root on Windows with Visual Studio's C++ workload installed:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File resx\tests\data\build.ps1
```

The executables are written to `target\test-samples`, and samples that are already up to date are skipped. The script finds the x64 MSVC tools through `vswhere`, or uses `cl.exe` from the current Developer PowerShell. Pass `-OutDir <path>` to build elsewhere.

The README output was captured from builds with MSVC 14.52. Those flags reproduce the same code bytes, so the RVAs match. Other compiler versions can move code, which shifts the RVAs in the README; the tests don't check RVAs, except for `overlap_probe`, which is hand-written assembly.

## Samples

`manual_resolver` and `hash_resolver` allocate a page, write a single `RET` byte, change its protection and release it, without calling it. `manual_resolver` also attempts a protected-directory listing, and `hash_resolver` prints only the lengths of the computer and user names.

`overlap_probe` is inert. Its entry point returns zero. The exported `OverlapProbe` has a predictable branch into a 10-byte `mov` carrier, and the alternate stream calls the benign `HiddenTarget`, which also returns zero. It has no imports, network operations, dynamic patching or syscalls.

`anti_tamper` builds a one-entry attribute list and calls `CreateProcessW` on its first argument. It does nothing when started without one.
