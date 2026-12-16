# Public PE sample study

RESX 2.5.1 was tested against public Windows PE specimens. Commands ran in an AppContainer with zero capabilities, using `--no-pdb --no-headers`. Each file was read as data. The sample executables were never launched.

## Results

| Sample | SHA-256 | Observed RESX output |
| --- | --- | --- |
| [al-khaser x64 v1.1.0](https://github.com/ayoubfaouzi/al-khaser/releases/tag/v1.1.0) | `0CD8A40FF7CEEF9C1368446D6EAD91549681E88FDFA0F9F5A63C03FE38420BAF` | Reports a PEB loader-list walk at RVA `0x1EB2`, a trap-flag sequence at `0x2B47`, CPUID and timestamp instructions, and a TLS callback at `0xDDE0`. These are static findings. |
| [Corkami `normal.exe`](https://github.com/corkami/pocs/blob/6d277c83efdceb6916ee8c6efe6ff0639cc6193f/PE/normal.asm) | `E91E6C6673D13EF0EFD5AF5091F6C5BD5B55895C71CDD7AE23CA0E1B10E1A700` | Recovers `kernel32.dll!ExitProcess` and `msvcrt.dll!printf` despite the import directory's declared size of zero. |
| [Corkami `tls_obfuscation.exe`](https://github.com/corkami/pocs/blob/6d277c83efdceb6916ee8c6efe6ff0639cc6193f/PE/tls_obfuscation.asm) | `161D2C4B8CAB7D080ECC63B8F11F9A24DAC5FDB3EF7B1E614503D1AC5E37FA78` | Recovers five declared TLS callback addresses, including misleading entries. Reports invalid callback references as an anomaly. Recovers `ExitProcess` and `printf`. |
| [Corkami `imports_bogusIAT.exe`](https://github.com/corkami/pocs/blob/6d277c83efdceb6916ee8c6efe6ff0639cc6193f/PE/imports_bogusIAT.asm) | `58F5AE820861C905F40986A46E5DF155635BD8774BDD9CA5176632C0B7CE4357` | Recovers `ExitProcess` and `printf` from the lookup tables despite bogus names in the IAT. |
| [Corkami `delayimports.exe`](https://github.com/corkami/pocs/blob/6d277c83efdceb6916ee8c6efe6ff0639cc6193f/PE/delayimports.asm) | `0FC4CB0620F95BDD624F2C78EEA4D2B59594244C6671CF249526ADF2F2CB71EC` | Recovers three standard `kernel32.dll` imports. Reports the delay-import descriptor as invalid and does not recover its `printf` entry. |
| [LloydLabs API hashing example](https://github.com/LloydLabs/Windows-API-Hashing/tree/92a473f979ea180f33ff8addc51521e34772ba8f) | `171A4C8662FB5A303B926E6A124F0BDEB07721800D1C9B51F21C70F8594D38EC` | Reports a manual export-table walk but does not identify the SuperFastHash resolver or recover the hashed `MessageBoxA` and `Beep` calls. |

The Corkami specimens expose import or TLS directory RVAs with a declared size of zero. RESX 2.5.0 discarded these directories. Version 2.5.1 reads file-backed bytes with bounded descriptor and callback traversal. The al-khaser output is unchanged by this fix.

The LloydLabs executable was built from the linked public source with MSVC `/O2` on x64. Its source uses SuperFastHash for API lookup. The compiler warned about a wide-string argument passed to the ANSI `LoadLibrary` macro. Runtime behavior of this specimen was not tested. Al-khaser also has one computed-at-runtime API name that RESX leaves unresolved. These examples show where manual review remains necessary.

## Reproduce

Obtain the files from the linked public projects and verify the hashes above. Use an isolated environment with internet access blocked for the analysis process.

```powershell
resx behavior .\al-khaser_x64.exe --json --no-pdb --no-headers
resx peinfo .\tls_obfuscation.exe --json --no-pdb --no-headers
resx iat .\imports_bogusIAT.exe --json --no-pdb --no-headers
resx behavior .\lloydlabs-api-hash.exe --json --no-pdb --no-headers
```

RESX reports static evidence and confidence. Instructions such as CPUID and RDTSC can support several purposes; their presence alone does not establish anti-debug behavior. The `delayimports.exe` descriptor remains an unresolved case.
