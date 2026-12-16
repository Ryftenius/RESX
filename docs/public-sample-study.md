# Public PE sample study

RESX 2.5.2 was tested against public Windows PE specimens. Commands ran in an AppContainer with zero capabilities, using `--no-pdb --no-headers`. Each file was read as data. The sample executables were never launched.

## Results

| Sample | SHA-256 | Observed RESX output |
| --- | --- | --- |
| [al-khaser x64 v1.1.0](https://github.com/ayoubfaouzi/al-khaser/releases/tag/v1.1.0) | `0CD8A40FF7CEEF9C1368446D6EAD91549681E88FDFA0F9F5A63C03FE38420BAF` | Reports a PEB loader-list walk at RVA `0x1EB2`, a trap-flag sequence at `0x2B47`, CPUID and timestamp instructions, and a TLS callback at `0xDDE0`. These are static findings. |
| [Corkami `normal.exe`](https://github.com/corkami/pocs/blob/6d277c83efdceb6916ee8c6efe6ff0639cc6193f/PE/normal.asm) | `E91E6C6673D13EF0EFD5AF5091F6C5BD5B55895C71CDD7AE23CA0E1B10E1A700` | Recovers `kernel32.dll!ExitProcess` and `msvcrt.dll!printf` despite the import directory's declared size of zero. |
| [Corkami `tls_obfuscation.exe`](https://github.com/corkami/pocs/blob/6d277c83efdceb6916ee8c6efe6ff0639cc6193f/PE/tls_obfuscation.asm) | `161D2C4B8CAB7D080ECC63B8F11F9A24DAC5FDB3EF7B1E614503D1AC5E37FA78` | Recovers five declared TLS callback addresses, including misleading entries. Reports invalid callback references as an anomaly. Recovers `ExitProcess` and `printf`. |
| [Corkami `imports_bogusIAT.exe`](https://github.com/corkami/pocs/blob/6d277c83efdceb6916ee8c6efe6ff0639cc6193f/PE/imports_bogusIAT.asm) | `58F5AE820861C905F40986A46E5DF155635BD8774BDD9CA5176632C0B7CE4357` | Recovers `ExitProcess` and `printf` from the lookup tables despite bogus names in the IAT. |
| [Corkami `delayimports.exe`](https://github.com/corkami/pocs/blob/6d277c83efdceb6916ee8c6efe6ff0639cc6193f/PE/delayimports.asm) | `0FC4CB0620F95BDD624F2C78EEA4D2B59594244C6671CF249526ADF2F2CB71EC` | `resx iat` recovers three standard `kernel32.dll` imports and delayed `msvcrt.dll!printf` at IAT RVA `0x1140`. It labels the delay descriptor's mixed VA/RVA addressing. Strict PE validation still warns on the malformed descriptor. |
| [LloydLabs API hashing example](https://github.com/LloydLabs/Windows-API-Hashing/tree/92a473f979ea180f33ff8addc51521e34772ba8f) | `171A4C8662FB5A303B926E6A124F0BDEB07721800D1C9B51F21C70F8594D38EC` | Reports SuperFastHash API resolution: `user32.dll!MessageBoxA` from hash `0x8B2A35F2` with indirect call at RVA `0x10AC`, and `kernel32.dll!Beep` from `0xBE01F6EF` with call at `0x10CD`. |

The Corkami specimens expose import or TLS directory RVAs with a declared size of zero. RESX 2.5.0 discarded these directories. Version 2.5.1 reads file-backed bytes with bounded descriptor and callback traversal. The al-khaser output is unchanged by this fix.

Version 2.5.1 reported the LloydLabs export walk but left the two hashed targets unnamed; it also missed the Corkami delay import. Version 2.5.2 inverts SuperFastHash over an export dictionary, then links names to indirect calls when at least two stack-stored hashes share an inferred pointer-field spacing and pass through an export walker. No sample hashes, API names, or fixed field offsets are hard-coded. The delay-import reader tries the descriptor's declared address form first and accepts the alternate form only for file-backed, structurally valid fields. [PE format documentation](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) defines the RVA-based bit and legacy VA form.

The LloydLabs executable was built from the linked public source with MSVC `/O2` on x64. The compiler warned about a wide-string argument passed to the ANSI `LoadLibrary` macro. Its runtime behavior was not tested. RESX still leaves one computed-at-runtime API name in al-khaser unresolved. Hash-table recovery currently covers the corroborated x64 stack-table pattern and does not imply support for every hash algorithm or storage layout.

The LloydLabs behavior output also retains an unlinked `#2` ordinal candidate at RVA `0x10BA`. The source passes `2` as a table-entry count to `resolve_init`; that candidate is not evidence of an ordinal API call. The two named indirect calls above are separate, corroborated results.

## Output excerpts and checks

The following fields are selected from the captured RESX 2.5.2 JSON output. The table above identifies each input by SHA-256; the commands below reproduce the reports.

**LloydLabs API hashing.** The two named records have indirect call sites. The unlinked `#2` record does not:

```jsonl
{"api":"MessageBoxA","api_source":"SuperFastHash hash 0x8B2A35F2","module":"user32.dll","call_sites":["0x000010AC"],"site":"0x00001029"}
{"api":"Beep","api_source":"SuperFastHash hash 0xBE01F6EF","module":"kernel32.dll","call_sites":["0x000010CD"],"site":"0x0000104F"}
{"api":"#2","api_source":"ordinal","call_sites":[],"site":"0x000010BA"}
```

The linked source uses SuperFastHash in an export walk and passes a count of `2` to `resolve_init`. This source check supports the two named mappings and identifies the `#2` output as a false positive. It does not establish support for other hashing layouts.

**Corkami mixed delay import.** `resx iat --json` recovers a name and flags the addressing anomaly:

```json
{"dll":"msvcrt.dll","imports":[{"name":"printf","slot_rva":"0x00001140"}],"mixed_addressing":true}
```

`resx peinfo --json` also reports `directory-validation: warn` with the detail `Directory 13: delay import VA is outside image addressing`. Recovery is a static analysis result, not evidence that the Windows loader accepts this descriptor.

**Corkami zero-size import directory.** `normal.exe` declares a valid import RVA and size zero. The bounded reader in RESX 2.5.2 reports:

```json
[
  {"dll":"kernel32.dll","imports":[{"name":"ExitProcess","slot_rva":"0x000010D0"}]},
  {"dll":"msvcrt.dll","imports":[{"name":"printf","slot_rva":"0x000010D8"}]}
]
```

RESX 2.5.0 returned an empty import list for this directory shape. The current output demonstrates the fix for this specimen; it does not measure performance or accuracy against another analyzer.

## Reproduce

Obtain the files from the linked public projects and verify the hashes above. Use an isolated environment with internet access blocked for the analysis process.

```powershell
resx behavior .\al-khaser_x64.exe --json --no-pdb --no-headers
resx peinfo .\tls_obfuscation.exe --json --no-pdb --no-headers
resx iat .\imports_bogusIAT.exe --json --no-pdb --no-headers
resx behavior .\lloydlabs-api-hash.exe --json --no-pdb --no-headers
resx iat .\delayimports.exe --json --no-pdb --no-headers
```

RESX reports static evidence and confidence. Instructions such as CPUID and RDTSC can support several purposes; their presence alone does not establish anti-debug behavior. Recovering a name from the malformed delay descriptor does not establish that Windows would load it successfully.
