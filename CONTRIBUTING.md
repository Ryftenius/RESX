# Contributing

RESX performs static analysis of Windows binaries. Use the [issue tracker](https://github.com/Ryftenius/RESX/issues) for bugs and feature requests. Check for duplicates first.

**Report vulnerabilities and sample-triggered crashes, hangs, or resource exhaustion privately.** Follow the [security policy](SECURITY.md) and open a [private security advisory](https://github.com/Ryftenius/RESX/security/advisories/new).

## AI policy

- AI assistance is permitted. A human contributor must review, understand, and defend every change, including its behavior on hostile input.
- Autonomous agent submissions are rejected. Maintainers may close them without notice.
- Write your own PR descriptions and replies. For machine translations, quote the translation and include the original below it.
- Quote and label AI excerpts. Explain why they matter and give your own assessment.

Policy references ([x64dbg](https://github.com/x64dbg/x64dbg/blob/development/CONTRIBUTING.md#ai-policy), [Zed](https://github.com/zed-industries/zed/blob/35eaeb94a7e5e9dcd7384df4bd21f01c30a38a09/CONTRIBUTING.md#ai-policy)).

## Build and test

Read the [architecture](docs/architecture.md) and [security policy](SECURITY.md) before changing code. See the [build setup](README.md#build-the-cli) for prerequisites.

```powershell
cargo build -p resx --release
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

## Code rules

- Treat every sample as hostile. Use checked readers and section mappings. Bound loops and allocations. Preserve missing bytes as unknown. Prevent samples from triggering host file reads or code execution.
- Give each finding a location, confidence, and source. Report what static analysis establishes. Leave unknowns explicit.
- Keep analysis out of CLI commands. Define options in `resx/src/cli/args.rs`. Preserve renamed flags as hidden aliases.
- Within a [JSON schema version](docs/json-schemas.md), add optional fields only. Preserve existing field representations and report truncation.
- Cover behavior changes with tests. Update the affected docs and record user-facing changes in [CHANGELOG.md](CHANGELOG.md).

## Pull requests

Fork RESX and branch from `main`. Use scoped conventional commits, such as `fix(resolution): recover encoded export lookups`. Run the checks above. In the PR, state what changed, why, how you validated it, and which fixtures it uses.

## Issue reports

- **Bugs.** Include the exact command, `resx --version`, Windows build, expected and actual behavior, and relevant JSON output. Share only safe, redistributable samples. Keep live malware out of public issues.
- **Debug reports.** Use `--debug-report <REPORT.ZIP>`. Leave `--debug-report-include-target` off for public reports. It adds the target bytes.
- **Features.** Give a concrete Windows static-analysis use case, the behavior RESX misses, and the expected output.
- **Triage.** Reproduce reports, request missing details, and confirm fixes. Record the RESX version and Windows build.

## Fixtures and examples

- Keep each fixture inert and focused on one behavior. Exclude payloads, networking, persistence, and system changes. If testing executable memory, write only a `RET` and leave it uncalled. Print counts or lengths in place of collected data.
- Submit redistributable [fixture source](resx/tests/data/README.md) and document build flags. Build without PDBs unless the test covers symbols. Add a CLI integration test under `resx/tests/` that asserts the relevant `--json` evidence.
- For README examples, give exact commands, tool versions, observed output, and limits. Use default analysis settings for tool comparisons.
