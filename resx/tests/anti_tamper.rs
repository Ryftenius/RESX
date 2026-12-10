#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const RULE: &str = "process-isolation-anti-tamper-policy";

fn anti_tamper_findings(path: &Path) -> Vec<Value> {
    let output = Command::new(env!("CARGO_BIN_EXE_resx"))
        .arg("behavior")
        .arg(path)
        .args(["--json", "--no-pdb", "--no-headers", "--quiet"])
        .output()
        .expect("failed to start RESX");
    assert!(
        output.status.success(),
        "RESX failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("invalid RESX JSON");
    report["behavior"]["findings"]
        .as_array()
        .expect("missing findings")
        .iter()
        .filter(|finding| finding["rule"] == RULE)
        .cloned()
        .collect()
}

/// `anti_tamper.exe` calls UpdateProcThreadAttribute twice: once with 0x20024 and
/// a 28-byte policy, once with PROC_THREAD_ATTRIBUTE_PARENT_PROCESS.
#[test]
fn isolation_policy_attribute_is_reported_only_at_its_call_site() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/anti_tamper.exe");
    let findings = anti_tamper_findings(&fixture);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let evidence = findings[0]["evidence"].to_string();
    assert!(evidence.contains("0x20024"), "{evidence}");
    assert!(evidence.contains("cbSize = 28"), "{evidence}");
}

/// cmd.exe builds attribute lists for ordinary attributes only.
#[test]
fn ordinary_attribute_lists_are_not_reported() {
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    let cmd = PathBuf::from(system).join(r"System32\cmd.exe");
    assert!(anti_tamper_findings(&cmd).is_empty());
}
