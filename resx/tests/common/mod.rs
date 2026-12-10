//! Public test samples, compiled from `tests/data` on first use.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

/// Path to `<name>.exe`, built from its source in `tests/data` by `build.ps1`.
pub fn sample(name: &str) -> PathBuf {
    static DIRECTORY: OnceLock<PathBuf> = OnceLock::new();
    let directory = DIRECTORY.get_or_init(|| {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| manifest.join("..").join("target"));
        let directory = manifest.join(target).join("test-samples");
        let output = Command::new("powershell")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(manifest.join("tests/data/build.ps1"))
            .arg("-OutDir")
            .arg(&directory)
            .output()
            .expect("failed to launch tests/data/build.ps1");
        assert!(
            output.status.success(),
            "building the test samples failed\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        directory
    });
    let path = directory.join(format!("{name}.exe"));
    assert!(path.is_file(), "sample {} was not built", path.display());
    path
}
