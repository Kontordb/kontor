//! `lints-check`: every package in the workspace inherits the Defended Rust
//! lint baseline (doc 08 §7) and does not override it.

use crate::host::SourceFile;

/// Returns one message per violation, empty if every manifest complies.
pub fn check(manifests: &[SourceFile]) -> Vec<String> {
    let mut violations = Vec::new();
    for manifest in manifests {
        if !is_package(&manifest.contents) || is_fuzz_root(manifest) {
            continue;
        }
        let mut in_lints = false;
        let mut inherits = false;
        for line in manifest.contents.lines().map(str::trim) {
            if line.starts_with('[') {
                in_lints = line == "[lints]";
                if line.starts_with("[lints.") {
                    violations.push(format!(
                        "{}: `{line}` overrides the workspace lints; change \
                         [workspace.lints] in the root Cargo.toml instead",
                        manifest.path
                    ));
                }
            } else if in_lints && is_workspace_true(line) {
                inherits = true;
            }
        }
        if !inherits {
            violations.push(format!(
                "{}: missing `[lints] workspace = true`",
                manifest.path
            ));
        }
    }
    violations
}

/// `fuzz/` is its own workspace (cargo-fuzz needs nightly and libFuzzer),
/// so it cannot inherit the root lints. Its code is test harness only and
/// never ships.
fn is_fuzz_root(manifest: &SourceFile) -> bool {
    manifest.path.starts_with("fuzz/")
        && manifest
            .contents
            .lines()
            .any(|line| line.trim() == "[workspace]")
}

fn is_package(manifest: &str) -> bool {
    manifest.lines().any(|line| line.trim() == "[package]")
}

fn is_workspace_true(line: &str) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "workspace=true"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_fuzz_workspace_is_exempt() {
        let m = SourceFile {
            path: "fuzz/Cargo.toml".into(),
            contents: "[package]\nname = \"f\"\n[workspace]\n".into(),
        };
        assert!(check(&[m]).is_empty());
        let m = SourceFile {
            path: "fuzz/Cargo.toml".into(),
            contents: "[package]\nname = \"f\"\n".into(),
        };
        assert_eq!(check(&[m]).len(), 1);
    }

    fn manifest(contents: &str) -> SourceFile {
        SourceFile {
            path: "crates/x/Cargo.toml".into(),
            contents: contents.into(),
        }
    }

    #[test]
    fn inheriting_package_passes() {
        let m = manifest("[package]\nname = \"x\"\n\n[lints]\nworkspace = true\n");
        assert!(check(&[m]).is_empty());
    }

    #[test]
    fn workspace_root_is_skipped() {
        let m = manifest("[workspace]\nmembers = []\n");
        assert!(check(&[m]).is_empty());
    }

    #[test]
    fn missing_lints_fails() {
        let m = manifest("[package]\nname = \"x\"\n");
        assert_eq!(check(&[m]).len(), 1);
    }

    #[test]
    fn workspace_true_elsewhere_does_not_count() {
        let m = manifest("[package]\nname = \"x\"\n[dependencies]\nworkspace = true\n");
        assert_eq!(check(&[m]).len(), 1);
    }

    #[test]
    fn override_fails() {
        let m = manifest(
            "[package]\nname = \"x\"\n[lints]\nworkspace = true\n[lints.rust]\nunsafe_code = \"allow\"\n",
        );
        assert_eq!(check(&[m]).len(), 1);
    }
}
