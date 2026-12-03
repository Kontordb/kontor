//! `no-std`: every crate whose root is `#![no_std]` builds for targets that
//! have no `std` at all, so neither it nor any dependency can reach the OS
//! (spec doc 08 §2, doc 13 §3 item 3).

use crate::host::SourceFile;

/// Targets without `std`: an embedded MCU and the bare WASM target.
pub const TARGETS: [&str; 2] = ["thumbv7em-none-eabi", "wasm32-unknown-unknown"];

/// Names of the packages whose `src/lib.rs` declares `#![no_std]`.
pub fn packages(libs: &[SourceFile], manifests: &[SourceFile]) -> Vec<String> {
    libs.iter()
        .filter(|lib| lib.contents.lines().any(|l| l.trim() == "#![no_std]"))
        .filter_map(|lib| lib.path.strip_suffix("src/lib.rs"))
        .filter_map(|dir| {
            let manifest_path = format!("{dir}Cargo.toml");
            let manifest = manifests.iter().find(|m| m.path == manifest_path)?;
            package_name(&manifest.contents)
        })
        .collect()
}

/// The `name` in a manifest's `[package]` section.
fn package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_package = line == "[package]";
        } else if in_package && let Some(value) = line.strip_prefix("name") {
            let value = value.trim_start().strip_prefix('=')?.trim();
            return Some(value.strip_prefix('"')?.strip_suffix('"')?.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, contents: &str) -> SourceFile {
        SourceFile {
            path: path.into(),
            contents: contents.into(),
        }
    }

    #[test]
    fn finds_no_std_packages_by_manifest_name() {
        let libs = [
            file("crates/a/src/lib.rs", "//! A.\n#![no_std]\n"),
            file("crates/b/src/lib.rs", "//! B uses std.\n"),
        ];
        let manifests = [
            file("crates/a/Cargo.toml", "[package]\nname = \"kontor-a\"\n"),
            file("crates/b/Cargo.toml", "[package]\nname = \"kontor-b\"\n"),
        ];
        assert_eq!(packages(&libs, &manifests), ["kontor-a"]);
    }

    #[test]
    fn name_outside_package_section_is_ignored() {
        let manifest = "[lib]\nname = \"wrong\"\n[package]\nname = \"right\"\n";
        assert_eq!(package_name(manifest).as_deref(), Some("right"));
    }
}
