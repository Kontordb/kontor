//! `unsafe-check`: `unsafe_code` is denied workspace-wide, and every
//! attribute that relaxes it must be registered in `UNSAFE.md` (D-68).
//!
//! The scan finds attributes (`#[...]` or `#![...]`, over as many lines as
//! they take) that mention `unsafe_code` without denying or forbidding it,
//! including inside `cfg_attr`. An attribute that starts after other code
//! on its line evades it, so review still applies.

use crate::host::SourceFile;

/// Returns one message per violation, empty if the register matches the
/// code.
pub fn check(register: &str, sources: &[SourceFile]) -> Vec<String> {
    let listed = registered_paths(register);
    let mut violations = Vec::new();
    let mut exempted: Vec<&str> = Vec::new();

    for file in sources {
        for (line_no, attribute) in attributes(&file.contents) {
            if !relaxes_unsafe_code(&attribute) {
                continue;
            }
            if listed.iter().any(|p| p == &file.path) {
                exempted.push(&file.path);
            } else {
                violations.push(format!(
                    "{}:{line_no}: `{attribute}` is not registered in UNSAFE.md",
                    file.path,
                ));
            }
        }
    }

    for path in &listed {
        if !exempted.contains(&path.as_str()) {
            violations.push(format!(
                "UNSAFE.md: `{path}` is registered but has no unsafe_code exception; \
                 remove the entry"
            ));
        }
    }
    violations
}

/// The attributes that start lines, each with the number of its first
/// line, and its lines joined by spaces.
fn attributes(contents: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut open: Option<(usize, String, usize)> = None;
    for (line_no, line) in (1_usize..).zip(contents.lines()) {
        let line = line.trim();
        let (start, mut text, mut depth) = match open.take() {
            Some((start, text, depth)) => (start, text + " " + line, depth),
            None if line.starts_with("#[") || line.starts_with("#![") => {
                (line_no, line.to_owned(), 0)
            }
            None => continue,
        };
        for c in line.chars() {
            match c {
                '[' | '(' => depth = depth.saturating_add(1),
                ']' | ')' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        if depth == 0 {
            found.push((start, core::mem::take(&mut text)));
        } else {
            open = Some((start, text, depth));
        }
    }
    found.extend(open.map(|(start, text, _)| (start, text)));
    found
}

fn relaxes_unsafe_code(attribute: &str) -> bool {
    attribute.contains("unsafe_code")
        && !attribute.contains("deny(")
        && !attribute.contains("forbid(")
}

/// File paths in the second column of the register's table rows, written
/// in backticks.
fn registered_paths(register: &str) -> Vec<String> {
    register
        .lines()
        .filter_map(|line| line.trim().strip_prefix('|'))
        .filter_map(|row| row.split('|').nth(1))
        .filter_map(|cell| cell.trim().strip_prefix('`')?.strip_suffix('`'))
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY: &str = "| Crate | File | Reason | Invariants |\n|---|---|---|---|\n";
    const ONE: &str = "| Crate | File | Reason | Invariants |\n|---|---|---|---|\n\
                       | kontor-x | `crates/x/src/ffi.rs` | FFI | pointers valid |\n";

    fn src(path: &str, contents: &str) -> SourceFile {
        SourceFile {
            path: path.into(),
            contents: contents.into(),
        }
    }

    #[test]
    fn clean_tree_passes() {
        let files = [src("crates/x/src/lib.rs", "fn f() {}\n")];
        assert!(check(EMPTY, &files).is_empty());
    }

    #[test]
    fn unregistered_allow_fails() {
        let files = [src("crates/x/src/lib.rs", "#![allow(unsafe_code)]\n")];
        assert_eq!(check(EMPTY, &files).len(), 1);
    }

    #[test]
    fn unregistered_cfg_attr_and_expect_fail() {
        let files = [src(
            "crates/x/src/lib.rs",
            "#[cfg_attr(feature = \"x\", allow(unsafe_code))]\n  #[expect(unsafe_code, reason = \"r\")]\n",
        )];
        assert_eq!(check(EMPTY, &files).len(), 2);
    }

    #[test]
    fn attributes_over_several_lines_count() {
        let files = [src(
            "crates/x/src/lib.rs",
            "fn f() {}\n#![expect(\n    unsafe_code,\n    reason = \"r\"\n)]\nfn g() {}\n",
        )];
        let v = check(EMPTY, &files);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(
            v.first()
                .is_some_and(|m| m.starts_with("crates/x/src/lib.rs:2:")),
            "{v:?}"
        );
        let files = [src(
            "crates/x/src/lib.rs",
            "#![deny(\n    unsafe_code\n)]\n",
        )];
        assert!(check(EMPTY, &files).is_empty());
    }

    #[test]
    fn deny_and_forbid_pass() {
        let files = [src(
            "crates/x/src/lib.rs",
            "#![forbid(unsafe_code)]\n#[deny(unsafe_code)]\n",
        )];
        assert!(check(EMPTY, &files).is_empty());
    }

    #[test]
    fn registered_allow_passes() {
        let files = [src("crates/x/src/ffi.rs", "#![allow(unsafe_code)]\n")];
        assert!(check(ONE, &files).is_empty());
    }

    #[test]
    fn stale_entry_fails() {
        let files = [src("crates/x/src/ffi.rs", "fn f() {}\n")];
        assert_eq!(check(ONE, &files).len(), 1);
    }

    #[test]
    fn header_and_separator_rows_are_not_paths() {
        assert!(registered_paths(EMPTY).is_empty());
        assert_eq!(registered_paths(ONE), ["crates/x/src/ffi.rs"]);
    }
}
