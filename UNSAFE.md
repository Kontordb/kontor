# Unsafe code register

`unsafe_code` is denied across the workspace (spec doc 08 §3, D-68). A file
may relax that only if it is listed here. `cargo xtask unsafe-check` fails
on any `allow`, `expect`, or `warn` of `unsafe_code` in a file not listed,
and on any entry whose file no longer has one.

Each entry also needs:

- a `// SAFETY:` comment on every unsafe block (enforced by
  `clippy::undocumented_unsafe_blocks`);
- Miri coverage of the module, run nightly, and fuzzing where it parses
  input.

| Crate | File | Reason | Invariants relied upon |
|-------|------|--------|------------------------|
| `kontor-lints` | `lints/src/lib.rs` | `#[unsafe(no_mangle)]` on `register_lints`, the entry point dylint looks up by name. No unsafe blocks. | The symbol name is unique within the lint library, which only dylint loads. Tooling only, never shipped; no Miri or fuzzing applies. |
