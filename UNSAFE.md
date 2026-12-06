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
| `kontor-ffi` | `crates/kontor-ffi/src/c.rs` | The C ABI (D-20): `#[unsafe(no_mangle)] extern "C"` functions that take raw pointers from C, and the boxes and strings they hand back. The UniFFI scaffolding that `uniffi::setup_scaffolding!` and `#[uniffi::export]` generate in `src/lib.rs` is unsafe code too, written by UniFFI, not here. | Each function's `# Safety` section states what the caller guarantees: handles came from the matching constructor and are freed once; strings are NUL-terminated; `(pointer, length)` pairs are readable; out-pointers are null or writable. Nothing is dereferenced without a null check. Miri runs the module's tests nightly; it parses no input beyond UTF-8 checks, which `core::str::from_utf8` does. |
| `kontor-server` | `crates/kontor-server/tests/ffi.rs` | A test that calls the C ABI as a C program would. | It passes what each function's `# Safety` section asks for, and frees each object once, after its last use. Test only, never shipped. |
