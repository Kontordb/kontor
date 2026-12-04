# Supply chain

Dependencies are vetted with `cargo-vet` (spec doc 08 §4, D-69). Core
crates require `safe-to-deploy` plus Kontor's `no-ambient-authority`
criterion (`audits.toml`) for every dependency.

Audits are imported from Mozilla, Google, the Bytecode Alliance, Zcash, and
ISRG (`config.toml`). None of them certifies `no-ambient-authority`, so
every third-party crate is currently an **exemption**: a recorded,
unaudited backlog, not an approval. The backlog must be audited before the
first external security review (M1 exit, spec doc 07).

Notes for the audit:

- Exempted crates whose note says "Never built" need no audit while that
  holds. They sit behind cfgs no Kontor build sets: libcrux's `cfg(hax)`
  verification dependencies and `cfg(valgrind_ct_test)` tooling (bindgen,
  clang-sys, regex, wasm-bindgen, and others). cargo-vet cannot exclude
  them; cargo-deny does, through its target list. Those
  marked "Not reviewed" are the audit backlog: their notes say what each
  crate does, why it is here and who publishes it, and nothing more.
- `libcrux-platform` links `libc` for CPU-feature detection, a runtime
  query of the host. With the portable backend it should be unused; confirm
  that.
- `rand` and `rand_core` are pulled in by `libcrux-traits` with no
  features: traits only, no OS randomness. Kontor passes all randomness
  explicitly (D-99).
- `proc-macro-error2` (RUSTSEC-2026-0173, unmaintained) is reachable only
  through `cfg(hax)` and is never built.
