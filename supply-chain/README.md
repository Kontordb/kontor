# Supply chain

Dependencies are vetted with `cargo-vet` (spec doc 08 §4, D-69). Core
crates require `safe-to-deploy` plus Kontor's `no-ambient-authority`
criterion (`audits.toml`) for every dependency.

Audits are imported from Mozilla, Google, the Bytecode Alliance, Zcash, and
ISRG (`config.toml`). None of them certifies `no-ambient-authority`. What
counts besides those audits:

- **Trusted publishers** (`audits.toml`, `[[trusted]]`): for `safe-to-deploy`
  only, publishers that those organizations trust. Nobody at Kontor reviewed
  their crates.
- **`ambient-scan.sh`**: a script that searches a crate's sources for files,
  sockets, processes, the environment, threads, clocks, randomness, global
  mutable state, foreign functions and inline assembly. Where it finds none,
  `audits.toml` records an audit for `no-ambient-authority` whose `who` is
  the script. That is a mechanical check, not a review: code can do these
  things in ways it does not recognize.

- **Agent reviews** (`agent-reviews.md`): AI agents reviewed the riskiest
  crates, and others tried to disprove what they found. They are not audits
  and record no criterion; what they found is fixed or written down there.

Everything else is an **exemption**: a recorded, unaudited backlog, not an
approval. Each exemption lists only the criteria still missing. The backlog
must be audited before the first external security audit, which ends M2
(spec doc 07, D-243). `cargo vet suggest` ranks it by size; the largest are aws-lc-sys
(2.1 million lines, mostly generated bindings), ring, libc, openmls,
fiat-crypto and syn.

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
