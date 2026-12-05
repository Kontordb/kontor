# Agent reviews of dependencies

These are reviews by AI agents, not audits (D-243). Nobody at Kontor has read
these crates, and `audits.toml` records no criterion for them. The crates stay
exemptions in `config.toml`.

On 2026-12-05 three agents reviewed the dependencies where a defect or a
supply-chain attack would do the most harm. They looked for native code,
build scripts, unsafe code, parsing of untrusted input, and authority beyond
the crate's purpose. Each looked first at how Kontor uses its crates. Two
other agents then tried to disprove each finding. They were given the claims
but not the reasoning, and they reproduced each one with a build or a test.

| Group | Crates and versions |
|-------|---------------------|
| Native and build time | aws-lc-sys 0.47.0, aws-lc-rs 1.19.0, cc 1.12.0, cmake 0.1.58, blake3 1.8.9 |
| Post-quantum and MLS | libcrux-ml-kem 0.0.12, libcrux-ml-dsa 0.0.12, libcrux-sha3 0.0.12, libcrux-platform 0.0.4, libcrux-intrinsics 0.0.10, openmls 0.9.2, tls_codec 0.5.0 |
| TLS and classical | rustls 0.23.48, rustls-webpki 0.103.17, curve25519-dalek 5.1.0, ed25519-dalek 3.0.0, chacha20poly1305 0.11.0, getrandom 0.4.3 and 0.2.17, zeroize 1.9.2, libc 0.2.191 |

## Fixed

1. **The build took the build machine's AWS-LC** (aws-lc-sys). Unless told
   not to, its build script looks for an installed AWS-LC through
   `OPENSSL_DIR` or pkg-config. If it finds one, it compiles that
   installation's Rust bindings into the crate and links its library. The
   skeptic made a fake installation that the build picked up.
   `.cargo/config.toml` now sets `AWS_LC_SYS_USE_SYSTEM=0`.
2. **Prebuilt objects on Windows** (aws-lc-sys, through rustls). Without
   nasm, a Windows x86_64 build links 26 prebuilt objects. The skeptic
   counted them and matched their symbols, but did not check their bytes.
   `AWS_LC_SYS_PREBUILT_NASM=0` now makes a Windows build need nasm.
3. **SIMD code where Kontor documents portable code** (libcrux). The build
   scripts turn on AVX2 code on every x86_64 build, and NEON on every
   aarch64 build, whatever the Cargo features say. A debugger showed ML-KEM
   decapsulation and ML-DSA verification running the AVX2 code. With
   `LIBCRUX_DISABLE_SIMD256=1` and `LIBCRUX_DISABLE_SIMD128=1`, now set in
   `.cargo/config.toml`, they run the portable code, as spec doc 09 §8 says.
   The AVX2 code looked sound; the point is the documented choice.
4. **Expiring key packages could split a group** (openmls). OpenMLS checks a
   new member's key package against each member's own clock, as that member
   follows the change, and this check cannot be turned off. The applicant
   chooses the lifetime. A member that followed after the lifetime ended, or
   whose clock was off, refused the change that the others had made. A test
   with a shifted clock showed the split. Now every key package, the
   founder's included, lasts from 0 to `u64::MAX`, and admins and members
   refuse packages that do not (`kontor-mls`).
5. **The same entropy made different changes** (openmls). OpenMLS encrypts to
   a large group's members in parallel on rayon's threads, and each encryption
   draws from the device's entropy in whatever order the threads run. With six
   members, 9 runs in 10 differed. Together with lifetimes read from the
   clock (item 4), this broke D-99. `kontor-mls` now runs changes on a rayon
   pool with one thread. A test makes a group of six five times; without the
   pool it fails every time.
6. **A small-order key could be a TLS identity** (Kontor's use of
   AWS-LC through rustls). AWS-LC checks Ed25519 handshake signatures without
   rejecting the 8 keys of small order. For those keys, anyone can make a
   signature that verifies for every message. Such a key was no device unless
   an operator listed it with `--client`. Now `kontor-host-std` refuses these
   keys as identities, and `--client` and `--node` refuse them too.

## Recorded, not changed

- **aws-lc-sys** reads `OPENSSL_ia32cap` or `OPENSSL_armcap` at run time. They
  can turn CPU features off. Turning on a feature the CPU lacks makes it abort
  at start, except in two corner cases. Whoever sets a server's environment
  has more power than this already.
- **blake3**'s build script runs the C compiler to probe flags, even with
  `pure`. Nothing it compiles is used. Its `no-ambient-authority` exemption
  says so.
- **curve25519-dalek** chooses its AVX2 or AVX-512 backend at run time, after
  checking the CPU. The libcrux settings do not affect it. Its unsafe code is
  confined to those backends and looked sound.
- **libcrux-intrinsics**' public wrappers read and write through raw pointers
  and check lengths only in debug builds. Every call on Kontor's paths
  passes slices of exact length. With the portable code (item 3), Kontor no
  longer reaches them.
- **OpenMLS** drops a change it cannot process (`kontor-mls`, `process`). This
  is by design, since members ignore changes that are not valid. It also
  hides a member that has fallen out of step.
- **Bounds that are Kontor's own**: a message on a Kontor link can be
  256 MiB, and a node accepts 1,024 connections. A peer that sends that much
  can make a node hold a great deal of memory. In witness mode, one seed
  signs both TLS handshakes and cosignatures; their messages have different
  fixed prefixes.
- **Not found**: an unsound wrapper in aws-lc-rs on Kontor's path; a
  problem in rustls's configuration as Kontor uses it (TLS 1.3 only, the
  hybrid group only, pinned keys, handshake signatures checked); a missing
  FIPS 203 or 204 input check in libcrux; unbounded allocation in tls_codec.

The agents' working notes are not kept. What they showed is above.
