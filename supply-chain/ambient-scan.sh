#!/usr/bin/env bash
# A mechanical check for the no-ambient-authority criterion (audits.toml).
#
#   supply-chain/ambient-scan.sh <crate source directory>...
#
# Prints, for each crate, "clean" or the lines that match. It searches the Rust
# sources, the build script included, for the ways a crate reaches outside the
# values it is given: files, sockets, processes, the environment, threads,
# clocks, randomness, global mutable state, foreign functions and inline
# assembly. It is no review: code can do these things in ways it does not
# recognize, through macros, or through other crates. A crate it passes is a
# crate in which nobody needs to look for the obvious.
set -euo pipefail

patterns=(
  # Files, sockets, processes and the environment.
  'std::(fs|net|process|env)\b'
  '\b(fs|env|process|net)::[a-z_]+\('
  '\b(File|OpenOptions|DirBuilder|TcpStream|TcpListener|UdpSocket|UnixStream|UnixListener|Command)\b'
  # Threads, clocks and randomness.
  'std::thread\b|\bthread::(spawn|sleep|Builder)\b|thread_local!'
  '\b(SystemTime|Instant)::now\b'
  '\b(getrandom|OsRng|ThreadRng|thread_rng)\b'
  # Global mutable state.
  '\bstatic\s+mut\b'
  '\bstatic\s+[A-Z_0-9]+\s*:\s*[^=]*(Atomic|Mutex|RwLock|Cell|OnceCell|OnceLock|Lazy|LazyLock)'
  'lazy_static!|once_cell::'
  # Foreign functions, system calls and inline assembly.
  '\bextern\s+"(C|system|C-unwind)"\s*\{'
  '#\[link\b'
  '\blibc::'
  '\b(asm|global_asm)!'
  '\bsyscall\b'
)
joined=$(IFS='|'; echo "${patterns[*]}")

for dir in "$@"; do
  name=$(basename "$dir")
  hits=$(rg --no-heading -n -g '*.rs' -g '!tests/**' -g '!benches/**' -g '!examples/**' \
    -e "$joined" "$dir" 2>/dev/null | sed "s|^$dir/||" || true)
  if [[ -z "$hits" ]]; then
    echo "$name clean"
  else
    echo "$name $(printf '%s\n' "$hits" | wc -l) matches"
    printf '%s\n' "$hits" | head -20 | sed 's/^/    /' || true
  fi
done
