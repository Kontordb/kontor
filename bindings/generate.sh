#!/bin/sh
# Builds kontor-ffi and generates the UniFFI bindings for Python, Kotlin and
# Swift next to their wrappers. Run from anywhere; PROFILE=debug for a
# debug build.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
profile=${PROFILE:-release}
flag=--release; [ "$profile" = debug ] && flag=
cargo build $flag --locked -p kontor-ffi -p kontor-server --manifest-path "$root/Cargo.toml"
cargo build --release --locked --manifest-path "$here/uniffi-bindgen/Cargo.toml"
bindgen="$here/uniffi-bindgen/target/release/uniffi-bindgen"
case $(uname) in Darwin) lib=libkontor_ffi.dylib ;; *) lib=libkontor_ffi.so ;; esac
lib="$root/target/$profile/$lib"
"$bindgen" generate --library "$lib" --language python --out-dir "$here/python/kontor"
cp "$lib" "$here/python/kontor/"
"$bindgen" generate --library "$lib" --language kotlin --out-dir "$here/kotlin/src"
swift=$(mktemp -d)
"$bindgen" generate --library "$lib" --language swift --out-dir "$swift"
mkdir -p "$here/swift/Sources/kontor_ffiFFI/include"
cp "$swift/kontor_ffi.swift" "$here/swift/Sources/Kontor/"
cp "$swift/kontor_ffiFFI.h" "$here/swift/Sources/kontor_ffiFFI/include/"
# SwiftPM finds a C module by its include/module.modulemap. The `use` lines
# name Darwin's modules, which other platforms lack.
grep -v '^ *use ' "$swift/kontor_ffiFFI.modulemap" > "$here/swift/Sources/kontor_ffiFFI/include/module.modulemap"
echo '/* SwiftPM builds a C target only if it has a source file. */' > "$here/swift/Sources/kontor_ffiFFI/shim.c"
rm -r "$swift"
