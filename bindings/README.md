# Bindings

Kontor for Python, Go, Kotlin and Swift (spec doc 17 W13, D-20, D-61). Each
is a thin wrapper over `crates/kontor-ffi`: Go over its C ABI, the others
over its UniFFI interface. JavaScript and TypeScript in a browser use the
engine itself, built for WebAssembly (`crates/kontor-web`, W14):
`wasm-bindgen` writes its JavaScript and TypeScript declarations, and
`web/passkey.js` makes and unlocks the passkey that a device's keys are
sealed under (D-91).

| Language | Directory | Over | Test |
|----------|-----------|------|------|
| Python | `python/kontor` | UniFFI | `python/test_walkthrough.py` |
| Go | `go` | the C ABI, through cgo | `go/kontor_test.go` |
| Kotlin (JVM) | `kotlin/src/kontor` | UniFFI, through JNA | `kotlin/test/Walkthrough.kt` |
| Kotlin (Android) | `kotlin/android`, a Gradle library | UniFFI, through JNA | `kotlin/android/src/androidTest`, on an emulator |
| Swift | `swift` (a Swift package) | UniFFI | `swift/Tests` |
| JavaScript, TypeScript | `crates/kontor-web`, `web` | WebAssembly | `crates/kontor-web/src/tests.rs`, in Chrome |

Each test of the four over `kontor-ffi` runs the same walkthrough
(`WALKTHROUGH.md`) against a real node; the browser's tests cover storage,
keys and the link to a node.

## Building

`generate.sh` builds `kontor-ffi` and the programs in release mode, then
generates the UniFFI code for Python, Kotlin and Swift next to each
wrapper (that code is not committed). It builds UniFFI's generator from
`uniffi-bindgen/`, at the version `kontor-ffi` uses, outside the workspace.
Go needs no generated code: it links `target/release/libkontor_ffi.a`.

## Testing

`with-domain.py` starts a storage node, sets up a device with the `kontor`
program, runs a command with the device's directory in `KONTOR_DIR`, and
stops the node:

```text
bindings/generate.sh
cd bindings/python && ../with-domain.py --bin ../../target/release -- python3 -m unittest test_walkthrough
cd bindings/go && ../with-domain.py --bin ../../target/release -- go test ./...
JNA=/path/to/jna.jar bindings/with-domain.py --bin target/release -- bindings/kotlin/run-test.sh
cd bindings/swift && ../with-domain.py --bin ../../target/release -- swift test
```

The CI's `bindings` job runs all four on every push.
