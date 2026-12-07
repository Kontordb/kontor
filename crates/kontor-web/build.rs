//! The engine's futures nest deep: give WebAssembly's stack room, as the
//! native engine's threads have (32 MiB there; the browser's builds are
//! release builds, whose frames are smaller).

#[expect(
    clippy::disallowed_methods,
    reason = "a build script learns its target from Cargo"
)]
fn main() {
    let wasm = std::env::var("CARGO_CFG_TARGET_ARCH").is_ok_and(|a| a == "wasm32");
    if wasm {
        println!("cargo:rustc-link-arg=-zstack-size=16777216");
    }
}
