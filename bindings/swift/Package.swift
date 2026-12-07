// swift-tools-version:5.9
// Kontor for Swift, over the UniFFI interface of kontor-ffi. Run
// bindings/generate.sh first: it builds the library and generates
// Sources/Kontor/kontor_ffi.swift and Sources/kontor_ffiFFI.
import PackageDescription
import Foundation

let root = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
func library(_ target: String) -> String {
    root.appendingPathComponent("target/\(target)release/libkontor_ffi.a").path
}
let apple = ["-framework", "Security", "-framework", "CoreFoundation"]
// The host's build for macOS and Linux; for iOS, the simulator's (`cargo
// build --release --target aarch64-apple-ios-sim -p kontor-ffi`), which the
// tests run on. Apps on devices link an XCFramework from a release.
let linking: [LinkerSetting] = [
    .unsafeFlags([library("")] + apple, .when(platforms: [.macOS])),
    .unsafeFlags([library("aarch64-apple-ios-sim/")] + apple, .when(platforms: [.iOS])),
    .unsafeFlags([library(""), "-ldl", "-lm", "-lpthread"], .when(platforms: [.linux])),
]

let package = Package(
    name: "Kontor",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [.library(name: "Kontor", targets: ["Kontor"])],
    targets: [
        .target(name: "kontor_ffiFFI"),
        .target(
            name: "Kontor",
            dependencies: ["kontor_ffiFFI"],
            linkerSettings: linking
        ),
        .testTarget(name: "KontorTests", dependencies: ["Kontor"]),
    ]
)
