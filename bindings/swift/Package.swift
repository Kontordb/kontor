// swift-tools-version:5.9
// Kontor for Swift, over the UniFFI interface of kontor-ffi. Run
// bindings/generate.sh first: it builds the library and generates
// Sources/Kontor/kontor_ffi.swift and Sources/kontor_ffiFFI.
import PackageDescription
import Foundation

let root = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
let library = root.appendingPathComponent("target/release/libkontor_ffi.a").path
#if os(macOS)
let system = ["-framework", "Security", "-framework", "CoreFoundation"]
#else
let system = ["-ldl", "-lm", "-lpthread"]
#endif

let package = Package(
    name: "Kontor",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [.library(name: "Kontor", targets: ["Kontor"])],
    targets: [
        .target(name: "kontor_ffiFFI"),
        .target(
            name: "Kontor",
            dependencies: ["kontor_ffiFFI"],
            linkerSettings: [.unsafeFlags([library] + system)]
        ),
        .testTarget(name: "KontorTests", dependencies: ["Kontor"]),
    ]
)
