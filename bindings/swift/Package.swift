// swift-tools-version: 5.9
// The Swift binding of the Phi data core: the C ABI, the host schema types and
// an account session with an event loop and a snapshot cache. It is built and
// tested from the core revision it belongs to (scripts/test-swift-binding.sh).

import PackageDescription

let package = Package(
    name: "PhiDataCore",
    platforms: [
        .macOS(.v14),
        // The iOS client's minimum (scripts/build_ios_library.sh).
        .iOS("18.0"),
    ],
    products: [
        .library(name: "PhiDataCore", targets: ["PhiDataCore"])
    ],
    dependencies: [
        // The version that the Mac client pins.
        .package(url: "https://github.com/apple/swift-protobuf.git", exact: "1.38.1")
    ],
    targets: [
        // The static library of this revision with its header. It is a build
        // product (scripts/test-swift-binding.sh, with --ios for the iOS
        // slices) and is not checked in.
        .binaryTarget(name: "PhiCore", path: "PhiCore.xcframework"),
        .target(
            name: "PhiDataCore",
            dependencies: [
                "PhiCore",
                .product(name: "SwiftProtobuf", package: "swift-protobuf"),
            ]
        ),
        .testTarget(name: "PhiDataCoreTests", dependencies: ["PhiDataCore"]),
    ]
)
