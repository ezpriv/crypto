// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "EzprivOpen",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [.library(name: "EzprivOpen", targets: ["EzprivOpen"])],
    dependencies: [
        // 0.11.0 is the first release with libsodium 1.0.22, which has X-Wing.
        .package(url: "https://github.com/jedisct1/swift-sodium.git", exact: "0.12.0"),
    ],
    targets: [
        .target(name: "EzprivOpen", dependencies: [.product(name: "Clibsodium", package: "swift-sodium")]),
        .testTarget(name: "EzprivOpenTests", dependencies: ["EzprivOpen", .product(name: "Clibsodium", package: "swift-sodium")]),
    ]
)
