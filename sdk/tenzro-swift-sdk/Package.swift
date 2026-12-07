// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "TenzroSDK",
    // ML-DSA-65 is in CryptoKit from the 26 releases of the Apple platforms.
    platforms: [.iOS("26.0"), .macOS("26.0"), .visionOS("26.0")],
    products: [
        .library(name: "TenzroSDK", targets: ["TenzroSDK"]),
    ],
    dependencies: [
        // CryptoKit's API on every platform (ML-DSA-65 included); on Apple platforms it is CryptoKit.
        .package(url: "https://github.com/apple/swift-crypto.git", exact: "4.4.0"),
    ],
    targets: [
        .target(name: "TenzroSDK", dependencies: [.product(name: "Crypto", package: "swift-crypto")]),
        .testTarget(name: "TenzroSDKTests", dependencies: ["TenzroSDK"]),
    ],
    swiftLanguageModes: [.v6]
)
