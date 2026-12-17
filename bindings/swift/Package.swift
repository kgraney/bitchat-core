// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "BitChatCore",
    platforms: [
        .iOS(.v17),
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "BitChatCore",
            targets: ["BitChatCore"]
        )
    ],
    targets: [
        .target(
            name: "BitChatCore",
            dependencies: ["BitChatCoreFFI"],
            path: "Sources/BitChatCore",
            swiftSettings: [
                .unsafeFlags(["-strict-concurrency=complete"])
            ]
        ),
        .binaryTarget(
            name: "BitChatCoreFFI",
            path: "Frameworks/BitChatCoreFFI.xcframework"
        )
    ]
)
