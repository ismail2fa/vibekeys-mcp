// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "vibekeys-mcp",
    platforms: [.macOS(.v15)],
    dependencies: [],
    targets: [
        .executableTarget(
            name: "vibekeys-mcp",
            path: "Sources"
        ),
    ]
)
