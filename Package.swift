// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Persona",
    platforms: [.macOS(.v14)],
    targets: [
        .target(
            name: "PersonaProxy",
            path: "Sources/PersonaProxy"
        ),
        .executableTarget(
            name: "persona-proxy",
            dependencies: ["PersonaProxy"],
            path: "Sources/PersonaProxyHelper"
        ),
        .executableTarget(
            name: "Persona",
            dependencies: ["PersonaProxy"],
            path: "Sources/Persona"
        ),
    ]
)
