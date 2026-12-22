import AppKit

let cliArguments = Array(CommandLine.arguments.dropFirst())

if let first = cliArguments.first, CLI.commands.contains(first) {
    Task { @MainActor in
        let code = await CLI.run(cliArguments)
        exit(code)
    }
    dispatchMain()
} else {
    PersonaApp.main()
}
