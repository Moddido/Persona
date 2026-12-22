import Darwin
import Foundation

enum ProcessRunner {
    static func runSync(_ exe: URL, _ args: [String], timeout: TimeInterval = 30) -> (status: Int32, output: String) {
        let p = Process()
        p.executableURL = exe
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do { try p.run() } catch { return (-1, error.localizedDescription) }

        final class DataBox: @unchecked Sendable { var data = Data() }
        let box = DataBox()
        let readGroup = DispatchGroup()
        readGroup.enter()
        DispatchQueue.global(qos: .utility).async {
            box.data = pipe.fileHandleForReading.readDataToEndOfFile()
            readGroup.leave()
        }

        let deadline = Date().addingTimeInterval(timeout)
        while p.isRunning && Date() < deadline {
            usleep(20_000)
        }
        if p.isRunning {
            p.terminate()
            let killDeadline = Date().addingTimeInterval(2)
            while p.isRunning && Date() < killDeadline {
                usleep(20_000)
            }
            if p.isRunning {
                kill(p.processIdentifier, SIGKILL)
            }
        }
        p.waitUntilExit()
        _ = readGroup.wait(timeout: .now() + .seconds(2))
        return (p.terminationStatus, String(decoding: box.data, as: UTF8.self))
    }
}
