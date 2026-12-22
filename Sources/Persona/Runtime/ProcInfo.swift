import Darwin
import Foundation

/// Тонкая обёртка над libproc/sysctl: проверка PID, путь исполняемого файла, argv.
enum ProcInfo {
    static func isAlive(_ pid: pid_t) -> Bool {
        guard pid > 0 else { return false }
        return kill(pid, 0) == 0 || errno == EPERM
    }

    static func executablePath(_ pid: pid_t) -> String? {
        var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let n = proc_pidpath(pid, &buf, UInt32(buf.count))
        guard n > 0 else { return nil }
        let len = buf.firstIndex(of: 0) ?? buf.count
        let bytes = buf[..<len].map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    static func allPIDs() -> [pid_t] {
        let count = proc_listallpids(nil, 0)
        guard count > 0 else { return [] }
        var pids = [pid_t](repeating: 0, count: Int(count) + 128)
        let n = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<pid_t>.size))
        guard n > 0 else { return [] }
        return pids.prefix(Int(n)).filter { $0 > 0 }
    }

    static func arguments(_ pid: pid_t) -> [String]? {
        var mib: [Int32] = [CTL_KERN, KERN_PROCARGS2, pid]
        var size = 0
        guard sysctl(&mib, 3, nil, &size, nil, 0) == 0, size > 8 else { return nil }
        var buf = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 3, &buf, &size, nil, 0) == 0 else { return nil }
        let argc = buf.withUnsafeBytes { $0.load(as: Int32.self) }
        var i = 4
        while i < size, buf[i] != 0 { i += 1 }          // путь exec
        while i < size, buf[i] == 0 { i += 1 }          // выравнивание
        var args: [String] = []
        var cur: [UInt8] = []
        while i < size, args.count < Int(argc) {
            if buf[i] == 0 { args.append(String(decoding: cur, as: UTF8.self)); cur = [] }
            else { cur.append(buf[i]) }
            i += 1
        }
        return args
    }

    static func parentPID(_ pid: pid_t) -> pid_t? {
        guard pid > 1 else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let got = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard got == size else { return nil }
        let ppid = pid_t(info.pbi_ppid)
        return ppid > 1 ? ppid : nil
    }

    static func effectiveGID(_ pid: pid_t) -> gid_t? {
        guard pid > 0 else { return nil }
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
        let got = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
        guard got == size else { return nil }
        return info.pbi_gid
    }

    static func processGroup(_ pid: pid_t) -> pid_t? {
        let pg = getpgid(pid)
        return pg > 0 ? pg : nil
    }

    /// Процессы текущего пользователя, у которых в argv есть `--user-data-dir=<dir>`
    /// (главный процесс и хелперы Chromium нашего профиля).
    static func pidsUsingDataDir(_ dir: String) -> [pid_t] {
        let needle = "--user-data-dir=\(dir)"
        let me = getpid()
        return allPIDs().filter { pid in
            guard pid != me, let args = arguments(pid) else { return false }
            return args.contains(needle)
        }
    }

    /// Все живые процессы в заданной группе (исключая саму Persona и её собственную группу).
    static func pidsInProcessGroup(_ pgid: pid_t) -> [pid_t] {
        guard pgid > 0, pgid != getpgrp() else { return [] }
        let me = getpid()
        return allPIDs().filter { pid in
            pid != me && getpgid(pid) == pgid
        }
    }

    static func waitForExit(_ pids: [pid_t], timeout: TimeInterval) async -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if !pids.contains(where: { isAlive($0) }) { return true }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return !pids.contains(where: { isAlive($0) })
    }

    /// Слушает ли кто-то 127.0.0.1:port.
    static func isPortOpen(_ port: Int) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(UInt16(port).bigEndian)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let r = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        return r == 0
    }
}
