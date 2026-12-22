import Darwin
import Foundation

public enum SystemLimits {
    /// Поднимает мягкий лимит открытых файлов (GUI-приложения в macOS стартуют с 256).
    /// На macOS setrlimit(RLIMIT_NOFILE) отвергает RLIM_INFINITY, поэтому ограничиваем kern.maxfilesperproc.
    @discardableResult
    public static func raiseFileDescriptorLimit() -> UInt64 {
        var maxPerProc: Int32 = 10240
        var size = MemoryLayout<Int32>.size
        if sysctlbyname("kern.maxfilesperproc", &maxPerProc, &size, nil, 0) != 0 || maxPerProc < 256 {
            maxPerProc = 10240
        }

        var rl = rlimit()
        guard getrlimit(RLIMIT_NOFILE, &rl) == 0 else { return 256 }
        let cap = UInt64(maxPerProc)
        let rlimInfinity: rlim_t = 0x7FFF_FFFF_FFFF_FFFF
        let target = rl.rlim_max >= rlimInfinity ? cap : min(UInt64(rl.rlim_max), cap)
        if rl.rlim_cur < target {
            rl.rlim_cur = rlim_t(target)
            _ = setrlimit(RLIMIT_NOFILE, &rl)
        }
        if getrlimit(RLIMIT_NOFILE, &rl) == 0 {
            return UInt64(rl.rlim_cur)
        }
        return target
    }

    public static func ignoreSIGPIPE() {
        _ = Darwin.signal(SIGPIPE, SIG_IGN)
    }

    /// Возвращает имя сетевого интерфейса (например `utun4`, `en0`) и локальный IP для сокета.
    public static func interfaceForSocket(_ fd: Int32) -> (interface: String?, localIP: String?) {
        var ss = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let got = withUnsafeMutablePointer(to: &ss) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        guard got == 0 else { return (nil, nil) }
        guard let ip = ipString(from: &ss) else { return (nil, nil) }
        let iface = findInterfaceName(matchingIP: ip)
        return (iface, ip)
    }

    /// Множество всех текущих локальных IP на активных сетевых интерфейсах (`getifaddrs`).
    public static func activeLocalIPs() -> Set<String> {
        var result: Set<String> = []
        var ifaddrsPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrsPtr) == 0, let head = ifaddrsPtr else { return result }
        defer { freeifaddrs(head) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = head
        while let cur = cursor {
            if let sa = cur.pointee.ifa_addr {
                let flags = Int32(cur.pointee.ifa_flags)
                if (flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING), let ip = ipString(from: sa) {
                    result.insert(ip)
                }
            }
            cursor = cur.pointee.ifa_next
        }
        return result
    }

    public static func findInterfaceName(matchingIP targetIP: String) -> String? {
        var ifaddrsPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrsPtr) == 0, let head = ifaddrsPtr else { return nil }
        defer { freeifaddrs(head) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = head
        while let cur = cursor {
            if let sa = cur.pointee.ifa_addr, let ip = ipString(from: sa), ip == targetIP {
                return String(cString: cur.pointee.ifa_name)
            }
            cursor = cur.pointee.ifa_next
        }
        return nil
    }

    public static func ipString(from ss: inout sockaddr_storage) -> String? {
        withUnsafePointer(to: &ss) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { ipString(from: $0) }
        }
    }

    public static func ipString(from sa: UnsafePointer<sockaddr>) -> String? {
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        switch Int32(sa.pointee.sa_family) {
        case AF_INET:
            var addr = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            guard inet_ntop(AF_INET, &addr, &buf, socklen_t(buf.count)) != nil else { return nil }
            let bytes = buf.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }
            return String(decoding: bytes, as: UTF8.self)
        case AF_INET6:
            var addr6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
            guard inet_ntop(AF_INET6, &addr6, &buf, socklen_t(buf.count)) != nil else { return nil }
            let bytes = buf.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }
            return String(decoding: bytes, as: UTF8.self)
        default:
            return nil
        }
    }
}
