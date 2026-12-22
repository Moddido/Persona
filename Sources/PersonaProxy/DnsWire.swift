import Darwin
import Foundation

/// Минимальный DNS wire-кодер/декодер (RFC 1035 + RFC 8484 ID=0 + RFC 8467 padding).
public enum DnsWire {
    private static let padBlock = 128
    private static let maxPointerHops = 64

    public struct Response: Equatable, Sendable {
        public var rcode: Int
        public var ipv4: [String]
        public var minTtl: UInt32
    }

    public static func buildQueryA(host rawHost: String) throws -> Data {
        let name = rawHost.hasSuffix(".") ? String(rawHost.dropLast()) : rawHost
        guard !name.isEmpty else {
            throw ProxyError(.dnsFailed, "Пустое DNS-имя")
        }
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        var qnameLen = 1
        for l in labels {
            guard l.count >= 1, l.count <= 63 else {
                throw ProxyError(.dnsFailed, "\(rawHost): некорректная длина DNS-метки")
            }
            for scalar in l.unicodeScalars {
                guard scalar.value > 0x20, scalar.value <= 0x7E else {
                    throw ProxyError(.dnsFailed, "\(rawHost): не-ASCII DNS-имя")
                }
            }
            qnameLen += 1 + l.count
        }
        guard qnameLen <= 255 else {
            throw ProxyError(.dnsFailed, "\(rawHost): DNS-имя длиннее 255 байт")
        }

        let baseLen = 12 + qnameLen + 4 + 11 + 4
        let total = ((baseLen + padBlock - 1) / padBlock) * padBlock
        let padLen = total - baseLen
        var m = [UInt8](repeating: 0, count: total)

        // Header: ID=0, RD=1, QDCOUNT=1, ARCOUNT=1
        m[2] = 0x01
        m[3] = 0x00
        m[5] = 1
        m[11] = 1

        var p = 12
        for l in labels {
            m[p] = UInt8(l.count)
            p += 1
            for byte in l.utf8 {
                m[p] = byte
                p += 1
            }
        }
        m[p] = 0; p += 1
        m[p] = 0; m[p + 1] = 1; p += 2     // QTYPE A
        m[p] = 0; m[p + 1] = 1; p += 2     // QCLASS IN

        // OPT pseudo-RR: root, TYPE=41, UDP payload=4096, ext-RCODE/flags=0, RDLEN
        m[p] = 0; p += 1
        m[p] = 0; m[p + 1] = 41; p += 2
        m[p] = 0x10; m[p + 1] = 0x00; p += 2
        p += 4
        let rdlen = 4 + padLen
        m[p] = UInt8((rdlen >> 8) & 0xFF); m[p + 1] = UInt8(rdlen & 0xFF); p += 2
        // Option code 12 (Padding)
        m[p] = 0; m[p + 1] = 12; p += 2
        m[p] = UInt8((padLen >> 8) & 0xFF); m[p + 1] = UInt8(padLen & 0xFF)

        return Data(m)
    }

    public static func parseResponse(_ data: Data) -> Response? {
        let msg = [UInt8](data)
        guard msg.count >= 12 else { return nil }
        let id = (Int(msg[0]) << 8) | Int(msg[1])
        let flags = (Int(msg[2]) << 8) | Int(msg[3])
        // ID=0, QR=1 (response), OPCODE=0
        guard id == 0, (flags & 0x8000) != 0, ((flags >> 11) & 0xF) == 0 else { return nil }

        let rcode = flags & 0xF
        let qd = (Int(msg[4]) << 8) | Int(msg[5])
        let an = (Int(msg[6]) << 8) | Int(msg[7])
        var pos = 12

        for _ in 0..<qd {
            guard skipName(msg, pos: &pos), pos + 4 <= msg.count else { return nil }
            pos += 4
        }

        if rcode != 0 {
            return Response(rcode: rcode, ipv4: [], minTtl: 0)
        }

        var v4: [String] = []
        var minTtl: UInt32 = .max
        for _ in 0..<an {
            guard skipName(msg, pos: &pos), pos + 10 <= msg.count else { return nil }
            let type = (Int(msg[pos]) << 8) | Int(msg[pos + 1])
            let cls = (Int(msg[pos + 2]) << 8) | Int(msg[pos + 3])
            let rawTtl = (UInt32(msg[pos + 4]) << 24)
                       | (UInt32(msg[pos + 5]) << 16)
                       | (UInt32(msg[pos + 6]) << 8)
                       | UInt32(msg[pos + 7])
            let ttl: UInt32 = (rawTtl & 0x8000_0000) != 0 ? 0 : rawTtl
            let rdlen = (Int(msg[pos + 8]) << 8) | Int(msg[pos + 9])
            pos += 10
            guard pos + rdlen <= msg.count else { return nil }
            if type == 1, cls == 1, rdlen == 4 {
                let ipStr = "\(msg[pos]).\(msg[pos + 1]).\(msg[pos + 2]).\(msg[pos + 3])"
                v4.append(ipStr)
                if ttl < minTtl { minTtl = ttl }
            } else if type == 5, cls == 1 {
                if ttl < minTtl { minTtl = ttl }
            }
            pos += rdlen
        }
        return Response(rcode: 0, ipv4: v4, minTtl: v4.isEmpty ? 0 : minTtl)
    }

    private static func skipName(_ msg: [UInt8], pos: inout Int) -> Bool {
        var p = pos
        var end = -1
        var hops = 0
        var nameLen = 0
        while true {
            guard p < msg.count else { return false }
            let b = msg[p]
            if b == 0 {
                if end < 0 { end = p + 1 }
                break
            }
            switch b & 0xC0 {
            case 0xC0:
                guard p + 1 < msg.count else { return false }
                let target = (Int(b & 0x3F) << 8) | Int(msg[p + 1])
                hops += 1
                guard target >= 12, target < p, hops <= maxPointerHops else { return false }
                if end < 0 { end = p + 2 }
                p = target
            case 0x00:
                let len = Int(b)
                nameLen += 1 + len
                guard nameLen <= 255, p + 1 + len <= msg.count else { return false }
                p += 1 + len
            default:
                return false
            }
        }
        pos = end
        return true
    }
}
