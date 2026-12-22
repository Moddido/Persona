import Foundation
import os

public enum Relay {
    private static let bufferSize = 65_536
    private static let halfClosedIdleTimeout: TimeInterval = 60

    /// Двунаправленная передача с естественным backpressure (читает следующий чанк только после writeAll),
    /// корректным half-close (`shutdownWrite`), отсутствием idle-таймаута на активных потоках (SSE)
    /// и 60-секундным таймаутом неактивности только после закрытия одного из направлений.
    public static func bidirectional(
        client: AsyncSocket,
        upstream: AsyncSocket,
        initialToClient: Data = Data(),
        initialToUpstream: Data = Data()
    ) async {
        do {
            if !initialToUpstream.isEmpty {
                try await upstream.writeAll(initialToUpstream, timeout: 30)
            }
            if !initialToClient.isEmpty {
                try await client.writeAll(initialToClient, timeout: 30)
            }
        } catch {
            client.close()
            upstream.close()
            return
        }

        let halfClosed = OSAllocatedUnfairLock(initialState: false)
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                await pump(from: client, to: upstream, halfClosed: halfClosed)
            }
            group.addTask {
                await pump(from: upstream, to: client, halfClosed: halfClosed)
            }
            await group.waitForAll()
        }
        client.close()
        upstream.close()
    }

    private static func pump(from src: AsyncSocket, to dst: AsyncSocket, halfClosed: OSAllocatedUnfairLock<Bool>) async {
        do {
            while !Task.isCancelled {
                // Если встречное направление ещё открыто — без idle-таймаута (для длинных SSE/WS/gRPC).
                // Если одно направление уже закрылось (half-close) — жёсткий таймаут бездействия 60 с.
                let chunk: Data
                do {
                    chunk = try await src.read(maxBytes: bufferSize, timeout: halfClosedIdleTimeout)
                } catch let pe as ProxyError where pe.code == .timeout && !halfClosed.withLock({ $0 }) {
                    continue
                }
                if chunk.isEmpty {
                    halfClosed.withLock { $0 = true }
                    dst.shutdownWrite()
                    return
                }
                try await dst.writeAll(chunk, timeout: 30)
            }
        } catch {
            src.close()
            dst.close()
        }
    }
}
