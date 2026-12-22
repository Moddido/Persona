import Darwin
import Foundation
import os

/// Реактор неблокирующих сокетов на базе `kqueue` (`EV_DISPATCH`) с таймерами,
/// защитой от повторного использования fd (монотонный 64-битный token) и отменой `Task`.
public final class KQueueReactor: @unchecked Sendable {
    public static let shared = KQueueReactor()

    public enum Filter: Sendable {
        case read
        case write
    }

    private struct Waiter {
        var continuation: CheckedContinuation<Void, Error>
        var deadlineNs: UInt64?
    }

    private struct Record {
        var fd: Int32
        var readWaiter: Waiter?
        var writeWaiter: Waiter?
    }

    private struct State: @unchecked Sendable {
        var records: [UInt64: Record] = [:]
        var nextToken: UInt64 = 1
        var nextWakeDeadlineNs: UInt64 = .max
    }

    private let kq: Int32
    private let stateLock = OSAllocatedUnfairLock(initialState: State())
    private static let wakeIdent: UInt = 0x5045_5253 // 'PERS'

    private init() {
        SystemLimits.ignoreSIGPIPE()
        let q = kqueue()
        precondition(q >= 0, "kqueue() failed: \(errno)")
        self.kq = q

        var userEv = kevent(
            ident: Self.wakeIdent,
            filter: Int16(EVFILT_USER),
            flags: UInt16(EV_ADD | EV_CLEAR),
            fflags: 0,
            data: 0,
            udata: nil
        )
        _ = kevent(q, &userEv, 1, nil, 0, nil)

        let thread = Thread { [weak self] in
            self?.runLoop()
        }
        thread.name = "PersonaProxy.KQueueReactor"
        thread.qualityOfService = .userInitiated
        thread.start()
    }

    public func register(fd: Int32) -> UInt64 {
        stateLock.withLock { state in
            let token = state.nextToken
            state.nextToken &+= 1
            if state.nextToken == 0 { state.nextToken = 1 }
            state.records[token] = Record(fd: fd, readWaiter: nil, writeWaiter: nil)
            return token
        }
    }

    /// Удаляет токен из реактора и возвращает все ожидающие продолжения для отмены вне лока.
    /// Вызывать ДО `Darwin.close(fd)`!
    @discardableResult
    public func markClosed(token: UInt64) -> [CheckedContinuation<Void, Error>] {
        let taken: [CheckedContinuation<Void, Error>] = stateLock.withLock { state in
            guard let rec = state.records.removeValue(forKey: token) else { return [] }
            var list: [CheckedContinuation<Void, Error>] = []
            if let r = rec.readWaiter { list.append(r.continuation) }
            if let w = rec.writeWaiter { list.append(w.continuation) }
            return list
        }
        return taken
    }

    public func closeAndResume(continuations: [CheckedContinuation<Void, Error>]) {
        for c in continuations {
            c.resume(throwing: ProxyError(.closed, "Соединение закрыто"))
        }
    }

    public func wait(token: UInt64, filter: Filter, timeout: TimeInterval?) async throws {
        let deadlineNs: UInt64? = timeout.map { secs in
            let ns = UInt64(max(1, secs * 1_000_000_000))
            return DispatchTime.now().uptimeNanoseconds &+ ns
        }

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let result: (immediateError: Error?, shouldTriggerWake: Bool, prevCont: CheckedContinuation<Void, Error>?) = stateLock.withLock { state in
                    if Task.isCancelled {
                        return (CancellationError(), false, nil)
                    }
                    guard var rec = state.records[token] else {
                        return (ProxyError(.closed, "Соединение закрыто"), false, nil)
                    }
                    var prevToFail: CheckedContinuation<Void, Error>?
                    let waiter = Waiter(continuation: cont, deadlineNs: deadlineNs)
                    switch filter {
                    case .read:
                        prevToFail = rec.readWaiter?.continuation
                        rec.readWaiter = waiter
                    case .write:
                        prevToFail = rec.writeWaiter?.continuation
                        rec.writeWaiter = waiter
                    }
                    state.records[token] = rec

                    let kqFilter: Int16 = filter == .read ? Int16(EVFILT_READ) : Int16(EVFILT_WRITE)
                    var ev = kevent(
                        ident: UInt(rec.fd),
                        filter: kqFilter,
                        flags: UInt16(EV_ADD | EV_ENABLE | EV_DISPATCH),
                        fflags: 0,
                        data: 0,
                        udata: UnsafeMutableRawPointer(bitPattern: UInt(token))
                    )
                    if kevent(kq, &ev, 1, nil, 0, nil) < 0 {
                        switch filter {
                        case .read: state.records[token]?.readWaiter = nil
                        case .write: state.records[token]?.writeWaiter = nil
                        }
                        return (ProxyError(.closed, "Ошибка kqueue: \(errno)"), false, prevToFail)
                    }

                    var trigger = false
                    if let dl = deadlineNs, dl < state.nextWakeDeadlineNs {
                        state.nextWakeDeadlineNs = dl
                        trigger = true
                    }
                    return (nil, trigger, prevToFail)
                }

                result.prevCont?.resume(throwing: ProxyError(.other, "Повторное ожидание сокета"))
                if let err = result.immediateError {
                    cont.resume(throwing: err)
                    return
                }
                if result.shouldTriggerWake {
                    triggerUserWake()
                }
            }
        } onCancel: {
            let cancelledCont: CheckedContinuation<Void, Error>? = stateLock.withLock { state in
                guard var rec = state.records[token] else { return nil }
                let taken: CheckedContinuation<Void, Error>?
                switch filter {
                case .read:
                    taken = rec.readWaiter?.continuation
                    rec.readWaiter = nil
                case .write:
                    taken = rec.writeWaiter?.continuation
                    rec.writeWaiter = nil
                }
                state.records[token] = rec
                return taken
            }
            cancelledCont?.resume(throwing: CancellationError())
        }
    }

    private func triggerUserWake() {
        var ev = kevent(
            ident: Self.wakeIdent,
            filter: Int16(EVFILT_USER),
            flags: 0,
            fflags: UInt32(NOTE_TRIGGER),
            data: 0,
            udata: nil
        )
        _ = kevent(kq, &ev, 1, nil, 0, nil)
    }

    private func runLoop() {
        let maxEvents = 64
        var events = Array(repeating: kevent(), count: maxEvents)

        while true {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            let waitNs = computeNextSleepNs(nowNs: nowNs)
            var ts = timespec(
                tv_sec: Int(waitNs / 1_000_000_000),
                tv_nsec: Int(waitNs % 1_000_000_000)
            )
            let count = withUnsafeMutablePointer(to: &ts) { tsPtr in
                events.withUnsafeMutableBufferPointer { buf in
                    kevent(kq, nil, 0, buf.baseAddress, Int32(maxEvents), tsPtr)
                }
            }

            if count < 0 {
                if errno == EINTR { continue }
                usleep(10_000)
                continue
            }

            struct ReadyEvent: Sendable {
                var filter: Int16
                var token: UInt64
            }
            var readyEvents: [ReadyEvent] = []
            readyEvents.reserveCapacity(Int(count))
            for i in 0..<Int(count) {
                let ev = events[i]
                if ev.filter == Int16(EVFILT_USER) { continue }
                guard let ptr = ev.udata else { continue }
                readyEvents.append(ReadyEvent(filter: ev.filter, token: UInt64(UInt(bitPattern: ptr))))
            }

            let wakeNowNs = DispatchTime.now().uptimeNanoseconds
            let snapshotEvents = readyEvents

            let (toResumeSuccess, toResumeTimeout): ([CheckedContinuation<Void, Error>], [CheckedContinuation<Void, Error>]) = stateLock.withLock { state in
                var success: [CheckedContinuation<Void, Error>] = []
                var timedOut: [CheckedContinuation<Void, Error>] = []

                for ev in snapshotEvents {
                    guard var rec = state.records[ev.token] else { continue }
                    if ev.filter == Int16(EVFILT_READ), let w = rec.readWaiter {
                        rec.readWaiter = nil
                        success.append(w.continuation)
                    } else if ev.filter == Int16(EVFILT_WRITE), let w = rec.writeWaiter {
                        rec.writeWaiter = nil
                        success.append(w.continuation)
                    }
                    state.records[ev.token] = rec
                }

                // Проверка истекших таймаутов только при наступлении ближайшего дедлайна
                if wakeNowNs >= state.nextWakeDeadlineNs {
                    var minDeadline: UInt64 = .max
                    for token in Array(state.records.keys) {
                        guard var rec = state.records[token] else { continue }
                        var changed = false
                        if let rw = rec.readWaiter, let dl = rw.deadlineNs {
                            if dl <= wakeNowNs {
                                rec.readWaiter = nil
                                timedOut.append(rw.continuation)
                                changed = true
                            } else if dl < minDeadline {
                                minDeadline = dl
                            }
                        }
                        if let ww = rec.writeWaiter, let dl = ww.deadlineNs {
                            if dl <= wakeNowNs {
                                rec.writeWaiter = nil
                                timedOut.append(ww.continuation)
                                changed = true
                            } else if dl < minDeadline {
                                minDeadline = dl
                            }
                        }
                        if changed { state.records[token] = rec }
                    }
                    state.nextWakeDeadlineNs = minDeadline
                }
                return (success, timedOut)
            }

            for c in toResumeSuccess {
                c.resume()
            }
            for c in toResumeTimeout {
                c.resume(throwing: ProxyError(.timeout, "Таймаут сетевой операции"))
            }
        }
    }

    private func computeNextSleepNs(nowNs: UInt64) -> UInt64 {
        stateLock.withLock { state in
            let earliest = state.nextWakeDeadlineNs
            if earliest == .max { return 5_000_000_000 }
            if earliest <= nowNs { return 1_000_000 }
            return min(5_000_000_000, earliest - nowNs)
        }
    }
}
