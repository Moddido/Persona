import AppKit
import Observation

/// Проверка обновлений: ручная из меню и добровольная автоматическая. Persona ничего не скачивает и не устанавливает.
@MainActor
@Observable
final class AppUpdates {
    static let shared = AppUpdates()

    private static let autoKey = "updates.autoCheck"
    private static let lastCheckKey = "updates.lastCheck"
    private static let foundTagKey = "updates.foundTag"
    private static let notifiedTagKey = "updates.notifiedTag"
    private static let day: TimeInterval = 24 * 60 * 60
    private static let retryAfterFailure: TimeInterval = 60 * 60

    private(set) var checking = false
    /// Найденный релиз новее установленной версии.
    private(set) var available: AppRelease?
    private(set) var autoCheck = UserDefaults.standard.bool(forKey: autoKey)

    @ObservationIgnored private var watchTask: Task<Void, Never>?
    @ObservationIgnored private var lastFailure: Date?

    private let installedTitle = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    private var installed: AppVersion? { AppVersion(installedTitle) }

    private init() {
        // Помним находку между запусками; после обновления она перестаёт быть новее и исчезает.
        if let tag = UserDefaults.standard.string(forKey: Self.foundTagKey), let release = AppRelease(tag: tag),
           let installed, release.version > installed {
            available = release
        }
    }

    // MARK: - вручную

    func checkManually() async {
        guard !checking else { return }
        do {
            let latest = try await check()
            if let available {
                await offer(available)
            } else if latest != nil {
                await inform("Обновлений нет", "У вас актуальная версия Persona: \(installedTitle).")
            } else {
                await inform("Обновлений нет", "На GitHub пока нет стабильных релизов с \(UpdateChecker.assetName). У вас версия \(installedTitle).")
            }
        } catch {
            await inform("Не удалось проверить обновления", error.localizedDescription)
        }
    }

    func openAvailableRelease() {
        guard let available else { return }
        LinkRouter.openInRegularBrowser(available.pageURL)
    }

    private func offer(_ release: AppRelease) async {
        let (response, _) = await AppModel.runAlert(
            title: "Доступна Persona \(release.title)",
            text: "У вас версия \(installedTitle). На странице релиза скачайте \(UpdateChecker.assetName) и замените приложение вручную. "
                + "Сама Persona ничего не скачивает и не устанавливает.",
            buttons: ["Открыть страницу релиза", "Позже"])
        if response == .alertFirstButtonReturn { LinkRouter.openInRegularBrowser(release.pageURL) }
    }

    private func inform(_ title: String, _ text: String) async {
        _ = await AppModel.runAlert(title: title, text: text, buttons: ["OK"])
    }

    // MARK: - автоматически

    func setAutoCheck(_ on: Bool) {
        autoCheck = on
        UserDefaults.standard.set(on, forKey: Self.autoKey)
        lastFailure = nil
        startAutoCheck()
    }

    func startAutoCheck() {
        watchTask?.cancel()
        watchTask = nil
        guard autoCheck, ProcessInfo.processInfo.environment["PERSONA_SNAPSHOT"] == nil else { return }
        watchTask = Task { [weak self] in
            // Пауза, чтобы не мешать запуску и не проверять при случайном щелчке по тумблеру.
            try? await Task.sleep(for: .seconds(5))
            while !Task.isCancelled {
                await self?.autoCheckIfDue()
                try? await Task.sleep(for: .seconds(10 * 60))
            }
        }
    }

    static func isDue(now: Date, lastCheck: Date?, lastFailure: Date?) -> Bool {
        // Отметка из будущего (часы перевели назад) не должна отключать проверку.
        func passed(_ interval: TimeInterval, since date: Date?) -> Bool {
            guard let date, date <= now else { return true }
            return now.timeIntervalSince(date) >= interval
        }
        return passed(day, since: lastCheck) && passed(retryAfterFailure, since: lastFailure)
    }

    private func autoCheckIfDue() async {
        let last = UserDefaults.standard.object(forKey: Self.lastCheckKey) as? Date
        guard !checking, Self.isDue(now: Date(), lastCheck: last, lastFailure: lastFailure) else { return }
        // Об ошибке фоновой проверки не сообщаем: повторим через час.
        guard (try? await check()) != nil, autoCheck, let available,
              UserDefaults.standard.string(forKey: Self.notifiedTagKey) != available.tag else { return }
        UserDefaults.standard.set(available.tag, forKey: Self.notifiedTagKey)
        AppModel.postNotification(title: "Доступна Persona \(available.title)",
                                  body: "Страницу релиза можно открыть из меню Persona в строке меню.")
    }

    // MARK: - общее

    private func check() async throws -> AppRelease? {
        guard let installed else { throw PersonaError("не удалось определить установленную версию Persona") }
        checking = true
        defer { checking = false }
        do {
            let latest = try await UpdateChecker.latestRelease()
            available = latest.flatMap { $0.version > installed ? $0 : nil }
            UserDefaults.standard.set(available?.tag, forKey: Self.foundTagKey)
            UserDefaults.standard.set(Date(), forKey: Self.lastCheckKey)
            lastFailure = nil
            return latest
        } catch {
            lastFailure = Date()
            throw error
        }
    }
}
