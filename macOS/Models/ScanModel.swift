import SwiftUI
import UniformTypeIdentifiers

@MainActor
@Observable
final class ScanModel {
    var targets = GameTarget.installedWuwa()
    var selected: GameTarget?
    var scanning = false
    var rows: [KeyRow] = []
    var keys: [KeyResult] = []
    var log = ""
    private var logPrefix = ""

    func select(_ target: GameTarget) {
        selected = target
        rows = []
        keys = []
        log = ""
    }

    func chooseApp() {
        let panel = NSOpenPanel()
        panel.title = "选择应用"
        panel.prompt = "选择"
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.canChooseDirectories = false
        panel.treatsFilePackagesAsDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let target = GameTarget(url: url)
        if !targets.contains(target) { targets.append(target) }
        select(target)
    }

    func scan() {
        guard let target = selected, !scanning else { return }
        rows = []
        keys = []
        scanning = true
        logPrefix = "$ \(target.isWuwa ? "recover" : "static") \(target.url.path)\n"
        log = logPrefix
        Task {
            defer { scanning = false }
            do {
                let output = try await ScanService.scan(target: target) { snapshot in
                    self.log = self.logPrefix + snapshot
                }
                guard let data = output.document else {
                    log += "\n[error] 扫描失败（\(output.status)）\n"
                    return
                }
                let document = try JSONDecoder().decode(KeyDocument.self, from: data)
                keys = document.keys
                rows = document.rows
                let unresolved = document.verification?.filter { !["VERIFIED", "UNENCRYPTED"].contains($0.status) }.count ?? 0
                if keys.isEmpty {
                    log += "\n[scan] \(document.message ?? "未找到静态主密钥。")\n"
                } else {
                    log += "\n[done] \(keys.count) keys · \(unresolved) unresolved\n"
                }
            } catch {
                log += "\n[error] \(error.localizedDescription)\n"
            }
        }
    }

    func copy(_ value: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
    }

    func copyAll() {
        copy(rows.map { "\($0.name)\n\($0.guid)\n\($0.key)" }.joined(separator: "\n\n"))
    }

    func exportFModel() {
        do {
            let data = try FModelExport.endpointData(keys: keys, rows: rows)
            let panel = NSSavePanel()
            panel.nameFieldStringValue = "fmodel-aes.json"
            panel.allowedContentTypes = [.json]
            guard panel.runModal() == .OK, let url = panel.url else { return }
            try data.write(to: url, options: .atomic)
            log += "\n[export] \(url.path)\n"
        } catch { log += "\n[error] \(error.localizedDescription)\n" }
    }

    func writeFModel() {
        guard let selected else { return }
        do { log += "\n[fmodel] \(try FModelExport.write(keys: keys, target: selected))\n" }
        catch { log += "\n[error] \(error.localizedDescription)\n" }
    }
}
