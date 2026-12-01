import Foundation

struct ScanOutput {
    let document: Data?
    let log: String
    let status: Int32
}

@MainActor
enum ScanService {
    static func scan(target: GameTarget, onLog: (String) -> Void) async throws -> ScanOutput {
        guard let engine = Bundle.main.url(forResource: "wuwa-keyfinder", withExtension: nil) else {
            throw NSError(domain: "KeyFinder", code: 1, userInfo: [NSLocalizedDescriptionKey: "缺少 Rust 扫描引擎。"])
        }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let result = directory.appendingPathComponent("keys.json")
        let logURL = directory.appendingPathComponent("scan.log")
        FileManager.default.createFile(atPath: logURL.path, contents: nil)
        let writer = try FileHandle(forWritingTo: logURL)
        defer { try? writer.close() }
        let process = Process()
        process.executableURL = engine
        process.arguments = [target.isWuwa ? "recover" : "static", target.url.path, "--output", result.path]
        process.standardOutput = writer
        process.standardError = writer
        try process.run()
        defer { if process.isRunning { process.terminate() } }
        var previous = ""
        while process.isRunning {
            let snapshot = (try? String(contentsOf: logURL, encoding: .utf8)) ?? previous
            if snapshot != previous { onLog(snapshot); previous = snapshot }
            try await Task.sleep(for: .milliseconds(120))
        }
        try writer.synchronize()
        let finalLog = (try? String(contentsOf: logURL, encoding: .utf8)) ?? previous
        onLog(finalLog)
        return ScanOutput(document: try? Data(contentsOf: result), log: finalLog, status: process.terminationStatus)
    }
}
