import AppKit

@MainActor
enum FModelExport {
    nonisolated static func endpointData(keys: [KeyResult], rows: [KeyRow]) throws -> Data {
        let main = keys.first(where: { $0.isMain && $0.verified != false })?.key ?? ""
        let dynamic = keys.filter { !$0.isMain && $0.verified != false }.map { key -> [String: String] in
            ["guid": key.guid, "key": key.key,
             "name": rows.filter { $0.guid == key.guid }.map(\.name).joined(separator: ", ")]
        }
        return try JSONSerialization.data(withJSONObject: ["mainKey": main, "dynamicKeys": dynamic], options: [.prettyPrinted, .sortedKeys])
    }

    static func write(keys: [KeyResult], target: GameTarget) throws -> String {
        let running = NSWorkspace.shared.runningApplications.contains {
            $0.bundleURL?.lastPathComponent == "FModel.app" || $0.localizedName == "FModel"
        }
        if running { throw failure("请先退出 FModel，再写入密钥。") }
        let path = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/FModel/settings.json")
        let original = try Data(contentsOf: path)
        guard var settings = try JSONSerialization.jsonObject(with: original) as? [String: Any] else {
            throw failure("无法识别 FModel 配置。")
        }
        let valid = keys.filter { $0.verified != false }
        guard !valid.isEmpty else { throw failure("暂无已验证密钥。") }
        let main = valid.first(where: \.isMain)?.key
        let dynamic = Dictionary(uniqueKeysWithValues: valid.filter { !$0.isMain }.map { ($0.guid, $0.key) })
        var profiles = settings["Profiles"] as? [[String: Any]] ?? []
        let current = settings["CurrentProfile"] as? String
        let packPath = target.url.appendingPathComponent("Contents/UE4/Client/Content/Paks").path
        let matching = profiles.indices.filter { index in
            let profile = profiles[index]
            if target.isWuwa { return profile["Game"] as? String == "GAME_WutheringWaves" }
            return (profile["ArchiveDir"] as? String)?.trimmingCharacters(in: CharacterSet(charactersIn: "/")) == packPath.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        }
        guard !matching.isEmpty else { throw failure("FModel 中尚无对应游戏配置，请先创建。") }
        let exact = matching.filter { index in
            (profiles[index]["ArchiveDir"] as? String)?.trimmingCharacters(in: CharacterSet(charactersIn: "/")) == packPath.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        }
        let active = matching.filter { profiles[$0]["Name"] as? String == current }
        let chosen = !exact.isEmpty ? exact : (!active.isEmpty ? active : matching)
        guard chosen.count == 1 else { throw failure("FModel 中有多个匹配配置，请先在 FModel 中选择目标游戏后退出。") }
        for index in chosen {
            if let main { profiles[index]["AesKey"] = main }
            var merged = profiles[index]["DynamicKeys"] as? [String: String] ?? [:]
            merged.merge(dynamic) { _, new in new }
            profiles[index]["DynamicKeys"] = merged
        }
        if chosen.contains(where: { profiles[$0]["Name"] as? String == current }) {
            if let main { settings["AesKey"] = main }
            var merged = settings["DynamicKeys"] as? [String: String] ?? [:]
            merged.merge(dynamic) { _, new in new }
            settings["DynamicKeys"] = merged
        }
        settings["Profiles"] = profiles
        let backup = path.deletingLastPathComponent().appendingPathComponent("settings.backup-\(UUID().uuidString).json")
        try original.write(to: backup, options: .withoutOverwriting)
        let updated = try JSONSerialization.data(withJSONObject: settings, options: [.prettyPrinted, .sortedKeys])
        try updated.write(to: path, options: .atomic)
        return "已写入 FModel · \(valid.count) 把密钥\n备份 \(backup.path)"
    }

    private static func failure(_ message: String) -> NSError {
        NSError(domain: "FModel", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
