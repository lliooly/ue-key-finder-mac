import Foundation

struct GameTarget: Identifiable, Hashable {
    let url: URL
    let name: String
    let isWuwa: Bool
    var id: String { url.path }

    init(url: URL) {
        self.url = url
        let info = NSDictionary(contentsOf: url.appendingPathComponent("Contents/Info.plist")) as? [String: Any] ?? [:]
        let identifier = (info["CFBundleIdentifier"] as? String ?? "").lowercased()
        name = url.deletingPathExtension().lastPathComponent
        isWuwa = identifier.contains("kurogame") && (identifier.contains("mingchao") || identifier.contains("wuthering"))
    }

    static func installedWuwa() -> [GameTarget] {
        let roots = [URL(fileURLWithPath: "/Applications"), FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Applications")]
        return roots.flatMap { root in
            (try? FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)) ?? []
        }.filter { $0.pathExtension == "app" }.map(GameTarget.init)
            .filter(\.isWuwa).sorted { $0.url.path < $1.url.path }
    }
}

struct KeyDocument: Decodable {
    let keys: [KeyResult]
    let message: String?
    let verification: [Verification]?

    struct Verification: Decodable {
        let pak: String
        let guid: String
        let status: String
    }

    var rows: [KeyRow] {
        keys.flatMap { key -> [KeyRow] in
            if key.isMain {
                return [KeyRow(name: "Main Static Key", guid: key.guid, key: key.key, verified: key.verified != false)]
            }
            let packs = verification?.filter { $0.guid == key.guid && $0.status == "VERIFIED" }.map(\.pak) ?? []
            return (packs.isEmpty ? ["Dynamic Key"] : packs).map {
                KeyRow(name: $0, guid: key.guid, key: key.key, verified: key.verified != false)
            }
        }.sorted { left, right in
            if left.guid.allSatisfy({ $0 == "0" }) { return !right.guid.allSatisfy({ $0 == "0" }) }
            return left.name.localizedStandardCompare(right.name) == .orderedAscending
        }
    }
}

struct KeyResult: Decodable, Identifiable {
    let guid: String
    let key: String
    let verified: Bool?
    var id: String { guid + key }
    var isMain: Bool { guid.allSatisfy { $0 == "0" } }
}

struct KeyRow: Identifiable {
    let name: String
    let guid: String
    let key: String
    let verified: Bool
    var id: String { name + guid }
}
