import Foundation

struct FoInfo: Decodable { var authorized: Bool?; var tools: [String]?; var error: String? }
struct Event: Decodable, Identifiable {
    var ts: String; var kind: String?; var name: String?; var summary: String?; var ok: Bool?
    var id: String { ts + (name ?? "") + (summary ?? "") }
}
struct PermItem: Decodable { var ok: Bool?; var detail: String?; var label: String?; var fixable: String? }
struct Perms: Decodable { var checked_at: String?; var missing: [String]?; var items: [String: PermItem]? }
struct Status: Decodable {
    var perms: Perms?
    var version: String?; var uptime_s: Int?; var paused: Bool?
    var mcp_url: String?; var mcp_url_masked: String?; var public_ok: Bool?
    var fo: FoInfo?; var events: [Event]?; var inbox_unread: Int?
    var setup: SetupInfo?
}
struct SetupInfo: Decodable { var onboarded: Bool? }
struct InboxItem: Decodable, Identifiable {
    var ts: String?; var type: String?; var text: String?
    var id: String { (ts ?? "") + (text ?? "") }
}
struct PermFix: Decodable { var ok: Bool?; var action: String? }
struct InboxResp: Decodable { var items: [InboxItem] }
struct Reply: Decodable { var ok: Bool?; var results: [String: PermFix]?; var reply: String?; var error: String?; var auth_url: String?; var status: String?; var conversationId: String? }

enum API {
    static let base = "http://127.0.0.1:9132"
    static let tokenPath = NSHomeDirectory() + "/.local/state/fo-bridge/local-token"
    nonisolated(unsafe) static var token: String?

    static func readToken() {
        token = (try? String(contentsOfFile: tokenPath, encoding: .utf8))?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func request(_ path: String, method: String = "GET", body: [String: Any]? = nil, timeout: TimeInterval = 8) async throws -> Data {
        for attempt in 0..<2 {
            if token == nil || attempt == 1 { readToken() }
            var r = URLRequest(url: URL(string: base + path)!, timeoutInterval: timeout)
            r.httpMethod = method
            r.setValue(token ?? "", forHTTPHeaderField: "X-Fo-Bridge-Token")
            if let body { r.httpBody = try JSONSerialization.data(withJSONObject: body); r.setValue("application/json", forHTTPHeaderField: "Content-Type") }
            let (data, resp) = try await URLSession.shared.data(for: r)
            if (resp as? HTTPURLResponse)?.statusCode == 401, attempt == 0 { continue }
            return data
        }
        throw URLError(.userAuthenticationRequired)
    }

    static func get<T: Decodable>(_ path: String, as: T.Type = T.self) async throws -> T {
        try JSONDecoder().decode(T.self, from: await request(path))
    }
    static func post<T: Decodable>(_ path: String, as: T.Type, body: [String: Any]? = nil) async throws -> T {
        try JSONDecoder().decode(T.self, from: await request(path, method: "POST", body: body))
    }
    static func post(_ path: String, body: [String: Any]? = nil, timeout: TimeInterval = 8) async throws -> Reply {
        try JSONDecoder().decode(Reply.self, from: await request(path, method: "POST", body: body, timeout: timeout))
    }
}
