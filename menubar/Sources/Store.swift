import SwiftUI
import UserNotifications

@MainActor
final class Store: ObservableObject {
    @Published var status: Status?          // nil = daemon unreachable
    @Published var inbox: [InboxItem] = []
    @Published var text = ""
    @Published var sending = false
    @Published var reply: String?
    @Published var replyStatus: String?
    @Published var conversationId: String?
    private var forceNew = false
    private var resumeTask: Task<Void, Never>?
    @Published var note: String?            // transient error / info line
    private var seen = Set<String>()
    private var primed = false
    private var polling = false
    @Published var permsOverride: Perms?    // result of a manual re-check
    @Published var checkingPerms = false
    @Published var permsOpen = false

    var perms: Perms? { permsOverride ?? status?.perms }
    var permsMissing: [String] { perms?.missing ?? [] }
    var permRows: [(key: String, item: PermItem)] {
        (perms?.items ?? [:]).map { (key: $0.key, item: $0.value) }
            .sorted { ($0.item.ok == true ? 1 : 0, $0.key) < ($1.item.ok == true ? 1 : 0, $1.key) }
    }

    var down: Bool { status == nil }
    var paused: Bool { status?.paused ?? false }
    var unread: Int { status?.inbox_unread ?? 0 }

    init() {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        Task { while true { await refresh(); try? await Task.sleep(for: .seconds(4)) } }
    }

    func refresh() async {
        guard !polling else { return }
        polling = true; defer { polling = false }
        do {
            status = try await API.get("/status", as: Status.self)
            if !setupOffered, status?.setup?.onboarded == false { setupOffered = true; openSetup() }  // first run
            if let p = status?.perms, let o = permsOverride, (p.checked_at ?? "") >= (o.checked_at ?? "") { permsOverride = nil }
        } catch { status = nil; return }
        // Inbox decoding problems must never blank the status UI.
        if let items = try? await API.get("/inbox?n=20", as: InboxResp.self).items {
            inbox = Array(items.suffix(5).reversed())  // assume oldest-first; newest on top
            let fresh = items.filter { !seen.contains($0.id) }
            seen.formUnion(items.map(\.id))
            if primed { fresh.forEach(notify) }
            primed = true
        }
    }

    private func notify(_ item: InboxItem) {
        let c = UNMutableNotificationContent()
        c.title = "Fo"; c.body = item.text ?? ""; c.sound = .default
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: item.id, content: c, trigger: nil))
    }

    func setAllowed(_ allow: Bool) {
        resumeTask?.cancel(); resumeTask = nil
        status?.paused = !allow  // optimistic
        Task { _ = try? await API.post(allow ? "/resume" : "/pause"); await refresh() }
    }

    func send(_ text: String) {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !t.isEmpty, !sending else { return }
        sending = true; reply = nil; replyStatus = nil
        var body: [String: Any] = ["text": t]
        if let c = conversationId { body["conversationId"] = c }
        else if forceNew { body["new"] = true }
        Task {
            defer { sending = false }
            do {
                let r = try await API.post("/fo/send", body: body, timeout: 230)
                reply = r.ok == true ? (r.reply ?? "(no reply)") : "Error: \(r.error ?? r.reply ?? "unknown")"
                if r.ok == true { forceNew = false; if let c = r.conversationId { conversationId = c } }
                if let st = r.status, st != "complete" { replyStatus = st }
            } catch { reply = "Error: \(error.localizedDescription)" }
        }
    }

    func newThread() { conversationId = nil; forceNew = true; reply = nil; replyStatus = nil }

    func pauseOneHour() {
        resumeTask?.cancel()
        status?.paused = true
        // The daemon stores the expiry, so the pause ends on time even if this app relaunches.
        Task { _ = try? await API.post("/pause?seconds=3600"); await refresh() }
        let until = Date().addingTimeInterval(3600).formatted(date: .omitted, time: .shortened)
        note = "Paused until \(until)"
    }

    func openFo() { NSWorkspace.shared.open(URL(string: "https://wajo.ai/fo")!) }
    func openSetup() {
        struct N: Decodable { var url: String }
        Task {
            if let n = try? await API.post("/setup/nonce", as: N.self), let u = URL(string: n.url) {
                NSWorkspace.shared.open(u)
            } else { note = "Setup: daemon unreachable" }
        }
    }
    private var setupOffered = false

    func link() {
        Task {
            let r = try? await API.post("/fo/login", timeout: 30)
            note = (r?.ok == true) ? "Finish login in the browser." : "Login failed: \(r?.error ?? "daemon unreachable")"
        }
    }

    func markRead() { Task { _ = try? await API.post("/inbox/read"); await refresh() } }

    func copyURL() {
        guard let u = status?.mcp_url else { note = "No MCP URL available"; return }
        NSPasteboard.general.clearContents(); NSPasteboard.general.setString(u, forType: .string)
        note = "MCP URL copied"
    }
    func openLogs() { NSWorkspace.shared.open(URL(fileURLWithPath: Supervisor.logsDir)) }
    func restartDaemon() { Supervisor.shared.restart(); note = "Restarting daemon…" }

    func recheckPerms() {
        guard !checkingPerms else { return }
        checkingPerms = true
        Task {
            defer { checkingPerms = false }
            do {
                let d = try await API.request("/perms?refresh=1", timeout: 180)
                permsOverride = try JSONDecoder().decode(Perms.self, from: d)
            } catch { note = "Permission re-check failed: \(error.localizedDescription)" }
        }
    }

    func fixPerm(_ item: String) {
        Task {
            let r = try? await API.post("/perms/fix", body: ["item": item], timeout: 30)
            note = (r?.ok == true || r?.results != nil) ? "Follow the System Settings prompt, then Re-check." : "Fix failed: \(r?.error ?? "daemon unreachable")"
            await refresh()
        }
    }
}
