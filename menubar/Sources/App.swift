import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ n: Notification) { Supervisor.shared.start() }
    func applicationWillTerminate(_ n: Notification) { Supervisor.shared.stopAndWait() }
}

@main
struct FoBridgeApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var store = Store()

    var body: some Scene {
        MenuBarExtra {
            PanelView().environmentObject(store)
        } label: {
            HStack(spacing: 2) {
                Image(nsImage: icon)
                if store.unread > 0 { Text("\(store.unread)") }
            }
        }
        .menuBarExtraStyle(.window)
    }

    var icon: NSImage {
        let (name, color): (String, NSColor?) =
            store.down ? ("antenna.radiowaves.left.and.right.slash", nil)
            : store.paused ? ("pause.circle", nil)
            : ("antenna.radiowaves.left.and.right", .systemGreen)
        let base = NSImage(systemSymbolName: name, accessibilityDescription: "FoBridge") ?? NSImage()
        let badge = !store.permsMissing.isEmpty
        guard badge || color != nil else { base.isTemplate = true; return base }
        let tinted = base.withSymbolConfiguration(.init(paletteColors: [color ?? .labelColor])) ?? base
        guard badge else { tinted.isTemplate = false; return tinted }
        let sz = tinted.size
        let img = NSImage(size: sz, flipped: false) { r in
            tinted.draw(in: r)
            let d: CGFloat = 6
            NSColor.systemOrange.setFill()
            NSBezierPath(ovalIn: NSRect(x: r.maxX - d, y: r.maxY - d, width: d, height: d)).fill()
            return true
        }
        img.isTemplate = false
        return img
    }
}

struct PanelView: View {
    @EnvironmentObject var s: Store

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            header
            Toggle("Allow Fo to control this Mac", isOn: Binding(get: { !s.paused }, set: s.setAllowed))
                .toggleStyle(.switch).disabled(s.down)
            Divider()
            messageBox
            Divider()
            activity
            inboxSection
            Divider()
            PermissionsSection()
            Divider()
            buttons
        }
        .padding(14).frame(width: 360)
    }

    func dot(_ ok: Bool?, _ label: String) -> some View {
        HStack(spacing: 6) {
            Circle().fill(ok == true ? .green : ok == false ? .red : .gray).frame(width: 8, height: 8)
            Text(label).font(.callout)
        }
    }

    var header: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack { Text("FoBridge").font(.headline); Spacer(); Text(s.status?.version.map { "v\($0)" } ?? "").font(.caption).foregroundStyle(.secondary) }
            dot(!s.down, s.down ? "Daemon down" : "Daemon running")
            dot(s.down ? nil : s.status?.public_ok, "Public endpoint " + (s.status?.public_ok == true ? "reachable" : s.status?.public_ok == false ? "unreachable" : "unknown"))
            dot(s.down ? nil : s.status?.fo?.authorized ?? false, s.status?.fo?.authorized == true ? "Fo account linked" : "Fo account not linked")
            if let e = s.status?.fo?.error { Text(e).font(.caption).foregroundStyle(.red).lineLimit(2) }
        }
    }

    var messageBox: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                TextField("Message Fo…", text: $s.text).textFieldStyle(.roundedBorder).onSubmit(send)
                Button("Send", action: send).disabled(s.sending || s.down || s.text.isEmpty)
            }
            HStack {
                Button("New thread", action: s.newThread).buttonStyle(.link).font(.caption).disabled(s.conversationId == nil)
                if s.conversationId != nil { Text("in thread").font(.caption2).foregroundStyle(.secondary) }
            }
            if let st = s.replyStatus { Text("Status: \(st)").font(.caption).foregroundStyle(.orange) }
            if s.sending { HStack { ProgressView().controlSize(.small); Text("Waiting for Fo…").font(.caption).foregroundStyle(.secondary) } }
            if let r = s.reply {
                ScrollView { Text(r).font(.callout).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }.frame(maxHeight: 110)
            }
        }
    }

    func send() { s.send(s.text); s.text = "" }

    var activity: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text("Recent activity").font(.subheadline).bold()
            let evs = Array((s.status?.events ?? []).suffix(8).reversed())
            if evs.isEmpty { Text("Nothing yet").font(.caption).foregroundStyle(.secondary) }
            ForEach(evs) { e in
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(hhmm(e.ts)).font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    Text(e.name ?? e.kind ?? "").font(.caption).bold()
                    Text(e.summary ?? "").font(.caption).lineLimit(1).truncationMode(.tail)
                }.foregroundStyle(e.ok == false ? Color.red : Color.primary)
            }
        }
    }

    var inboxSection: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text("From Fo").font(.subheadline).bold()
                if s.unread > 0 { Text("\(s.unread)").font(.caption2).bold().padding(.horizontal, 6).background(Capsule().fill(.red)).foregroundStyle(.white) }
                Spacer()
                if s.unread > 0 { Button("Mark read", action: s.markRead).buttonStyle(.link).font(.caption) }
            }
            if s.inbox.isEmpty { Text("No messages").font(.caption).foregroundStyle(.secondary) }
            ForEach(s.inbox) { i in
                Text("\(hhmm(i.ts ?? "")) \(i.text ?? "")").font(.caption).lineLimit(3)
            }
        }
    }

    var buttons: some View {
        VStack(alignment: .leading, spacing: 6) {
            if let n = s.note { Text(n).font(.caption).foregroundStyle(.secondary) }
            HStack {
                Button("Copy MCP URL", action: s.copyURL).disabled(s.status?.mcp_url == nil)
                if s.status?.fo?.authorized == false { Button("Link Fo account", action: s.link) }
                Button("Open Fo", action: s.openFo)
                Button("Setup assistant…", action: s.openSetup)
            }
            Button("Pause for 1 hour", action: s.pauseOneHour).disabled(s.down || s.paused)
            HStack {
                Button("Open logs folder", action: s.openLogs)
                Button("Restart daemon", action: s.restartDaemon)
                Spacer()
                Button("Quit") { NSApplication.shared.terminate(nil) }
            }
        }
    }

    func hhmm(_ ts: String) -> String {
        guard let d = try? Date(ts, strategy: .iso8601) else { return String(ts.dropFirst(11).prefix(5)) }
        return d.formatted(date: .omitted, time: .shortened)
    }
}

struct PermissionsSection: View {
    @EnvironmentObject var s: Store

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Button { s.permsOpen.toggle() } label: {
                HStack(spacing: 4) {
                    Image(systemName: s.permsOpen ? "chevron.down" : "chevron.right").font(.caption2).frame(width: 10)
                    Text("Permissions").font(.subheadline).bold()
                    Spacer()
                    if s.perms == nil { Text("unknown").font(.caption).foregroundStyle(.secondary) }
                    else if s.permsMissing.isEmpty { Text("All allowed ✓").font(.caption).foregroundStyle(.green) }
                    else { Text("\(s.permsMissing.count) missing").font(.caption).foregroundStyle(.orange) }
                }.contentShape(Rectangle())
            }.buttonStyle(.plain)
            if s.permsOpen {
                ForEach(s.permRows, id: \.key) { row in
                    HStack(spacing: 6) {
                        Image(systemName: row.item.ok == true ? "checkmark.circle.fill" : row.item.ok == false ? "xmark.circle.fill" : "questionmark.circle")
                            .foregroundStyle(row.item.ok == true ? .green : row.item.ok == false ? .red : .gray)
                        Text(row.item.label ?? row.key).font(.caption).help(row.item.detail ?? "")
                        Spacer()
                        if row.item.ok != true, row.item.fixable != nil {
                            Button("Fix") { s.fixPerm(row.key) }.controlSize(.mini)
                        }
                    }
                }
                HStack {
                    Button("Re-check", action: s.recheckPerms).disabled(s.checkingPerms || s.down)
                    if s.checkingPerms { ProgressView().controlSize(.small) }
                    Spacer()
                    if !s.permsMissing.isEmpty { Button("Fix all") { s.fixPerm("all") }.disabled(s.down) }
                }.controlSize(.small)
            }
        }
    }
}
