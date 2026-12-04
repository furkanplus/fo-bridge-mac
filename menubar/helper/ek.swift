// fobridge-ek: tiny EventKit CLI for the fo-bridge daemon (JSON out). Runs as a child of FoBridge.app,
// so the Calendars/Reminders permission is FoBridge's.
// Usage: fobridge-ek events <days> | calendars | reminders [list] | reminder-lists |
//        add-reminder <title> [list] [dueISO] [notes] | complete <title> |
//        add-event <title> <startISO> [endISO] [calendar] [notes]
import EventKit
import Foundation

let store = EKEventStore()
let args = Array(CommandLine.arguments.dropFirst())
func out(_ v: Any) {
    let d = try! JSONSerialization.data(withJSONObject: v, options: [.sortedKeys])
    FileHandle.standardOutput.write(d); exit(0)
}
func fail(_ m: String) -> Never { FileHandle.standardError.write(Data((m + "\n").utf8)); exit(1) }
let iso = ISO8601DateFormatter()
func parseDate(_ s: String) -> Date? {
    if let d = iso.date(from: s) { return d }
    for f in ["yyyy-MM-dd'T'HH:mm:ss", "yyyy-MM-dd'T'HH:mm", "yyyy-MM-dd HH:mm", "yyyy-MM-dd"] {
        let df = DateFormatter(); df.dateFormat = f; df.timeZone = .current
        if let d = df.date(from: s) { return d }
    }
    return nil
}
func str(_ d: Date?) -> Any { d.map { iso.string(from: $0) } ?? NSNull() }
func access(_ t: EKEntityType) {
    let sem = DispatchSemaphore(value: 0); var ok = false
    if t == .event { store.requestFullAccessToEvents { g, _ in ok = g; sem.signal() } }
    else { store.requestFullAccessToReminders { g, _ in ok = g; sem.signal() } }
    _ = sem.wait(timeout: .now() + 60)
    if !ok { fail("no \(t == .event ? "Calendars" : "Reminders") access for FoBridge (System Settings > Privacy & Security)") }
}
func fetchReminders(_ cals: [EKCalendar]?) -> [EKReminder] {
    let sem = DispatchSemaphore(value: 0); var res: [EKReminder] = []
    store.fetchReminders(matching: store.predicateForIncompleteReminders(withDueDateStarting: nil, ending: nil, calendars: cals)) {
        res = $0 ?? []; sem.signal()
    }
    _ = sem.wait(timeout: .now() + 30); return res
}
guard let cmd = args.first else { fail("usage: see header") }
switch cmd {
case "calendars":
    access(.event); out(store.calendars(for: .event).map { ["title": $0.title, "source": $0.source.title] })
case "events":
    access(.event)
    let days = Double(args.count > 1 ? args[1] : "1") ?? 1
    let start = Calendar.current.startOfDay(for: Date())
    let pred = store.predicateForEvents(withStart: start, end: start.addingTimeInterval(days * 86400), calendars: nil)
    out(store.events(matching: pred).sorted { $0.startDate < $1.startDate }.map {
        ["title": $0.title ?? "", "start": str($0.startDate), "end": str($0.endDate), "allDay": $0.isAllDay,
         "calendar": $0.calendar.title, "location": $0.location ?? "", "notes": String(($0.notes ?? "").prefix(500))] as [String: Any]
    })
case "add-event":
    access(.event)
    guard args.count >= 3, let s = parseDate(args[2]) else { fail("add-event <title> <start> [end] [calendar] [notes]") }
    let e = EKEvent(eventStore: store); e.title = args[1]; e.startDate = s
    e.endDate = args.count > 3 && !args[3].isEmpty ? (parseDate(args[3]) ?? s.addingTimeInterval(3600)) : s.addingTimeInterval(3600)
    e.calendar = (args.count > 4 && !args[4].isEmpty ? store.calendars(for: .event).first { $0.title == args[4] } : nil) ?? store.defaultCalendarForNewEvents
    if args.count > 5 { e.notes = args[5] }
    do { try store.save(e, span: .thisEvent) } catch { fail("save failed: \(error)") }
    out(["created": e.title ?? "", "calendar": e.calendar.title, "start": str(e.startDate)])
case "reminder-lists":
    access(.reminder)
    let cals = store.calendars(for: .reminder); let open = fetchReminders(cals)
    out(cals.map { c in ["name": c.title, "open": open.filter { $0.calendar == c }.count] as [String: Any] })
case "reminders":
    access(.reminder)
    let cals = args.count > 1 && !args[1].isEmpty ? store.calendars(for: .reminder).filter { $0.title == args[1] } : nil
    out(fetchReminders(cals).prefix(300).map {
        ["title": $0.title ?? "", "list": $0.calendar.title, "notes": String(($0.notes ?? "").prefix(300)),
         "due": str($0.dueDateComponents.flatMap { Calendar.current.date(from: $0) })] as [String: Any]
    })
case "add-reminder":
    access(.reminder)
    guard args.count >= 2 else { fail("add-reminder <title> [list] [due] [notes]") }
    let r = EKReminder(eventStore: store); r.title = args[1]
    r.calendar = (args.count > 2 && !args[2].isEmpty ? store.calendars(for: .reminder).first { $0.title == args[2] } : nil) ?? store.defaultCalendarForNewReminders()
    if args.count > 3, !args[3].isEmpty, let d = parseDate(args[3]) {
        r.dueDateComponents = Calendar.current.dateComponents([.year, .month, .day, .hour, .minute], from: d)
    }
    if args.count > 4 { r.notes = args[4] }
    do { try store.save(r, commit: true) } catch { fail("save failed: \(error)") }
    out(["added": r.title ?? "", "list": r.calendar.title])
case "complete":
    access(.reminder)
    guard args.count >= 2, let r = fetchReminders(nil).first(where: { $0.title == args[1] }) else { fail("no open reminder with that title") }
    r.isCompleted = true
    do { try store.save(r, commit: true) } catch { fail("save failed: \(error)") }
    out(["completed": r.title ?? "", "list": r.calendar.title])
default: fail("unknown command \(cmd)")
}
