import Foundation

/// Runs the fo-bridge daemon as a child process and keeps it alive.
/// Uses plain Process (no responsibility disclaiming) so TCC prompts attribute to this app.
final class Supervisor: @unchecked Sendable {
    static let shared = Supervisor()
    /// Repo checkout the app was built from: Info.plist FoBridgeRoot (set by build.sh),
    /// else two levels above the bundle (<root>/build/FoBridge.app).
    static let root: String = {
        if let r = Bundle.main.object(forInfoDictionaryKey: "FoBridgeRoot") as? String, !r.isEmpty { return r }
        return Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().path
    }()
    static let exe = root + "/.venv/bin/fo-bridge"
    static let logsDir = root + "/logs"
    static let logPath = logsDir + "/daemon.log"
    static let delays: [Double] = [1, 2, 5, 10, 30]

    private let q = DispatchQueue(label: "supervisor")
    private var proc: Process?
    private var wanted = false
    private var attempt = 0
    private var startedAt = Date()
    private var spawning = false
    private var orphanWaits = 0
    private var failures = 0
    private var watchdog: DispatchSourceTimer?
    private let disabled = ProcessInfo.processInfo.environment["FOBRIDGE_NO_SUPERVISE"] == "1"

    func start() {
        q.async {
            guard !self.disabled else { return }
            self.wanted = true; self.spawn(); self.startWatchdog()
        }
    }

    private func startWatchdog() {  // runs on q
        guard watchdog == nil else { return }
        let t = DispatchSource.makeTimerSource(queue: q)
        t.schedule(deadline: .now() + 15, repeating: 15)
        t.setEventHandler { [weak self] in self?.watchdogTick() }
        t.resume(); watchdog = t
    }

    private static func probe(_ done: @escaping @Sendable (Bool) -> Void) {
        var r = URLRequest(url: URL(string: "http://127.0.0.1:9132/healthz")!, timeoutInterval: 2)
        r.httpMethod = "GET"
        URLSession.shared.dataTask(with: r) { _, resp, err in
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            done(err == nil && (200..<300).contains(code))
        }.resume()
    }

    private func watchdogTick() {  // runs on q
        guard wanted, let p = proc, p.isRunning, Date().timeIntervalSince(startedAt) > 40 else { failures = 0; return }
        Self.probe { [weak self] ok in
            self?.q.async {
                guard let self, self.wanted, self.proc === p, p.isRunning else { return }
                if ok { self.failures = 0; return }
                self.failures += 1
                guard self.failures >= 4 else { return }
                self.failures = 0
                self.log("watchdog: daemon unresponsive, restarting")
                p.terminate()
                self.q.asyncAfter(deadline: .now() + 5) {
                    if p.isRunning { kill(p.processIdentifier, SIGKILL) }
                }
            }
        }
    }

    /// User-requested restart: kill child, respawn immediately, reset backoff.
    func restart() {
        q.async {
            guard !self.disabled else { return }
            self.wanted = true; self.attempt = 0
            if let p = self.proc, p.isRunning {
                p.terminate()
                self.q.asyncAfter(deadline: .now() + 5) { if p.isRunning { kill(p.processIdentifier, SIGKILL) } }
            } else { self.spawn() }
        }
    }

    /// Blocking: SIGTERM, then SIGKILL after 5s. Call on app quit.
    func stopAndWait() {
        var p: Process?
        q.sync { wanted = false; p = proc }
        guard let p, p.isRunning else { return }
        p.terminate()
        let deadline = Date().addingTimeInterval(5)
        while p.isRunning && Date() < deadline { usleep(50_000) }
        if p.isRunning { kill(p.processIdentifier, SIGKILL) }
    }

    private func log(_ s: String) {
        let line = "[\(Date().formatted(.iso8601))] supervisor: \(s)\n"
        if let h = FileHandle(forWritingAtPath: Self.logPath) { h.seekToEndOfFile(); h.write(Data(line.utf8)); try? h.close() }
    }

    private func spawn() {  // runs on q
        guard wanted, !spawning, proc == nil || proc?.isRunning == false else { return }
        spawning = true
        Self.probe { [weak self] alive in
            self?.q.async {
                guard let self else { return }
                self.spawning = false
                guard self.wanted, self.proc == nil || self.proc?.isRunning == false else { return }
                if alive && self.orphanWaits < 3 {
                    self.orphanWaits += 1
                    self.log("something already answers on 9132 (orphaned daemon?); waiting 5s (\(self.orphanWaits)/3)")
                    self.q.asyncAfter(deadline: .now() + 5) { [weak self] in self?.spawn() }
                    return
                }
                if alive { self.log("orphan still answering after 3 waits; spawning anyway") }
                self.orphanWaits = 0
                self.doSpawn()
            }
        }
    }

    private func doSpawn() {  // runs on q
        try? FileManager.default.createDirectory(atPath: Self.logsDir, withIntermediateDirectories: true)
        if !FileManager.default.fileExists(atPath: Self.logPath) { FileManager.default.createFile(atPath: Self.logPath, contents: nil) }
        guard FileManager.default.isExecutableFile(atPath: Self.exe) else {
            log("\(Self.exe) not found; retrying"); schedule(); return
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: Self.exe)
        p.arguments = ["serve"]
        p.currentDirectoryURL = URL(fileURLWithPath: Self.root)
        var env = ProcessInfo.processInfo.environment
        env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:\(NSHomeDirectory())/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        p.environment = env
        // Rotate before each spawn: keep daemon.log under ~10 MB (one .1 generation).
        if let sz = (try? FileManager.default.attributesOfItem(atPath: Self.logPath))?[.size] as? Int, sz > 10_000_000 {
            try? FileManager.default.removeItem(atPath: Self.logPath + ".1")
            try? FileManager.default.moveItem(atPath: Self.logPath, toPath: Self.logPath + ".1")
        }
        // O_APPEND so the child's writes and the supervisor's own lines never overwrite each other.
        let fd = open(Self.logPath, O_WRONLY | O_APPEND | O_CREAT, 0o644)
        if fd >= 0 { let h = FileHandle(fileDescriptor: fd, closeOnDealloc: true); p.standardOutput = h; p.standardError = h }
        p.terminationHandler = { [weak self] pr in
            self?.q.async {
                guard let self, self.proc === pr else { return }
                self.log("daemon exited (status \(pr.terminationStatus))")
                self.proc = nil
                if self.wanted { self.schedule() }
            }
        }
        do {
            try p.run(); proc = p; startedAt = Date(); failures = 0; log("started pid \(p.processIdentifier)")
        } catch { log("launch failed: \(error)"); schedule() }
    }

    private func schedule() {
        let d: Double
        if Date().timeIntervalSince(startedAt) >= 20 { attempt = 0; d = 1 }  // ran long enough: quick restart
        else { d = Self.delays[min(attempt, Self.delays.count - 1)]; attempt += 1 }
        startedAt = Date()  // so repeated launch failures don't count as healthy
        q.asyncAfter(deadline: .now() + d) { [weak self] in self?.spawn() }
    }
}
