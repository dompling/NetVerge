import AppKit
import CoreGraphics
import Foundation

let path = URL(fileURLWithPath: CommandLine.arguments[1]).resolvingSymlinksInPath().path
let identity = CommandLine.arguments[2]
let exe = path + "/Contents/MacOS/" + CommandLine.arguments[3]
func tick() { RunLoop.current.run(until: Date(timeIntervalSinceNow: 0.2)) }
func apps() -> [NSRunningApplication] {
    NSRunningApplication.runningApplications(withBundleIdentifier: identity)
}
func ours(_ app: NSRunningApplication) -> Bool {
    app.processIdentifier > 1 && app.bundleIdentifier == identity &&
    app.bundleURL?.resolvingSymlinksInPath().path == path &&
    app.executableURL?.resolvingSymlinksInPath().path == exe
}
func window(_ pid: pid_t) -> (Int, Int, Int)? {
    // Read metadata only. No screenshots, AX prompts, simulated input or root access.
    guard let rows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements],
                                                  kCGNullWindowID) as? [[String: Any]] else { return nil }
    for row in rows {
        guard let owner = row[kCGWindowOwnerPID as String] as? NSNumber, owner.int32Value == pid,
              let layer = row[kCGWindowLayer as String] as? NSNumber, layer.intValue == 0,
              let id = row[kCGWindowNumber as String] as? NSNumber,
              let alpha = row[kCGWindowAlpha as String] as? NSNumber, alpha.doubleValue > 0,
              let bounds = row[kCGWindowBounds as String] as? [String: NSNumber],
              let width = bounds["Width"]?.intValue, width >= 520,
              let height = bounds["Height"]?.intValue, height >= 520 else { continue }
        return (id.intValue, width, height)
    }
    return nil
}
func observe() throws -> Bool {
    guard apps().isEmpty, !NSScreen.screens.isEmpty else {
        print("FAIL: nonempty application identity or no display")
        return false
    }
    let opener = Process()
    opener.executableURL = URL(fileURLWithPath: "/usr/bin/open")
    opener.arguments = ["-n", path]
    try opener.run()
    opener.waitUntilExit()
    print("RESULT: open_status=\(opener.terminationStatus) displays=\(NSScreen.screens.count)")
    guard opener.terminationStatus == 0 else { return false }
    var previous: Int?
    var started: NSRunningApplication?
    var samples = 0
    let end = Date(timeIntervalSinceNow: 35)
    while Date() < end {
        tick()
        if let running = started, running.isTerminated {
            print("FAIL: observed app exited before stable window")
            return false
        }
        let candidates = apps()
        guard candidates.count == 1, let candidate = candidates.first, ours(candidate) else { continue }
        if started == nil {
            started = candidate
            print("RESULT: verified app path, executable and ID; pid=\(candidate.processIdentifier)")
        }
        guard candidate.processIdentifier == started?.processIdentifier, !candidate.isHidden,
              let (win, width, height) = window(candidate.processIdentifier) else {
            samples = 0
            continue
        }
        samples = win == previous ? samples + 1 : 1
        previous = win
        if samples == 8 {
            print("PASS: Tauri PID=\(candidate.processIdentifier) window_id=\(win) layer=0 on_screen=true size=\(width)x\(height) consecutive=\(samples)")
            return true
        }
    }
    print("FAIL: no stable product window; observed_process=\(started != nil) last_samples=\(samples)")
    return false
}
func clean() -> Bool {
    var forced = false
    for app in apps() where ours(app) && !app.isTerminated {
        _ = app.terminate()
        let deadline = Date(timeIntervalSinceNow: 15)
        while !app.isTerminated && Date() < deadline { tick() }
        if !app.isTerminated && ours(app) {
            forced = true
            _ = app.forceTerminate()
            let limit = Date(timeIntervalSinceNow: 4)
            while !app.isTerminated && Date() < limit { tick() }
        }
    }
    tick()
    let remaining = apps().count
    print("RESULT: app_processes_remaining=\(remaining) forced=\(forced)")
    return remaining == 0
}
var ok = false
do { ok = try observe() } catch { print("FAIL: \(error.localizedDescription)") }
let gone = clean()
if !ok || !gone { exit(1) }
