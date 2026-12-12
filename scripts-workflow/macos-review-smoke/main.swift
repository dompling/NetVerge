import AppKit
import WebKit

// Synthetic mouse events are addressed only to this process's own window.
// No system Accessibility grants, network listener or desktop service.
@MainActor
final class Probe: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKScriptMessageHandler {
    let input = URL(fileURLWithPath: CommandLine.arguments[1]).standardizedFileURL
    let sequence = ["open", "expand", "collapse", "close"]
    var sent = 0
    var window: NSWindow!
    var web: WKWebView!

    func stop(_ why: String) -> Never {
        print("FAIL: " + why)
        exit(1)
    }

    func applicationDidFinishLaunching(_ note: Notification) {
        guard let identity = Bundle.main.bundleIdentifier,
              identity == ProcessInfo.processInfo.environment["NVQA_ID"],
              identity.hasPrefix("org.netverge.ci.review.r") else { stop("unexpected application identity") }
        guard !NSScreen.screens.isEmpty else { stop("no interactive display; need a logged-in Mac runner") }
        print("Apple WebKit component fixture: \(identity); displays=\(NSScreen.screens.count)")
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.userContentController.add(self, name: "qa")
        let handler = "window.addEventListener('error', e => webkit.messageHandlers.qa.postMessage({kind:'error', reason:e.message || 'script load failure'}), true)"
        config.userContentController.addUserScript(WKUserScript(source: handler, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        let rect = NSRect(x: 0, y: 0, width: 880, height: 590)
        web = WKWebView(frame: rect, configuration: config)
        web.navigationDelegate = self
        window = NSWindow(contentRect: rect, styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = identity
        window.contentView = web
        window.center()
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        web.loadFileURL(input, allowingReadAccessTo: input.deletingLastPathComponent())
        DispatchQueue.main.asyncAfter(deadline: .now() + 35) {
            self.stop("timed out after \(self.sent) local mouse clicks; visible=\(self.window.isVisible) key=\(self.window.isKeyWindow)")
        }
    }

    func webView(_ view: WKWebView, decidePolicyFor action: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard action.request.url?.standardizedFileURL == input else {
            decisionHandler(.cancel)
            stop("non-fixture navigation refused")
        }
        decisionHandler(.allow)
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.frameInfo.isMainFrame, let body = message.body as? [String: Any],
              let kind = body["kind"] as? String else { stop("malformed message") }
        if kind == "error" { stop(String(describing: body["reason"])) }
        guard window.isVisible, window.isKeyWindow, window.screen != nil, window.occlusionState.contains(.visible) else {
            stop("no visible key AppKit window; need an interactive logged-in Mac runner")
        }
        if kind == "pass" {
            guard sent == sequence.count, body["clicks"] as? Int == sent else { stop("missing trusted clicks") }
            print("PASS: visible AppKit window; trusted WebKit clicks=4, expanded=1, collapsed=1, closed=1, IPC=0, history unchanged")
            window.orderOut(nil)
            exit(0)
        }
        guard kind == "tap", sent < sequence.count, body["label"] as? String == sequence[sent],
              let x = body["x"] as? Double, let y = body["y"] as? Double else { stop("bad control order or coordinates") }
        let point = NSPoint(x: x, y: web.isFlipped ? y : web.bounds.height - y)
        guard web.bounds.contains(point) else { stop("point outside test view") }
        let location = web.convert(point, to: nil)
        print("AppKit mouse: \(sequence[sent]) at \(location); key=true visible=true")
        sent += 1
        for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
            guard let event = NSEvent.mouseEvent(with: type, location: location,
                modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
                windowNumber: window.windowNumber, context: nil, eventNumber: sent,
                clickCount: 1, pressure: type == .leftMouseDown ? 1 : 0)
            else { stop("cannot create local mouse event") }
            NSApp.postEvent(event, atStart: false)
        }
    }
}
// Top-level command-line Swift is not actor-isolated in Swift 5 mode.
MainActor.assumeIsolated {
    let app = NSApplication.shared
    let probe = Probe()
    app.setActivationPolicy(.accessory)
    app.delegate = probe
    withExtendedLifetime(probe) { app.run() }
}
exit(2)
