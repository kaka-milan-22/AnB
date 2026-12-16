// Synthetic, offline rendering and decision tests. No signing or network.
import AppKit
import LocalAuthentication
import SwiftUI

@available(macOS 13.0, *)
@MainActor func previews() throws {
  let tls = "Authenticate the AnB human identity"
  precondition(authenticationReason(tls, chinese: true) == "验证身份以连接 AnB")
  precondition(authenticationReason(tls, chinese: false) == "Authenticate to connect to AnB")
  let app = NSApplication.shared
  app.setActivationPolicy(.prohibited)
  app.appearance = NSAppearance(named: .darkAqua)
  let h = String(repeating: "ab12cd34", count: 8)
  let start = Int64(Date().timeIntervalSince1970 * 1000)
  for action: Action in [.escape, .cancel, .close, .approve, .expired] {
    let d = Decision()
    precondition(d.finish(action, valid: true))
    precondition(!d.finish(.approve, valid: true))
    precondition(d.result == (action == .approve ? 1 : action == .expired ? -2 : 0))
  }
  let late = Decision()
  precondition(late.finish(.approve, valid: false) && late.result == -2)
  precondition(authenticationError(LAError(.userCancel)) == -1)
  precondition(authenticationError(LAError(.authenticationFailed)) == -2)
  precondition(authenticationError(LAError(.biometryLockout)) == -2)
  for op in ["create", "delete", "reveal", "overwrite", "approve", "expired", "details", "english"]
  {
    let exec = op == "approve"
    let c = Review(
      Requester: exec ? "codex" : "kaka", Approver: "kaka",
      Operation: ["expired", "details", "english"].contains(op) ? "create" : op,
      Target: exec
        ? "Brokered github-read ticket \(h) github.com/sample/project"
        : op == "reveal" ? "private operator display" : "Bob vault",
      Parameters: h, ID: h, Instance: h, Nonce: h, Channel: h, Fingerprint: h, Snapshot: h,
      Keys: ["dev.human-touchid-test"], Namespaces: ["dev"], Issued: start - 2000,
      Expires: start + 28000, Revision: 2, Version: 4)
    let copy = Copy(item: c, zh: op != "english")
    precondition(authenticationReason(copy.reason, chinese: copy.zh) == copy.reason)
    if op == "create" { precondition(copy.reason == "批准创建密钥 dev.human-touchid-test") }
    if op == "reveal" { precondition(copy.reason == "批准查看密钥 dev.human-touchid-test") }
    if op == "delete" { precondition(copy.reason == "批准删除密钥 dev.human-touchid-test") }
    if op == "create" {
      let panel = ReviewPanel(copy)
      precondition(panel.host!.frame.height > 400)
      func press(_ code: UInt16) {
        let e = NSEvent.keyEvent(
          with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0,
          windowNumber: panel.windowNumber, context: nil, characters: "",
          charactersIgnoringModifiers: "", isARepeat: false, keyCode: code)!
        panel.sendEvent(e)
      }
      press(36)
      press(76)
      precondition(panel.decision.result == nil)
      press(53)
      panel.end(.approve)
      precondition(panel.decision.result == 0)
      let close = ReviewPanel(copy)
      precondition(!close.windowShouldClose(close) && close.decision.result == 0)
      let double = ReviewPanel(copy)
      double.end(.approve)
      double.end(.approve)
      precondition(double.decision.result == 1)
      print("PASS offscreen panel Esc/Enter/close and one-shot actions")
    }
    let view = ApprovalView(
      copy: copy, seconds: op == "expired" ? 0 : 28,
      expanded: .constant(op == "details"), finish: { _ in })
    let host = NSHostingView(rootView: view)
    host.appearance = app.appearance
    host.setFrameSize(host.fittingSize)
    let w = NSWindow(
      contentRect: host.bounds, styleMask: .borderless, backing: .buffered, defer: false)
    w.contentView = host
    host.layoutSubtreeIfNeeded()
    let rep = NSBitmapImageRep(
      bitmapDataPlanes: nil, pixelsWide: Int(host.bounds.width * 2),
      pixelsHigh: Int(host.bounds.height * 2), bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true,
      isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = host.bounds.size
    host.cacheDisplay(in: host.bounds, to: rep)
    try rep.representation(using: .png, properties: [:])!.write(
      to: URL(fileURLWithPath: CommandLine.arguments[1] + "/" + op + ".png"))
    print(op, host.bounds.size)
  }
  print("PASS decision model, expiry, reason and synthetic LA errors")
}
if #available(macOS 13.0, *) { try MainActor.assumeIsolated { try previews() } }
