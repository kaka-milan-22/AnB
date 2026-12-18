// Synthetic, offline rendering and decision tests. No signing or network.
import AppKit
import LocalAuthentication
import SwiftUI

func testControls() {
  for action: Action in [.escape, .cancel, .close, .approve, .expired] {
    let d = Decision()
    precondition(d.finish(action, valid: true))
    precondition(!d.finish(.approve, valid: true))
    precondition(d.result == (action == .approve ? 1 : action == .expired ? -2 : 0))
  }
  let late = Decision()
  precondition(late.finish(.approve, valid: false) && late.result == -2)
  precondition(authenticationError(LAError(.userCancel)) == -1)
  precondition(authenticationError(LAError(.systemCancel)) == -1)
  precondition(authenticationError(LAError(.appCancel)) == -1)
  precondition(authenticationError(NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed))) == -4)
  precondition(authenticationError(LAError(.authenticationFailed)) == -4)
  precondition(authenticationError(LAError(.biometryLockout)) == -3)
  precondition(KeyPurpose.tls.flags == [.privateKeyUsage])
  precondition(KeyPurpose.touchID.flags == [.privateKeyUsage, .biometryCurrentSet])
  precondition(KeyPurpose.devicePassword.flags == [.privateKeyUsage, .devicePasscode])
  precondition(KeyPurpose.devicePassword.accessControl() != nil)
  precondition(KeyPurpose(rawValue: 3) == nil)
  print("PASS distinct TLS, Touch ID and Device Password controls")
}

@available(macOS 13.0, *)
@MainActor func previews() throws {
  let app = NSApplication.shared
  app.setActivationPolicy(.prohibited)
  app.appearance = NSAppearance(named: .darkAqua)
  let h = String(repeating: "ab12cd34", count: 8)
  let start = Int64(Date().timeIntervalSince1970 * 1000)
  for op in ["import", "delete", "reveal", "overwrite", "scan", "expired", "details", "english"]
  {
    let c = Review(
      Requester: "kaka", Approver: "kaka",
      Operation: ["expired", "details", "english"].contains(op) ? "overwrite" : op,
      Target: op == "reveal" ? "Interactive Terminal" : "Bob vault",
      Parameters: h, ID: h, Instance: h, Nonce: h, Channel: h, Fingerprint: h, Snapshot: h,
      Keys: ["dev.touchid-test"], Namespaces: ["dev"], Issued: start - 2000,
      Expires: start + 28000, Revision: 2, Version: 401, Environment: "test",
      ApprovalMode: op == "details" ? "device-password" : "touch-id")
    let copy = Copy(item: c)
    precondition(c.safe)
    if op == "reveal" {
      precondition(copy.reason == "Approve: Reveal Secret dev.touchid-test")
      precondition(copy.style.title == "Reveal Secret" && copy.destination == "Interactive Terminal")
      precondition(copy.style.warning.contains("terminal scrollback"))
    }
    if op == "delete" { precondition(copy.reason == "Approve: Delete secret dev.touchid-test") }
    if op == "overwrite" {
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
testControls()
if #available(macOS 13.0, *), CommandLine.arguments.count == 2 {
  try MainActor.assumeIsolated { try previews() }
}
