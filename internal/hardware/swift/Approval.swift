import AppKit
import SwiftUI

var prefersChinese: Bool {
  Locale.preferredLanguages.first?.hasPrefix("zh") == true
}

// Exact projection of the verified v4 challenge. Never pass a Request or a
// Response here. The same immutable model supplies the window and LA reason.
struct Review: Decodable {
  let Requester, Approver, Operation, Target, Parameters, ID: String
  let Instance, Nonce, Channel, Fingerprint, Snapshot: String
  let Keys, Namespaces: [String]
  let Issued, Expires: Int64
  let Revision: UInt64
  let Version: Int
  var expiration: Date { Date(timeIntervalSince1970: Double(Expires) / 1000) }
  var executor: Bool { Operation == "exec" || Operation == "approve" }
  var safe: Bool {
    let fields = Keys + Namespaces + [Target, Requester, Approver]
    return fields.allSatisfy { s in
      !s.unicodeScalars.contains { u in
        [.control, .format, .lineSeparator, .paragraphSeparator].contains(
          u.properties.generalCategory)
      }
    }
  }
}

struct Copy {
  let item: Review
  let zh: Bool
  func l(_ cn: String, _ en: String) -> String { zh ? cn : en }
  var style: (title: String, symbol: String, color: Color, warning: String) {
    switch item.Operation {
    case "create": return (l("创建密钥", "Create secret"), "touchid", .mint, "")
    case "overwrite":
      return (
        l("覆盖密钥", "Overwrite secret"), "exclamationmark.triangle", .orange,
        l("现有值将被替换。", "The current value will be replaced.")
      )
    case "delete":
      return (
        l("删除密钥", "Delete secret"), "trash", .red,
        l("删除后无法在此撤销。", "This deletion cannot be undone here.")
      )
    case "reveal":
      return (
        l("查看密钥", "Reveal secret"), "eye", .orange,
        l("批准后将显示明文。请确认周围环境安全。", "Plaintext will be visible on screen. Check your surroundings.")
      )
    case "exec", "approve":
      return (
        l("读取 GitHub 仓库信息", "Read GitHub repository metadata"), "network", .blue,
        l("Bob 使用密钥发起 GitHub API GET 请求。", "Bob will use the secret for a GitHub API GET.")
      )
    case "import":
      return (
        l("导入密钥", "Import secrets"), "square.and.arrow.down", .mint, l("仅创建新密钥", "Create only")
      )
    case "template", "write":
      return (
        l("导出密钥", "Export secrets"), "doc.badge.arrow.up", .orange,
        l("目标文件将包含明文。", "Destination will contain plaintext.")
      )
    case "run", "shell":
      return (
        l("运行命令", "Run command"), "terminal", .orange,
        l("目标进程将获得明文。", "The process will receive plaintext.")
      )
    default:
      return (l("检查敏感内容", "Inspect sensitive content"), "checkmark.shield", .orange, item.Operation)
    }
  }
  var destination: String {
    switch item.Target {
    case "Bob vault": return "Bob Vault"
    case "private operator display": return l("本机屏幕", "Local display")
    default:
      let fields = item.Target.split(separator: " ")
      if item.executor, let repo = fields.last {
        return "\(repo)\n\(fields[item.Operation == "exec" ? 2 : 1])"
      }
      return item.Target
    }
  }
  var reason: String {
    if ["write", "template", "shell", "run", "redact", "scan", "read"].contains(item.Operation) {
      return l("批准", "Approve ") + style.title + " · " + item.Operation + " · " + item.ID.prefix(8)
    }
    let target =
      item.executor
      ? String(item.Target.split(separator: " ").last ?? "")
      : (item.Keys.count == 1 ? item.Keys[0] : l("\(item.Keys.count) 项", "\(item.Keys.count) keys"))
    return l("批准\(style.title) \(target)", "Approve: \(style.title) \(target)")
  }
  var details: [(String, String)] {
    let c = item
    let iso = ISO8601DateFormatter()
    iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return [
      ("Request ID", c.ID), ("Parameters SHA-256", c.Parameters),
      ("Policy Revision", String(c.Revision)),
      ("Requester Identity", c.Requester), ("Approver Identity", c.Approver),
      ("Operation", c.Operation),
      ("Destination", c.Target), ("Challenge Expiration", iso.string(from: c.expiration)),
      ("Issued", iso.string(from: Date(timeIntervalSince1970: Double(c.Issued) / 1000))),
      ("Protocol", "v\(c.Version)"), ("Namespaces", c.Namespaces.joined(separator: ", ")),
      ("Vault Snapshot", c.Snapshot), ("Bob Instance", c.Instance), ("TLS Channel", c.Channel),
      ("Certificate SHA-256", c.Fingerprint), ("Nonce", c.Nonce),
    ]
  }
}

enum Action { case cancel, escape, close, approve, expired }
final class Decision {
  private(set) var result: Int32?
  @discardableResult func finish(_ action: Action, valid: Bool) -> Bool {
    guard result == nil else { return false }
    result = !valid || action == .expired ? -2 : (action == .approve ? 1 : 0)
    return true
  }
}

@available(macOS 13.0, *)
private struct AuthorizeStyle: ButtonStyle {
  let dangerous: Bool
  @Environment(\.isEnabled) private var enabled
  @Environment(\.colorScheme) private var scheme
  func makeBody(configuration: Configuration) -> some View {
    let dark = scheme == .dark
    let mint =
      dark ? Color(red: 0.50, green: 0.84, blue: 0.76) : Color(red: 0.04, green: 0.41, blue: 0.36)
    let coral =
      dark ? Color(red: 1, green: 0.62, blue: 0.59) : Color(red: 0.72, green: 0.18, blue: 0.18)
    return configuration.label.fontWeight(.semibold)
      .foregroundStyle(dark ? Color(red: 0.09, green: 0.12, blue: 0.13) : Color.white)
      .padding(.vertical, 7).padding(.horizontal, 16)
      .background(dangerous ? coral : mint, in: Capsule())
      .opacity(!enabled ? 0.36 : configuration.isPressed ? 0.72 : 1)
      .contentShape(Capsule())
  }
}

@available(macOS 13.0, *)
struct ApprovalView: View {
  let copy: Copy
  let seconds: Int
  @Binding var expanded: Bool
  let finish: (Action) -> Void
  var c: Review { copy.item }
  private var style: (title: String, symbol: String, color: Color, warning: String) { copy.style }
  func row(_ title: String, _ value: String) -> some View {
    HStack(alignment: .firstTextBaseline, spacing: 14) {
      Text(title).foregroundStyle(.secondary).frame(width: 96, alignment: .leading)
      Text(verbatim: value).fontWeight(.medium).fixedSize(horizontal: false, vertical: true)
      Spacer(minLength: 0)
    }.accessibilityElement(children: .combine)
  }
  var body: some View {
    VStack(spacing: 16) {
      HStack {
        Label("AnB", systemImage: "shield.lefthalf.filled").fontWeight(.semibold)
        Spacer()
        Text(copy.l("操作授权  ·  2 / 2", "Operation approval  ·  2 / 2"))
      }.foregroundStyle(.secondary)
      VStack(spacing: 9) {
        Image(systemName: style.symbol).font(.system(size: 29, weight: .medium))
          .foregroundStyle(style.color).frame(width: 60, height: 60)
          .background(style.color.opacity(0.13), in: Circle()).accessibilityHidden(true)
        Text(style.title).font(.title.bold()).accessibilityAddTraits(.isHeader)
        Text(verbatim: copy.l("\(c.Requester) 请求\(style.title)", "Requested by \(c.Requester)"))
          .foregroundStyle(.secondary)
        if !style.warning.isEmpty {
          Text(style.warning).foregroundStyle(style.color).multilineTextAlignment(.center)
        }
      }
      VStack(alignment: .leading, spacing: 14) {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
          Image(systemName: "key.horizontal").foregroundStyle(style.color).accessibilityHidden(true)
          Text(verbatim: c.Keys.isEmpty ? copy.l("无密钥", "No keys") : c.Keys.joined(separator: "\n"))
            .font(.system(size: 14, weight: .medium, design: .monospaced)).fixedSize(
              horizontal: false, vertical: true)
          Spacer(minLength: 0)
        }.padding(14).background(.primary.opacity(0.055), in: RoundedRectangle(cornerRadius: 10))
        row(copy.l("请求者", "Requester"), c.Requester)
        if ["write", "template", "shell", "run"].contains(c.Operation) {
          row(copy.l("操作", "Operation"), c.Operation)
        }
        if c.Approver != c.Requester { row(copy.l("批准者", "Approver"), c.Approver) }
        row(copy.l("目标", "Destination"), copy.destination)
        if seconds > 0 {
          row(copy.l("有效期", "Expires in"), copy.l("\(seconds) 秒", "\(seconds) seconds"))
            .monospacedDigit()
            .foregroundStyle(seconds <= 10 ? Color.orange : Color.primary)
        } else {
          Label(
            copy.l("请求已过期，请重新发起。", "Expired. Start a new request."),
            systemImage: "clock.badge.exclamationmark"
          ).foregroundStyle(.orange)
        }
        Divider()
        DisclosureGroup(copy.l("技术详情", "Technical details"), isExpanded: $expanded) {
          ScrollView {
            VStack(alignment: .leading, spacing: 12) {
              ForEach(copy.details, id: \.0) { pair in
                VStack(alignment: .leading, spacing: 4) {
                  Text(pair.0).foregroundStyle(.secondary)
                  Text(verbatim: pair.1).font(.system(.caption, design: .monospaced)).fixedSize(
                    horizontal: false, vertical: true)
                }.accessibilityElement(children: .combine)
              }
            }.frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 8)
          }.frame(height: 168)
        }
      }
      Divider()
      HStack {
        Button(copy.l("取消", "Cancel")) { finish(.cancel) }.keyboardShortcut(.cancelAction)
        Spacer()
        Button {
          finish(.approve)
        } label: {
          Label(copy.l("使用 Touch ID 批准", "Approve with Touch ID"), systemImage: "touchid")
        }.buttonStyle(AuthorizeStyle(dangerous: c.Operation == "delete"))
          .disabled(seconds <= 0)
      }.controlSize(.large)
    }.padding(.horizontal, 26).padding(.vertical, 22).frame(width: 456)
      .background(Color(nsColor: .windowBackgroundColor))
  }
}

@available(macOS 13.0, *)
final class ReviewPanel: NSPanel, NSWindowDelegate {
  let decision = Decision()
  let copy: Copy
  var expanded = false
  var host: NSHostingView<ApprovalView>?
  var remaining = -1
  var valid: Bool { copy.item.expiration > Date() && remaining != 0 }

  init(_ copy: Copy) {
    self.copy = copy
    super.init(
      contentRect: NSRect(x: 0, y: 0, width: 456, height: 400),
      styleMask: [.titled, .closable], backing: .buffered, defer: false)
    title = copy.l("AnB · 操作授权", "AnB · Operation approval")
    isReleasedWhenClosed = false
    hidesOnDeactivate = false
    delegate = self
    sharingType = .none
    isRestorable = false
    defaultButtonCell = nil
    updateLayout()
    center()
  }

  override func sendEvent(_ event: NSEvent) {
    if event.type == .keyDown {
      switch event.keyCode {
      case 36, 76: return  // Return and keypad Enter never authorize.
      case 53:
        end(.escape)
        return
      default: break
      }
    }
    super.sendEvent(event)
  }
  override func cancelOperation(_ sender: Any?) { end(.escape) }
  func windowShouldClose(_ sender: NSWindow) -> Bool {
    end(.close)
    return false
  }
  func end(_ action: Action) {
    if decision.finish(action, valid: valid), NSApp.modalWindow === self { NSApp.stopModal() }
  }
  func tick() {
    let n = max(0, Int(ceil(copy.item.expiration.timeIntervalSinceNow)))
    guard remaining != 0, remaining != n else { return }
    updateLayout()
  }
  func updateLayout() {
    let seconds = max(0, Int(ceil(copy.item.expiration.timeIntervalSinceNow)))
    remaining = remaining == 0 ? 0 : seconds
    let view = ApprovalView(
      copy: copy, seconds: remaining,
      expanded: Binding(
        get: { [weak self] in self?.expanded ?? false },
        set: { [weak self] newValue in
          self?.expanded = newValue
          DispatchQueue.main.async { self?.updateLayout() }
        }), finish: { [weak self] in self?.end($0) })
    let initial = host == nil
    if let host {
      host.rootView = view
    } else {
      let h = NSHostingView(rootView: view)
      host = h
      let scroll = NSScrollView()
      scroll.hasVerticalScroller = true
      scroll.autohidesScrollers = true
      scroll.scrollerStyle = .overlay
      scroll.documentView = h
      contentView = scroll
    }
    guard let host else { return }
    let height = ceil(host.fittingSize.height)
    let visible =
      (screen ?? NSScreen.main)?.visibleFrame ?? NSRect(x: 0, y: 0, width: 800, height: 700)
    host.setFrameSize(NSSize(width: 456, height: height))
    let size = NSSize(width: 456, height: min(height, visible.height - 60))
    if contentView?.frame.size != size {
      setContentSize(size)
      setFrame(constrainFrameRect(frame, to: screen), display: true)
    }
    if initial { host.scroll(.zero) }
  }
  func run() -> Int32 {
    let timer = Timer(timeInterval: 0.2, repeats: true) { [weak self] _ in
      MainActor.assumeIsolated { self?.tick() }
    }
    RunLoop.main.add(timer, forMode: .modalPanel)
    defer {
      timer.invalidate()
      orderOut(nil)
    }
    NSApp.activate(ignoringOtherApps: true)
    makeKeyAndOrderFront(nil)
    NSApp.runModal(for: self)
    return decision.result ?? -1
  }
}

@_cdecl("anbReview")
public func reviewWindow(
  _ json: UnsafePointer<CChar>, _ output: UnsafeMutablePointer<CChar>, _ size: Int32
) -> Int32 {
  guard Thread.isMainThread, #available(macOS 13.0, *) else { return -1 }
  return MainActor.assumeIsolated {
    autoreleasepool {
      guard let c = try? JSONDecoder().decode(Review.self, from: Data(String(cString: json).utf8)),
        c.safe
      else { return -1 }
      let copy = Copy(item: c, zh: prefersChinese)
      let prompt = copy.reason.utf8CString
      guard prompt.count <= Int(size) else { return -1 }
      guard c.expiration > Date() else { return -2 }
      let app = NSApplication.shared
      app.setActivationPolicy(.accessory)
      let result = ReviewPanel(copy).run()
      if result == 1 { for (i, ch) in prompt.enumerated() { output[i] = ch } }
      return result
    }
  }
}
