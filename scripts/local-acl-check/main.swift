import Foundation
import Security

// Never read the default keychain. The parent owns a disposable keychain.
func probe(_ keychain: SecKeychain, write: Bool = false) -> Int32 {
    var bytes = [UInt8](repeating: 0, count: 64)
    if write { bytes[0] = 42 }
    let n = localState("synthetic", &bytes, write ? 1 : 0, 64, in: keychain)
    if n == 0 { return 3 }
    return n == 1 && bytes[0] == 42 ? 0 : 2
}

func run() throws -> Int32 {
    let args = CommandLine.arguments
    guard args.count == 3 else { return 2 }
    let path = args[2]
    var ref: SecKeychain?
    if args[1] == "read" {
        guard SecKeychainOpen(path, &ref) == errSecSuccess, let ref else { return 2 }
        return probe(ref)
    }
#if other
    return 2
#else
    let password = UUID().uuidString
    let size = UInt32(password.utf8.count)
    guard SecKeychainCreate(path, size, password, false, nil, &ref) == errSecSuccess,
          let keychain = ref else { return 2 }
    defer { if SecKeychainDelete(keychain) != errSecSuccess { exit(4) } }
    func child(_ executable: String) throws -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: executable)
        p.arguments = ["read",path]
        try p.run()
        p.waitUntilExit()
        return p.terminationReason == .exit ? p.terminationStatus : 2
    }
    guard probe(keychain, write: true) == 0,
          try child(args[0]) == 0, try child(args[1]) == 3,
          SecKeychainLock(keychain) == errSecSuccess, try child(args[0]) == 3,
          SecKeychainUnlock(keychain, size, password, true) == errSecSuccess,
          try child(args[0]) == 0 else { return 1 }
    return 0
#endif
}
exit(try run())
