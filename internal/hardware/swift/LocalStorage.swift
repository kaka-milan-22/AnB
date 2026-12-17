#if ANB_LOCAL_ACL
import Foundation
import Security

// Local builds only. Bind a new item to this executable, never to every app.
// Never ask the user to override an ACL mismatch or unlock a locked keychain.
func localState(_ pin: String, _ buffer: UnsafeMutablePointer<UInt8>,
                _ count: Int32, _ capacity: Int32, in target: SecKeychain? = nil) -> Int32 {
    var code: SecCode?
    var signed: SecStaticCode?
    var info: CFDictionary?
    guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
          SecCodeCheckValidity(code, [], nil) == errSecSuccess,
          SecCodeCopyStaticCode(code, [], &signed) == errSecSuccess, let signed,
          SecCodeCopySigningInformation(signed, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let fields = info as? [String: Any],
          let flags = fields[kSecCodeInfoFlags as String] as? UInt32,
          flags & 0x10000 != 0, // CS_RUNTIME
          fields[kSecCodeInfoEntitlementsDict as String] == nil else { return 0 }

    var keychain = target
    if keychain == nil && SecKeychainCopyDefault(&keychain) != errSecSuccess { return 0 }
    guard let keychain else { return 0 }
    return localItem(keychain, pin, buffer, count, capacity)
}

func localItem(_ keychain: SecKeychain, _ pin: String, _ buffer: UnsafeMutablePointer<UInt8>,
               _ count: Int32, _ capacity: Int32) -> Int32 {
    var allowed: DarwinBoolean = false
    guard SecKeychainGetUserInteractionAllowed(&allowed) == errSecSuccess,
          SecKeychainSetUserInteractionAllowed(false) == errSecSuccess else { return 0 }
    defer { SecKeychainSetUserInteractionAllowed(allowed.boolValue) }
    var q: [CFString: Any] = [
        kSecClass: kSecClassGenericPassword,
        kSecAttrService: "org.anb.alice.local.401",
        kSecAttrAccount: pin
    ]
    if count > 0 {
        var app: SecTrustedApplication?
        var acl: SecAccess?
        guard SecTrustedApplicationCreateFromPath(nil, &app) == errSecSuccess, let app,
              SecAccessCreate("AnB local device state" as CFString, [app] as CFArray, &acl) == errSecSuccess,
              let acl else { return 0 }
        q[kSecUseKeychain] = keychain
        q[kSecAttrAccess] = acl
        q[kSecValueData] = Data(bytes: buffer, count: Int(count))
        return SecItemAdd(q as CFDictionary, nil) == errSecSuccess ? count : 0
    }
    q[kSecMatchSearchList] = [keychain] as CFArray
    q[kSecReturnData] = true
    q[kSecMatchLimit] = kSecMatchLimitOne
    var result: CFTypeRef?
    guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess,
          let data = result as? Data, !data.isEmpty, data.count <= Int(capacity) else { return 0 }
    data.copyBytes(to: buffer, count: data.count)
    return Int32(data.count)
}
#endif
