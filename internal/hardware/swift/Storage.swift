import Foundation
import LocalAuthentication
import Security

// The sealed representation is itself a signing capability. Keep it in the
// selected Keychain backend. No runtime switching or fallback.
@_cdecl("anbSealedState")
public func sealedState(_ pin: UnsafePointer<CChar>, _ buffer: UnsafeMutablePointer<UInt8>,
                        _ count: Int32, _ capacity: Int32) -> Int32 {
    autoreleasepool {
        guard count >= 0, count <= capacity else { return 0 }
#if ANB_LOCAL_ACL
        return localState(String(cString: pin), buffer, count, capacity)
#else
        guard let task = SecTaskCreateFromSelf(nil),
              let team = SecTaskCopyValueForEntitlement(task,
                  "com.apple.developer.team-identifier" as CFString, nil) as? String,
              !team.isEmpty,
              let app = SecTaskCopyValueForEntitlement(task,
                  "com.apple.application-identifier" as CFString, nil) as? String,
              app == team + ".org.anb.alice" else { return 0 }
        var q: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecUseDataProtectionKeychain: true,
            kSecAttrAccessGroup: app,
            kSecAttrService: "org.anb.alice.sealed.401",
            kSecAttrAccount: String(cString: pin),
            kSecAttrSynchronizable: false
        ]
        if count > 0 {
            q[kSecAttrAccessible] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
            q[kSecValueData] = Data(bytes: buffer, count: Int(count))
            return SecItemAdd(q as CFDictionary, nil) == errSecSuccess ? count : 0
        }
        let ctx = LAContext()
        defer { ctx.invalidate() }
        ctx.interactionNotAllowed = true
        q[kSecUseAuthenticationContext] = ctx
        q[kSecReturnData] = true
        q[kSecMatchLimit] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data, !data.isEmpty, data.count <= Int(capacity)
        else { return 0 }
        data.copyBytes(to: buffer, count: data.count)
        return Int32(data.count)
#endif
    }
}

@_cdecl("anbLocalACL")
public func localACL() -> Int32 {
#if ANB_LOCAL_ACL
    return 1
#else
    return 0
#endif
}
