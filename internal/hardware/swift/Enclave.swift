import CryptoKit
import Foundation
import LocalAuthentication
import Security

// Go's crypto.Signer and the approval protocol supply a SHA-256 digest.
// Using signature(for: Data) here would hash it a second time.
private struct Prehashed: Digest {
    static var byteCount: Int { 32 }
    let data: Data
    var description: String { "SHA-256 digest" }
    func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try data.withUnsafeBytes(body)
    }
}

func authenticationError(_ error: Error) -> Int32 {
    var e = error as NSError
    for _ in 0..<4 {
        if (e.domain == LAError.errorDomain && e.code == LAError.Code.userCancel.rawValue)
            || (e.domain == NSOSStatusErrorDomain && e.code == Int(errSecUserCanceled)) {
            return -1
        }
        if e.domain == LAError.errorDomain {
            switch LAError.Code(rawValue: e.code) {
            case .appCancel, .systemCancel: return -1
            case .authenticationFailed: return -4
            case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout: return -3
            default: break
            }
        }
        if e.domain == NSOSStatusErrorDomain && e.code == Int(errSecAuthFailed) { return -4 }
        guard let inner = e.userInfo[NSUnderlyingErrorKey] as? NSError else { break }
        e = inner
    }
    return -2
}

private typealias Key = SecureEnclave.P256.Signing.PrivateKey

// Keep these raw values in sync with internal/hardware.keyPurpose.
enum KeyPurpose: Int32 {
    case tls = 0, touchID = 1, devicePassword = 2

    var flags: SecAccessControlCreateFlags {
        switch self {
        case .tls: return [.privateKeyUsage]
        case .touchID: return [.privateKeyUsage, .biometryCurrentSet]
        case .devicePassword: return [.privateKeyUsage, .devicePasscode]
        }
    }

    func accessControl() -> SecAccessControl? {
        SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, flags, nil)
    }
}

// A capability probe only. A positive result cannot authorize a signature.
// The key ACL, not a generic LAContext evaluation, gates every signing call.
@_cdecl("anbPasswordAvailable")
public func passwordAvailable() -> Int32 {
    let ctx = LAContext()
    defer { ctx.invalidate() }
    return SecureEnclave.isAvailable && KeyPurpose.devicePassword.accessControl() != nil &&
        ctx.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) ? 1 : 0
}

// Reject a password key if it can sign without UI, including immediately
// after a successful prompt. The probe cannot produce a Bob proof. A failure
// here never substitutes for actual authentication on the real signature.
private func signsSilently(_ sealed: Data) throws -> Bool {
    let ctx = LAContext()
    defer { ctx.invalidate() }
    ctx.interactionNotAllowed = true
    ctx.touchIDAuthenticationAllowableReuseDuration = 0
    let key = try Key(dataRepresentation: sealed, authenticationContext: ctx)
    let probe = SHA256.hash(data: Data("AnB/401/reject-silent-device-password".utf8))
    return (try? key.signature(for: probe)) != nil
}

// A zero count generates a new key. A nil digest requests only its public point.
// The caller provides 65 bytes for a point or up to 72 bytes for a DER signature.
@_cdecl("anbCryptoKit")
public func operate(_ purpose: Int32, _ block: UnsafeMutablePointer<UInt8>, _ count: Int32, _ capacity: Int32,
                    _ digest: UnsafePointer<UInt8>?, _ reason: UnsafePointer<CChar>,
                    _ output: UnsafeMutablePointer<UInt8>) -> Int32 {
    autoreleasepool {
        guard SecureEnclave.isAvailable, count >= 0, count <= capacity else { return 0 }
        let ctx = LAContext()
        defer { ctx.invalidate() }
        ctx.localizedFallbackTitle = ""
        ctx.touchIDAuthenticationAllowableReuseDuration = 0
        guard let kind = KeyPurpose(rawValue: purpose) else { return 0 }
        let approval = kind != .tls
        ctx.interactionNotAllowed = !approval || digest == nil
        if approval && (digest != nil || count == 0) {
            ctx.localizedReason = String(cString: reason)
            if kind == .touchID {
                guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
                      ctx.biometryType == .touchID else { return -3 }
            }
        }
        do {
            let key: Key
            if count == 0 {
                guard digest == nil, let acl = kind.accessControl() else { return 0 }
                key = try Key(compactRepresentable: false, accessControl: acl, authenticationContext: ctx)
                let sealed = key.dataRepresentation
                guard !sealed.isEmpty, sealed.count <= Int(capacity) else { return 0 }
                sealed.copyBytes(to: block, count: sealed.count)
                key.publicKey.x963Representation.copyBytes(to: output, count: 65)
                return Int32(sealed.count)
            }
            let sealed = Data(bytes: block, count: Int(count))
            key = try Key(dataRepresentation: sealed, authenticationContext: ctx)
            let result: Data
            if let digest {
                let hash = Prehashed(data: Data(bytes: digest, count: 32))
                if kind == .devicePassword, try signsSilently(sealed) { return 0 }
                result = try key.signature(for: hash).derRepresentation
                if kind == .devicePassword, try signsSilently(sealed) { return 0 }
            } else {
                result = key.publicKey.x963Representation
            }
            guard !result.isEmpty, result.count <= 72 else { return 0 }
            result.copyBytes(to: output, count: result.count)
            return Int32(result.count)
        } catch {
            return authenticationError(error)
        }
    }
}

@_cdecl("anbEnclaveAvailable")
public func enclaveAvailable() -> Int32 { SecureEnclave.isAvailable ? 1 : 0 }
