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
            case .authenticationFailed: return -4
            case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout: return -3
            default: break
            }
        }
        guard let inner = e.userInfo[NSUnderlyingErrorKey] as? NSError else { break }
        e = inner
    }
    return -2
}

private typealias Key = SecureEnclave.P256.Signing.PrivateKey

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
        guard purpose == 0 || purpose == 1 else { return 0 }
        let approval = purpose == 1
        ctx.interactionNotAllowed = !approval || digest == nil
        if approval && (digest != nil || count == 0) {
            ctx.localizedReason = String(cString: reason)
            guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
                  ctx.biometryType == .touchID else { return -3 }
        }
        do {
            let key: Key
            if count == 0 {
                guard digest == nil, let acl = SecAccessControlCreateWithFlags(nil,
                    kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                    approval ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage], nil) else { return 0 }
                key = try Key(compactRepresentable: false, accessControl: acl, authenticationContext: ctx)
                let sealed = key.dataRepresentation
                guard !sealed.isEmpty, sealed.count <= Int(capacity) else { return 0 }
                sealed.copyBytes(to: block, count: sealed.count)
                key.publicKey.x963Representation.copyBytes(to: output, count: 65)
                return Int32(sealed.count)
            }
            key = try Key(dataRepresentation: Data(bytes: block, count: Int(count)), authenticationContext: ctx)
            let result: Data
            if let digest {
                let hash = Prehashed(data: Data(bytes: digest, count: 32))
                result = try key.signature(for: hash).derRepresentation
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
