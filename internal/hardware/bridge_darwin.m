//go:build darwin && arm64 && cgo

#import <AppKit/AppKit.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

static LAContext *fresh(void) {
    LAContext *ctx = [[[LAContext alloc] init] autorelease];
    ctx.localizedFallbackTitle = @"";
    ctx.touchIDAuthenticationAllowableReuseDuration = 0;
    if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:NULL]
        || ctx.biometryType != LABiometryTypeTouchID) return nil;
    return ctx;
}

int capable(void) {
    @autoreleasepool { return fresh() != nil; }
}

int notifyUser(const char *title, const char *message, int approval) {
    @autoreleasepool {
        if (![NSThread isMainThread]) return 0;
        [NSApplication sharedApplication];
        NSAlert *alert = [[[NSAlert alloc] init] autorelease];
        alert.messageText = [NSString stringWithUTF8String:title];
        alert.informativeText = [NSString stringWithUTF8String:message];
        [alert addButtonWithTitle:approval ? @"Deny" : @"Close"];
        if (approval) [alert addButtonWithTitle:@"Approve with Touch ID"];
        alert.window.sharingType = NSWindowSharingNone;
        NSModalResponse result = [alert runModal];
        return result == (approval ? NSAlertSecondButtonReturn : NSAlertFirstButtonReturn);
    }
}

static SecKeyRef generate(NSData *tag) {
    SecAccessControlRef acl = SecAccessControlCreateWithFlags(NULL,
        kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
        kSecAccessControlPrivateKeyUsage | kSecAccessControlBiometryCurrentSet, NULL);
    if (!acl) return NULL;
    NSDictionary *attrs = @{
        (id)kSecUseDataProtectionKeychain: @YES,
        (id)kSecAttrTokenID: (id)kSecAttrTokenIDSecureEnclave,
        (id)kSecAttrKeyType: (id)kSecAttrKeyTypeECSECPrimeRandom,
        (id)kSecAttrKeySizeInBits: @256,
        (id)kSecPrivateKeyAttrs: @{
            (id)kSecAttrIsPermanent: @YES,
            (id)kSecAttrApplicationTag: tag,
            (id)kSecAttrAccessControl: (id)acl
        }
    };
    SecKeyRef key = SecKeyCreateRandomKey((CFDictionaryRef)attrs, NULL);
    CFRelease(acl);
    return key;
}

// Fetch a new key handle with a fresh context for every signature.
int keyOperation(const char *label, int create, const unsigned char *digest,
                 const char *reason, unsigned char *out) {
    @autoreleasepool {
        LAContext *ctx = fresh();
        if (!ctx) return 0;
        ctx.localizedReason = [NSString stringWithUTF8String:reason];
        NSData *tag = [NSData dataWithBytes:label length:strlen(label)];
        NSDictionary *query = @{
            (id)kSecClass: (id)kSecClassKey,
            (id)kSecUseDataProtectionKeychain: @YES,
            (id)kSecAttrKeyType: (id)kSecAttrKeyTypeECSECPrimeRandom,
            (id)kSecAttrKeyClass: (id)kSecAttrKeyClassPrivate,
            (id)kSecAttrTokenID: (id)kSecAttrTokenIDSecureEnclave,
            (id)kSecAttrApplicationTag: tag,
            (id)kSecReturnRef: @YES,
            (id)kSecUseAuthenticationContext: ctx
        };
        SecKeyRef key = NULL;
        OSStatus status = SecItemCopyMatching((CFDictionaryRef)query, (CFTypeRef *)&key);
        if (create) {
            if (key) CFRelease(key);
            if (status != errSecItemNotFound) return 0;
            key = generate(tag);
        } else if (status != errSecSuccess) return 0;
        if (!key) return 0;
        CFDictionaryRef attrs = SecKeyCopyAttributes(key);
        CFDataRef data = NULL;
        if (attrs
            && CFDictionaryGetValue(attrs,kSecAttrTokenID)
            && CFEqual(CFDictionaryGetValue(attrs,kSecAttrTokenID), kSecAttrTokenIDSecureEnclave)) {
            if (digest) {
                NSData *input = [NSData dataWithBytes:digest length:32];
                data = SecKeyCreateSignature(key, kSecKeyAlgorithmECDSASignatureDigestX962SHA256,
                                             (CFDataRef)input, NULL);
            } else {
                SecKeyRef pub = SecKeyCopyPublicKey(key);
                if (pub) {
                    data = SecKeyCopyExternalRepresentation(pub, NULL);
                    CFRelease(pub);
                }
            }
        }
        [ctx invalidate];
        if (attrs) CFRelease(attrs);
        CFRelease(key);
        if (!data) return 0;
        CFIndex n = CFDataGetLength(data);
        if (n > 0 && n <= 128) memcpy(out, CFDataGetBytePtr(data), n);
        CFRelease(data);
        return n > 0 && n <= 128 ? (int)n : 0;
    }
}
