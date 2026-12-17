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
        if (approval) [alert addButtonWithTitle:@"Continue"];
        alert.window.sharingType = NSWindowSharingNone;
        NSModalResponse result = [alert runModal];
        return result == (approval ? NSAlertSecondButtonReturn : NSAlertFirstButtonReturn);
    }
}
