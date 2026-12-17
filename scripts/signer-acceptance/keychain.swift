import Foundation
import Security

let path = CommandLine.arguments[1]
guard path.hasPrefix("/private/tmp/anb-split-"), path.hasSuffix("/test.keychain") else { exit(2) }
var ref: SecKeychain?
guard SecKeychainSetUserInteractionAllowed(false) == 0 else { exit(3) }
if CommandLine.arguments[2] == "create" {
  let pw = UUID().uuidString
  guard SecKeychainCreate(path, UInt32(pw.utf8.count), pw, false, nil, &ref) == 0 else { exit(4) }
} else {
  guard SecKeychainOpen(path, &ref) == 0, let ref else { exit(5) }
  if CommandLine.arguments[2] == "delete" {
    guard SecKeychainDelete(ref) == 0 else { exit(6) }
  } else {
    let query: [CFString:Any] = [
      kSecClass:kSecClassGenericPassword, kSecMatchSearchList:[ref] as CFArray,
      kSecMatchLimit:kSecMatchLimitAll, kSecReturnAttributes:true
    ]
    var result: CFTypeRef?
    guard SecItemCopyMatching(query as CFDictionary,&result)==0,
          let items = result as? [NSDictionary], items.count == 1 else {exit(7)}
    print("Keychain generic items",items.count)
  }
}
