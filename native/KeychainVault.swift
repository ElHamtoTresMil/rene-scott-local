// Build only for a reviewed, appropriately signed macOS helper. No fallback.
import Foundation
import Security
import LocalAuthentication

let maxBytes = 65_536
#if RENE_SCOTT_KEYCHAIN_QA
let service = "net.renescott.local.siwc.qa.v1"
#else
let service = "net.renescott.local.siwc.v1"
#endif
func stop(_ status: OSStatus? = nil) -> Never {
    #if RENE_SCOTT_KEYCHAIN_QA
    if let status = status {
        FileHandle.standardError.write(Data("KEYCHAIN_QA_OSSTATUS=\(status)\n".utf8))
    }
    #endif
    exit(1)
}
func reply(_ value: [String: Any]) {
    guard let data = try? JSONSerialization.data(withJSONObject: value), data.count <= maxBytes else { stop() }
    FileHandle.standardOutput.write(data)
}
// Bounded input from stdin. Never accept credentials in command-line arguments.
func boundedInput() -> Data {
    var result = Data()
    while true {
        let next: Data?
        do { next = try FileHandle.standardInput.read(upToCount: 4096) } catch { stop() }
        guard let chunk = next, !chunk.isEmpty else { break }
        result.append(chunk)
        if result.count > maxBytes { stop() }
    }
    return result
}
let data = boundedInput()
guard CommandLine.arguments.count == 1,
      let req = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
      let op = req["op"] as? String, let key = req["key"] as? String,
      key.utf8.count == 64, key.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { stop() }
#if RENE_SCOTT_KEYCHAIN_QA
guard req["qa"] as? Bool == true else { stop() }
#else
guard req["qa"] == nil else { stop() }
#endif
let authenticationContext = LAContext()
authenticationContext.interactionNotAllowed = true
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: service,
    kSecAttrAccount as String: key,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: false,
    kSecUseAuthenticationContext as String: authenticationContext
]
switch op {
case "read":
    var search = query
    search[kSecReturnData as String] = true
    search[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(search as CFDictionary, &item)
    if status == errSecItemNotFound { reply(["ok": true, "record": NSNull()]) }
    else {
        guard status == errSecSuccess else { stop(status) }
        guard let bytes = item as? Data, bytes.count <= maxBytes,
              let record = (try? JSONSerialization.jsonObject(with: bytes)) as? [String: Any] else { stop() }
        reply(["ok": true, "record": record])
    }
case "write":
    guard let record = req["record"] as? [String: Any],
          let bytes = try? JSONSerialization.data(withJSONObject: record), bytes.count <= maxBytes else { stop() }
    var attributes = query
    // Keep the noninteractive LAContext for add as well as search/update/delete.
    attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    attributes[kSecValueData as String] = bytes
    let status = SecItemAdd(attributes as CFDictionary, nil)
    if status == errSecDuplicateItem {
        let update: [String: Any] = [kSecValueData as String: bytes,
          kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        let updateStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        guard updateStatus == errSecSuccess else { stop(updateStatus) }
    } else if status != errSecSuccess { stop(status) }
    reply(["ok": true])
case "remove":
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else { stop(status) }
    reply(["ok": true])
default: stop()
}
