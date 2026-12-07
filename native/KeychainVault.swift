// Build only for a reviewed, appropriately signed macOS helper. No fallback.
import Foundation
import Security
import LocalAuthentication

let maxBytes = 65_536
let service = "net.renescott.local.siwc.v1"
func stop() -> Never { exit(1) }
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
        guard status == errSecSuccess, let bytes = item as? Data, bytes.count <= maxBytes,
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
        guard SecItemUpdate(query as CFDictionary, update as CFDictionary) == errSecSuccess else { stop() }
    } else if status != errSecSuccess { stop() }
    reply(["ok": true])
case "remove":
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else { stop() }
    reply(["ok": true])
default: stop()
}
