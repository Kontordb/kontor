// The device's secrets in the Keychain (spec doc 17 W14), for apps on Apple
// platforms:
//
//     let keys = KeychainKeystore(service: "com.example.app.kontor")
//     try Kontor.command(dir, ["key", "--log", "example.com/alice"], keystore: keys)
//     let k = try Kontor.open(dir, keystore: keys)
#if canImport(Security)
import Foundation
import Security

/// Secrets as generic passwords of one service, readable only on this
/// device once it was unlocked after a restart, and never backed up.
public final class KeychainKeystore: Keystore, @unchecked Sendable {
    private let service: String

    public init(service: String) { self.service = service }

    private func query(_ name: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name,
        ]
    }

    public func load(name: String) throws -> Data {
        var q = query(name)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var found: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &found)
        if status == errSecItemNotFound { return Data() }
        guard status == errSecSuccess, let data = found as? Data else {
            throw KontorError.Failed(reason: "the Keychain refused to read: \(status)")
        }
        return data
    }

    public func replace(name: String, secrets: Data) throws {
        let update = [kSecValueData as String: secrets] as CFDictionary
        var status = SecItemUpdate(query(name) as CFDictionary, update)
        if status == errSecItemNotFound {
            var add = query(name)
            add[kSecValueData as String] = secrets
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(add as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            throw KontorError.Failed(reason: "the Keychain refused to write: \(status)")
        }
    }
}
#endif
