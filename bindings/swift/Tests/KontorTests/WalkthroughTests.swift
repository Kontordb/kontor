// The walkthrough (bindings/WALKTHROUGH.md), against the domain in KONTOR_DIR.
import Foundation
import XCTest
#if canImport(Security)
import Security
#endif

@testable import Kontor

let insert = "INSERT INTO shop.orders VALUES ($1, $2, $3, $4)"

final class WalkthroughTests: XCTestCase {
    func testWalkthrough() throws {
        guard let dir = ProcessInfo.processInfo.environment["KONTOR_DIR"] else {
            throw XCTSkip("KONTOR_DIR is not set: run under bindings/with-domain.py")
        }
        let k = try Kontor.open(dir)
        XCTAssertTrue(try k.online())
        try k.run("CREATE KEYSPACE shop")
        try k.run(
            "CREATE TABLE shop.customers (id INT PRIMARY KEY, email TEXT NOT NULL, "
                + "country TEXT NOT NULL) SEALED BY SUBJECT (id) AS customer")
        try k.run(
            "CREATE TABLE shop.orders (id INT PRIMARY KEY, customer INT NOT NULL, "
                + "total INT NOT NULL CHECK (total > 0), note BYTEA) SEALED BY SUBJECT (customer) AS customer")
        for (id, email, country) in [(1, "ada@example.com", "UK"), (2, "grace@example.com", "US")] {
            let a = try k.run("INSERT INTO shop.customers VALUES ($1, $2, $3)", id, email, country)
            XCTAssertEqual(a.changed, 1)
        }
        try k.run("BEGIN")
        try k.run(insert, 100, 1, 4200, Data([0, 0xff]))
        try k.run(insert, 101, 2, 1999, nil)
        try k.run(insert, 102, 1, 500, nil)
        try k.run("COMMIT")
        try k.run("BEGIN")
        try k.run(insert, 103, 2, 1, nil)
        try k.run("ROLLBACK")
        XCTAssertThrowsError(try k.run(insert, 104, 2, -1, nil)) { e in
            XCTAssertFalse((e as? KontorFailure)?.reason.isEmpty ?? true)
        }

        var a = try k.run(
            "SELECT c.email, count(*) AS orders, sum(o.total) AS spent "
                + "FROM shop.customers c JOIN shop.orders o ON o.customer = c.id "
                + "WHERE o.total > $1 GROUP BY c.email ORDER BY spent DESC", 0)
        XCTAssertEqual(a.columns, ["email", "orders", "spent"])
        XCTAssertEqual(a.rows.count, 2)
        XCTAssertEqual(a.rows[0][0] as? String, "ada@example.com")
        XCTAssertEqual(a.rows[0][1] as? Int64, 2)
        XCTAssertEqual(a.rows[0][2] as? Int64, 4700)
        XCTAssertEqual(a.rows[1][0] as? String, "grace@example.com")
        XCTAssertEqual(a.rows[1][1] as? Int64, 1)
        XCTAssertEqual(a.rows[1][2] as? Int64, 1999)
        a = try k.run(
            "SELECT note, note IS NULL, CAST(total AS DOUBLE PRECISION) / 8, "
                + "CAST(id AS TEXT) FROM shop.orders WHERE id = $1", 100)
        XCTAssertEqual(a.rows.count, 1)
        XCTAssertEqual(a.rows[0][0] as? Data, Data([0, 0xff]))
        XCTAssertEqual(a.rows[0][1] as? Bool, false)
        XCTAssertEqual(a.rows[0][2] as? Double, 525.0)
        XCTAssertEqual(a.rows[0][3] as? String, "100")
        a = try k.run("SELECT $1, $2, $3", true, 1.5, nil)
        XCTAssertEqual(a.rows[0][0] as? Bool, true)
        XCTAssertEqual(a.rows[0][1] as? Double, 1.5)
        XCTAssertNil(a.rows[0][2] ?? nil)

        var counts: [Int64] = []
        let lock = NSLock()
        DispatchQueue.concurrentPerform(iterations: 4) { _ in
            let n = (try? k.run("SELECT count(*) FROM shop.orders").rows[0][0]) as? Int64
            lock.lock()
            counts.append(n ?? -1)
            lock.unlock()
        }
        XCTAssertEqual(counts, [3, 3, 3, 3])

        k.close()
        XCTAssertThrowsError(try k.run("SELECT 1"))
        XCTAssertThrowsError(try k.run("SELECT $1", [1]))
        XCTAssertThrowsError(try Kontor.open(dir + "/none"))
    }

    final class Memory: Keystore, @unchecked Sendable {
        var kept: [String: Data] = [:]
        let lock = NSLock()
        func load(name: String) throws -> Data {
            lock.lock(); defer { lock.unlock() }
            return kept[name] ?? Data()
        }
        func replace(name: String, secrets: Data) throws {
            lock.lock(); defer { lock.unlock() }
            kept[name] = secrets
        }
    }

    func testCommands() throws {
        guard let dir = ProcessInfo.processInfo.environment["KONTOR_DIR"] else {
            throw XCTSkip("KONTOR_DIR is not set: run under bindings/with-domain.py")
        }
        let members = try Kontor.command(dir, ["members"])
        XCTAssertTrue(String(decoding: members.out, as: UTF8.self).contains(" Admin"))
        let keys = Memory()
        let phone = dir + "/../phone-swift"
        let said = try Kontor.command(phone, ["key", "--log", "kontor.test/phone"], keystore: keys)
        XCTAssertTrue(String(decoding: said.out, as: UTF8.self).hasPrefix("--client "))
        XCTAssertEqual(Array(keys.kept.keys), ["device"])
        XCTAssertFalse(FileManager.default.fileExists(atPath: phone + "/device"))
    }

    #if canImport(Security)
    func testKeychain() throws {
        let service = "kontor.test.\(UUID())"
        let keys = KeychainKeystore(service: service)
        defer {
            let all: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
            ]
            SecItemDelete(all as CFDictionary)
        }
        let first: Data
        do {
            first = try keys.load(name: "device")
        } catch KontorError.Failed(let reason) where reason.hasSuffix("-34018") {
            // errSecMissingEntitlement: a package's tests on the iOS simulator
            // run without a host app, so without a keychain of their own.
            throw XCTSkip("the Keychain needs a host app here: \(reason)")
        }
        XCTAssertEqual(first, Data())
        try keys.replace(name: "device", secrets: Data([1, 2, 3]))
        try keys.replace(name: "device", secrets: Data([4]))
        XCTAssertEqual(try keys.load(name: "device"), Data([4]))
        XCTAssertEqual(try keys.load(name: "roots"), Data())
    }
    #endif
}
