// Kontor for Swift: a device's domain, and SQL on it. Set the device up
// with the `kontor` program first.
//
//     let k = try Kontor.open("/home/me/.kontor")
//     let a = try k.run("SELECT email FROM shop.customers WHERE id = $1", 1)
//
// Values are nil, Bool, Int64 (and Int), Double, String and Data; values of
// other SQL types come back as String, and go in as String that the
// statement casts, as in CAST($1 AS DATE).
import Foundation

/// UniFFI's `command`, under a name the static method does not hide.
private func Kontor_command(dir: String, args: [String], input: Data, keystore: Keystore?) throws -> Said {
    try command(dir: dir, args: args, input: input, keystore: keystore)
}

/// Why a statement, or opening the domain, failed.
public struct KontorFailure: Error, Equatable, CustomStringConvertible {
    /// What went wrong, in words.
    public let reason: String
    public var description: String { reason }
}

/// What a statement did: its columns, its rows, and how many rows it changed.
public struct KontorAnswer {
    public let columns: [String]
    public let rows: [[Any?]]
    public let changed: UInt64
}

/// A device's domain, open. Any thread may use it.
public final class Kontor: @unchecked Sendable {
    private var inner: Domain?
    private let lock = NSLock()

    private init(_ inner: Domain) { self.inner = inner }

    private static func lifted<T>(_ f: () throws -> T) throws -> T {
        do {
            return try f()
        } catch KontorError.Failed(let reason) {
            throw KontorFailure(reason: reason)
        }
    }

    /// Opens the domain of the device in `dir`, which the `kontor` program (or
    /// `command`) set up, with its secrets in `keystore` if given.
    public static func open(_ dir: String, keystore: Keystore? = nil) throws -> Kontor {
        try Kontor(lifted {
            if let keys = keystore { return try Domain.openWith(dir: dir, keystore: keys) }
            return try Domain.open(dir: dir)
        })
    }

    /// Runs a command of the `kontor` program on the device in `dir`, such as
    /// `["key", "--log", "example.com/alice"]`, with `input` as what it would
    /// read. This is how an app sets a device up, with its secrets in
    /// `keystore` (a `KeychainKeystore` on Apple platforms). Gives its output.
    @discardableResult
    public static func command(
        _ dir: String, _ args: [String], input: Data = Data(), keystore: Keystore? = nil
    ) throws -> (out: Data, warnings: String) {
        let s = try lifted { try Kontor_command(dir: dir, args: args, input: input, keystore: keystore) }
        return (s.out, s.warnings)
    }

    private func live() throws -> Domain {
        lock.lock()
        defer { lock.unlock() }
        guard let d = inner else { throw KontorFailure(reason: "the domain is closed") }
        return d
    }

    private static func cell(_ v: Any?) throws -> Cell {
        switch v {
        case nil: return .null
        case let b as Bool: return .bool(value: b)
        case let n as Int64: return .int(value: n)
        case let n as Int: return .int(value: Int64(n))
        case let n as Int32: return .int(value: Int64(n))
        case let x as Double: return .float(value: x)
        case let s as String: return .text(value: s)
        case let d as Data: return .bytes(value: d)
        case let some?: throw KontorFailure(reason: "Kontor does not take a \(type(of: some))")
        }
    }

    private static func value(_ c: Cell) -> Any? {
        switch c {
        case .null: return nil
        case .bool(let v): return v
        case .int(let v): return v
        case .float(let v): return v
        case .text(let v): return v
        case .bytes(let v): return v
        }
    }

    /// Runs one statement, with values for $1, $2 and so on.
    @discardableResult
    public func run(_ sql: String, _ params: Any?...) throws -> KontorAnswer {
        let cells = try params.map(Kontor.cell)
        let d = try live()
        let a = try Kontor.lifted { try d.run(sql: sql, params: cells) }
        return KontorAnswer(
            columns: a.columns, rows: a.rows.map { $0.map(Kontor.value) }, changed: a.changed)
    }

    /// Whether the node could be reached when the domain was opened.
    public func online() throws -> Bool {
        let d = try live()
        return try Kontor.lifted { try d.online() }
    }

    /// Closes the domain.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        inner = nil
    }
}
