import UserNotifications
import XCTest

/// Calls the extension's own didReceive, as iOS does for a push with "mutable-content": 1, with
/// payloads sealed by other libraries: libsodium.js (vectors.json) and Kotlin/JNA (vectors/cross).
final class NotificationServiceTests: XCTestCase {
    private let bundle = Bundle(for: NotificationServiceTests.self)

    private func json(_ path: String) throws -> [String: Any] {
        let url = bundle.url(forResource: path, withExtension: "json")!
        return try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
    }

    private func deliver(_ userInfo: [AnyHashable: Any]) -> UNNotificationContent {
        let content = UNMutableNotificationContent()
        content.title = "New activity"
        content.body = "Open the app to see it"
        content.userInfo = userInfo
        let request = UNNotificationRequest(identifier: "1", content: content, trigger: nil)
        var shown: UNNotificationContent?
        NotificationService().didReceive(request) { shown = $0 }
        return shown!
    }

    private func payload(_ sealedHex: String) -> [AnyHashable: Any] {
        var bytes = [UInt8](); var i = sealedHex.startIndex
        while i < sealedHex.endIndex {
            let next = sealedHex.index(i, offsetBy: 2)
            bytes.append(UInt8(sealedHex[i..<next], radix: 16)!); i = next
        }
        let b64url = Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return ["ezpriv": b64url]
    }

    private func xwingEntries(_ file: [String: Any]) -> [[String: String]] {
        (file["sealForUser"] as! [[String: String]]).filter { $0["recipient"] == "userXWing" }
    }

    func testOpensWhatLibsodiumJsSealed() throws {
        let entry = try XCTUnwrap(xwingEntries(json("vectors")).first)
        let shown = deliver(payload(entry["sealed"]!))
        XCTAssertEqual(shown.title, "Pizza")
        XCTAssertEqual(shown.body, "$12.990")
    }

    func testOpensWhatKotlinSealed() throws {
        let url = bundle.url(forResource: "kotlin-jna", withExtension: "json", subdirectory: "cross")!
        let file = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let entry = try XCTUnwrap(xwingEntries(file).first)
        XCTAssertEqual(deliver(payload(entry["sealed"]!)).title, "Pizza")
    }

    func testKeepsTheFallbackWhenItCannotOpen() throws {
        var sealed = try XCTUnwrap(xwingEntries(json("vectors")).first)["sealed"]!
        sealed.replaceSubrange(sealed.index(sealed.endIndex, offsetBy: -2)..., with: "00")
        for userInfo in [payload(sealed), ["ezpriv": "not base64!"], [:]] {
            let shown = deliver(userInfo)
            XCTAssertEqual(shown.title, "New activity")
            XCTAssertEqual(shown.body, "Open the app to see it")
        }
    }
}
