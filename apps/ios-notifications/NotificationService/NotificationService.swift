import EzprivOpen
import Foundation
import UserNotifications

/// Opens the sealed text in a push before iOS shows it. If anything fails, the payload's own
/// fallback alert stays, so a push never shows ciphertext.
final class NotificationService: UNNotificationServiceExtension {
    override func didReceive(
        _ request: UNNotificationRequest,
        withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void
    ) {
        let content = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        if let sealed = (request.content.userInfo["ezpriv"] as? String).flatMap(fromBase64URL),
           let key = try? testKey(),
           let value = try? openSealed(sealed, context: "notification", publicKey: key.publicKey, privateKey: key.privateKey),
           let message = try? JSONSerialization.jsonObject(with: Data(value)) as? [String: String] {
            content.title = message["title"] ?? content.title
            content.body = message["body"] ?? content.body
        }
        contentHandler(content)
    }
}

/// ponytail: the fixed `userXWing` pair from vectors/vectors.json, so a script can seal to it.
/// A real app stores key_A in the keychain shared with its extension (example 05) and reads it here.
private func testKey() throws -> (publicKey: [UInt8], privateKey: [UInt8]) {
    let url = Bundle(for: NotificationService.self).url(forResource: "vectors", withExtension: "json")!
    let json = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
    let pair = (json["keys"] as! [String: [String: String]])["userXWing"]!
    return (hex(pair["publicKey"]!), hex(pair["privateKey"]!))
}

private func hex(_ value: String) -> [UInt8] {
    var out = [UInt8](); var i = value.startIndex
    while i < value.endIndex {
        let next = value.index(i, offsetBy: 2)
        out.append(UInt8(value[i..<next], radix: 16)!); i = next
    }
    return out
}

private func fromBase64URL(_ value: String) -> [UInt8]? {
    var s = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    s += String(repeating: "=", count: (4 - s.count % 4) % 4)
    return Data(base64Encoded: s).map { [UInt8]($0) }
}
