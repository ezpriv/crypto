import SwiftUI
import UserNotifications

// The app only asks for permission: opening happens in NotificationService, which iOS runs for
// every push with "mutable-content": 1 before showing it.
@main
struct EzprivNotificationsApp: App {
    @State private var status = "Asking for permission…"

    var body: some Scene {
        WindowGroup {
            VStack(spacing: 12) {
                Text("ezpriv notifications").font(.title2).bold()
                Text(status).accessibilityIdentifier("status")
            }
            .task {
                let granted = (try? await UNUserNotificationCenter.current()
                    .requestAuthorization(options: [.alert, .sound])) ?? false
                status = granted ? "Waiting for a push" : "Notifications are off"
            }
        }
    }
}
