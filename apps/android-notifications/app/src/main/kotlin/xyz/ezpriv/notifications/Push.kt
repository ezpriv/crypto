package xyz.ezpriv.notifications

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.util.Base64
import ezpriv.openSealed
import org.json.JSONObject

/** What a push shows: the opened text, or the fallback when anything fails, never ciphertext. */
object Push {
    const val FALLBACK_TITLE = "New activity"
    const val FALLBACK_BODY = "Open the app to see it"

    /** In a real app, FirebaseMessagingService.onMessageReceived calls this with remoteMessage.data. */
    fun text(context: Context, data: Map<String, String>): Pair<String, String> = try {
        val sealed = Base64.decode(data.getValue("ezpriv"), Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        val (publicKey, privateKey) = testKey(context)
        val message = JSONObject(String(openSealed(sealed, "notification", publicKey, privateKey), Charsets.UTF_8))
        message.getString("title") to message.getString("body")
    } catch (e: Exception) {
        FALLBACK_TITLE to FALLBACK_BODY
    }

    fun show(context: Context, data: Map<String, String>) {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel("ezpriv", "Messages", NotificationManager.IMPORTANCE_HIGH))
        val (title, body) = text(context, data)
        manager.notify(
            System.currentTimeMillis().toInt(),
            android.app.Notification.Builder(context, "ezpriv")
                .setSmallIcon(android.R.drawable.ic_dialog_email)
                .setContentTitle(title)
                .setContentText(body)
                .build(),
        )
    }

    // ponytail: the fixed userXWing pair from vectors/vectors.json, so a script can seal to it.
    // A real app keeps key_A in the Android Keystore-protected storage it shares with this service.
    private fun testKey(context: Context): Pair<ByteArray, ByteArray> {
        val json = context.assets.open("vectors.json").bufferedReader().use { it.readText() }
        val pair = JSONObject(json).getJSONObject("keys").getJSONObject("userXWing")
        return hex(pair.getString("publicKey")) to hex(pair.getString("privateKey"))
    }

    private fun hex(value: String) = ByteArray(value.length / 2) { value.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
