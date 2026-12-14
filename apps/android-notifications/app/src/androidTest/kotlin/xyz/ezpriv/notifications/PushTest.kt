package xyz.ezpriv.notifications

import android.util.Base64
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith

/** Runs the port on Android's runtime with payloads sealed by libsodium.js, Swift and this port's JVM build. */
@RunWith(AndroidJUnit4::class)
class PushTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext

    private fun read(path: String) = JSONObject(context.assets.open(path).bufferedReader().use { it.readText() })

    private fun xwingSealed(file: JSONObject): String {
        val list = file.getJSONArray("sealForUser")
        return (0 until list.length()).map { list.getJSONObject(it) }.first { it.getString("recipient") == "userXWing" }.getString("sealed")
    }

    private fun payload(hex: String): Map<String, String> {
        val bytes = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
        return mapOf("ezpriv" to Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP))
    }

    @Test fun opensWhatEachLibrarySealed() {
        for (file in listOf("vectors.json", "cross/swift-sodium.json", "cross/kotlin-jna.json")) {
            assertEquals(file, "Pizza" to "\$12.990", Push.text(context, payload(xwingSealed(read(file)))))
        }
    }

    @Test fun keepsTheFallbackWhenItCannotOpen() {
        val sealed = xwingSealed(read("vectors.json"))
        val changed = sealed.dropLast(2) + if (sealed.endsWith("00")) "01" else "00"
        val fallback = Push.FALLBACK_TITLE to Push.FALLBACK_BODY
        for (data in listOf(payload(changed), mapOf("ezpriv" to "not base64!"), emptyMap())) {
            assertEquals(fallback, Push.text(context, data))
        }
    }
}
