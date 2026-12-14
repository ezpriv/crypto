package ezpriv

import com.sun.jna.Native
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import org.json.JSONArray
import org.json.JSONObject

/** Test-only libsodium calls, for the draft vectors and for sealing what the port opens. */
internal interface TestSodium : Sodium {
    fun sodium_version_string(): String
    fun randombytes_buf(buf: ByteArray, size: Long)
    fun crypto_box_seal(c: ByteArray, m: ByteArray, mlen: Long, pk: ByteArray): Int
    fun crypto_kem_xwing_seed_keypair(pk: ByteArray, sk: ByteArray, seed: ByteArray): Int
    fun crypto_kem_xwing_enc(ct: ByteArray, ss: ByteArray, pk: ByteArray): Int
    fun crypto_kem_xwing_enc_deterministic(ct: ByteArray, ss: ByteArray, pk: ByteArray, seed: ByteArray): Int
    fun crypto_aead_xchacha20poly1305_ietf_encrypt(
        c: ByteArray, clen: LongArray?, m: ByteArray, mlen: Long, ad: ByteArray?, adlen: Long,
        nsec: ByteArray?, npub: ByteArray, k: ByteArray,
    ): Int
}

private val lib: TestSodium = Native.load("sodium", TestSodium::class.java).also { check(it.sodium_init() >= 0) }
private val root = File(System.getenv("EZPRIV_ROOT") ?: "../..")
private fun json(path: String) = JSONObject(root.resolve(path).readText())
private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
private fun JSONArray.objects() = (0 until length()).map { getJSONObject(it) }

/** Padmé, at least 32, as in SPEC.md "Padding". */
private fun paddedLength(n: Int): Int {
    if (n <= 32) return 32
    val e = 31 - Integer.numberOfLeadingZeros(n)
    val step = 1 shl (e - (31 - Integer.numberOfLeadingZeros(e)) - 1)
    return (n + step - 1) / step * step
}

private fun pad(value: ByteArray) = value + byteArrayOf(0x80.toByte()) + ByteArray(paddedLength(value.size + 1) - value.size - 1)

/** Unsigned `sealForUser` from SPEC.md, test-only: the port itself only opens. `payload` is already padded. */
private fun seal(payload: ByteArray, context: String, publicKey: ByteArray): ByteArray {
    val suite = if (publicKey.size == XWING_PUBLIC_KEY_BYTES) 2 else 1
    val plaintext = frame(listOf(suite.toString(), "ezpriv/value", context)).toByteArray(Charsets.UTF_8) + payload
    if (suite == 1) {
        val box = ByteArray(plaintext.size + SEAL_BYTES)
        check(lib.crypto_box_seal(box, plaintext, plaintext.size.toLong(), publicKey) == 0)
        return byteArrayOf(1) + box
    }
    val ct = ByteArray(XWING_CIPHERTEXT_BYTES)
    val ss = ByteArray(KEY_BYTES)
    check(lib.crypto_kem_xwing_enc(ct, ss, publicKey) == 0)
    val nonce = ByteArray(NONCE_BYTES).also { lib.randombytes_buf(it, NONCE_BYTES.toLong()) }
    val box = ByteArray(plaintext.size + TAG_BYTES)
    check(lib.crypto_aead_xchacha20poly1305_ietf_encrypt(box, null, plaintext, plaintext.size.toLong(), null, 0, null, nonce, ss) == 0)
    return byteArrayOf(2) + ct + nonce + box
}

private fun flip(bytes: ByteArray, index: Int) = bytes.copyOf().also {
    val i = if (index < 0) it.size + index else index
    it[i] = (it[i].toInt() xor 1).toByte()
}

class OpenSealedTest {
    private val vectors = json("vectors/vectors.json")
    private fun key(name: String) = vectors.getJSONObject("keys").getJSONObject(name)
        .let { hex(it.getString("publicKey")) to hex(it.getString("privateKey")) }

    @Test
    fun xWingDraftVectors() {
        val draft = json("vectors/xwing.json").getJSONArray("vectors").objects()
        assertEquals(3, draft.size)
        for (v in draft) {
            val pk = ByteArray(XWING_PUBLIC_KEY_BYTES)
            val sk = ByteArray(KEY_BYTES)
            val ct = ByteArray(XWING_CIPHERTEXT_BYTES)
            val ss = ByteArray(KEY_BYTES)
            val decapsulated = ByteArray(KEY_BYTES)

            assertEquals(0, lib.crypto_kem_xwing_seed_keypair(pk, sk, hex(v.getString("seed"))))
            assertEquals(0, lib.crypto_kem_xwing_enc_deterministic(ct, ss, pk, hex(v.getString("eseed"))))
            assertEquals(0, lib.crypto_kem_xwing_dec(decapsulated, hex(v.getString("ct")), sk))
            assertEquals(v.getString("pk"), hex(pk))
            assertEquals(v.getString("ct"), hex(ct))
            assertEquals(v.getString("ss"), hex(ss))
            assertEquals(v.getString("ss"), hex(decapsulated))
        }
    }

    @Test
    fun frames() {
        for (v in vectors.getJSONArray("frame").objects()) {
            val fields = v.getJSONArray("fields").let { a -> (0 until a.length()).map { a.getString(it) } }
            assertEquals(v.getString("frame"), frame(fields))
        }
    }

    private fun signer(name: String) = hex(
        vectors.getJSONArray("identity").objects().first { it.getString("user") == name }.getString("signingPublicKey"),
    )

    @Test
    fun opensBothSuitesFromLibsodiumJs() {
        val entries = vectors.getJSONArray("sealForUser").objects()
        assertEquals(setOf("X25519", "X-Wing"), entries.map { it.getString("kem") }.toSet())
        assertEquals(2, entries.count { it.has("signer") })
        for (v in entries) {
            val (pk, sk) = key(v.getString("recipient"))
            val sealed = hex(v.getString("sealed"))
            val signerKey = if (v.has("signer")) signer(v.getString("signer")) else null
            fun fails(context: String, key: ByteArray?) =
                assertFailsWith<EzprivException> { openSealed(sealed, context, pk, sk, key) }.message

            assertContentEquals(hex(v.getString("value")), openSealed(sealed, v.getString("context"), pk, sk, signerKey))
            assertEquals("wrong context", fails("movement", signerKey))
            if (signerKey != null) {
                assertEquals("signed, pass signerPublicKey", fails(v.getString("context"), null))
                assertEquals("bad signature", fails(v.getString("context"), flip(signerKey, 0)))
            } else {
                assertEquals("not signed", fails(v.getString("context"), signer("user")))
            }
        }
    }

    @Test
    fun refusesBadPadding() {
        val (pk, sk) = key("user")
        for (payload in listOf(ByteArray(32), byteArrayOf(1, 2, 3, 0x81.toByte(), 0))) {
            assertEquals("bad padding", assertFailsWith<EzprivException> { openSealed(seal(payload, "n", pk), "n", pk, sk) }.message)
        }
    }

    @Test
    fun opensTheFixedXWingVector() {
        val v = vectors.getJSONArray("sealForUserFixed").getJSONObject(0)

        assertContentEquals(
            hex(v.getString("value")),
            openSealed(hex(v.getString("sealed")), v.getString("context"), hex(v.getString("publicKey")), hex(v.getString("privateKey"))),
        )
    }

    @Test
    fun opensEveryCrossFile() {
        val names = root.resolve("vectors/cross").list()!!.filter { it.endsWith(".json") }.sorted()
        assertEquals(listOf("kotlin-jna.json", "react-native-android.json", "react-native-ios.json", "swift-sodium.json"), names)
        for (name in names) {
            val entries = json("vectors/cross/$name").getJSONArray("sealForUser").objects()
            assertEquals(setOf("X25519", "X-Wing"), entries.map { it.getString("kem") }.toSet(), name)
            for (v in entries) {
                val (pk, sk) = key(v.getString("recipient"))
                assertContentEquals(hex(v.getString("value")), openSealed(hex(v.getString("sealed")), v.getString("context"), pk, sk), name)
            }
        }
    }

    @Test
    fun refusals() {
        for ((recipient, minLength) in listOf("user" to 1 + SEAL_BYTES, "userXWing" to 1 + XWING_CIPHERTEXT_BYTES + NONCE_BYTES + TAG_BYTES)) {
            val (pk, sk) = key(recipient)
            val sealed = seal(pad("hello".toByteArray()), "notification", pk)
            fun expect(message: String, bytes: ByteArray, privateKey: ByteArray = sk) =
                assertEquals(message, assertFailsWith<EzprivException>(recipient) { openSealed(bytes, "notification", pk, privateKey) }.message, recipient)

            assertContentEquals("hello".toByteArray(), openSealed(sealed, "notification", pk, sk))
            for (index in listOf(1, 2, 600, 1100, 1130, -17, -1).filter { it < sealed.size }) expect("cannot open", flip(sealed, index))
            for (byte in listOf(0, 3, 0xff)) expect("unsupported version", sealed.copyOf().also { it[0] = byte.toByte() })
            expect("unsupported version", ByteArray(0))
            expect("ciphertext too short", sealed.copyOfRange(0, minLength - 1))
            expect("ciphertext too short", sealed.copyOfRange(0, 1))
            expect("cannot open", sealed.copyOfRange(0, minLength))
            expect("cannot open", sealed + byteArrayOf(0))
            expect("privateKey must be 32 bytes", sealed, sk.copyOf(31))
            expect("cannot open", sealed, key(if (recipient == "user") "member" else "memberXWing").second)
        }
    }

    /** Writes vectors/cross/kotlin-jna.json when EZPRIV_WRITE_CROSS=1; see ports/README.md. */
    @Test
    fun writeCrossFile() {
        if (System.getenv("EZPRIV_WRITE_CROSS") != "1") return
        val value = """{"title":"Pizza","body":"${'$'}12.990"}""".toByteArray()
        val entries = listOf("X25519" to "user", "X-Wing" to "userXWing").map { (kem, recipient) ->
            JSONObject(
                mapOf(
                    "kem" to kem, "recipient" to recipient, "context" to "notification", "value" to hex(value),
                    "sealed" to hex(seal(pad(value), "notification", key(recipient).first)),
                ),
            )
        }
        val file = JSONObject(mapOf("library" to "kotlin-jna (JNA 5.19.1, libsodium ${lib.sodium_version_string()})", "sealForUser" to JSONArray(entries)))
        root.resolve("vectors/cross/kotlin-jna.json").writeText(file.toString(2) + "\n")
    }
}
