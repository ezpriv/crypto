package ezpriv

import com.sun.jna.Library
import com.sun.jna.Native

class EzprivException(message: String) : Exception(message)

internal const val SEAL_BYTES = 48 // crypto_box_SEALBYTES
internal const val KEY_BYTES = 32
internal const val XWING_PUBLIC_KEY_BYTES = 1216
internal const val XWING_CIPHERTEXT_BYTES = 1120
internal const val NONCE_BYTES = 24
internal const val TAG_BYTES = 16
internal const val SIGNATURE_BYTES = 64

/** The libsodium 1.0.22 calls this port makes, bound through JNA. */
internal interface Sodium : Library {
    fun sodium_init(): Int
    fun crypto_box_seal_open(m: ByteArray, c: ByteArray, clen: Long, pk: ByteArray, sk: ByteArray): Int
    fun crypto_kem_xwing_dec(ss: ByteArray, ct: ByteArray, sk: ByteArray): Int
    fun crypto_aead_xchacha20poly1305_ietf_decrypt(
        m: ByteArray, mlen: LongArray?, nsec: ByteArray?, c: ByteArray, clen: Long,
        ad: ByteArray?, adlen: Long, npub: ByteArray, k: ByteArray,
    ): Int
    fun crypto_sign_verify_detached(sig: ByteArray, m: ByteArray, mlen: Long, pk: ByteArray): Int
}

internal val sodium: Sodium by lazy {
    Native.load("sodium", Sodium::class.java).also { check(it.sodium_init() >= 0) { "sodium_init failed" } }
}

/** Netstrings, as in SPEC.md "Frames". */
fun frame(fields: List<String>): String =
    fields.joinToString("") { "${it.toByteArray(Charsets.UTF_8).size}:$it," }

/**
 * Opens what `sealForUser` made, suite 0x01 (X25519) or 0x02 (X-Wing), for an Android
 * FirebaseMessagingService. With `signerPublicKey` the value must be signed by it; without, it
 * must be unsigned. See SPEC.md, "Ciphertexts".
 */
fun openSealed(
    sealed: ByteArray,
    context: String,
    publicKey: ByteArray,
    privateKey: ByteArray,
    signerPublicKey: ByteArray? = null,
): ByteArray {
    // libsodium's C functions read keys without checking their length.
    if (privateKey.size != KEY_BYTES) throw EzprivException("privateKey must be 32 bytes")
    val suite = sealed.firstOrNull()?.toInt()
    if (suite != 1 && suite != 2) throw EzprivException("unsupported version")
    val rest = sealed.copyOfRange(1, sealed.size)
    val opened = if (suite == 1) {
        if (publicKey.size != KEY_BYTES) throw EzprivException("publicKey must be 32 bytes")
        if (rest.size < SEAL_BYTES) throw EzprivException("ciphertext too short")
        ByteArray(rest.size - SEAL_BYTES).also {
            if (sodium.crypto_box_seal_open(it, rest, rest.size.toLong(), publicKey, privateKey) != 0) {
                throw EzprivException("cannot open")
            }
        }
    } else {
        if (rest.size < XWING_CIPHERTEXT_BYTES + NONCE_BYTES + TAG_BYTES) throw EzprivException("ciphertext too short")
        val sharedSecret = ByteArray(KEY_BYTES)
        if (sodium.crypto_kem_xwing_dec(sharedSecret, rest.copyOfRange(0, XWING_CIPHERTEXT_BYTES), privateKey) != 0) {
            throw EzprivException("cannot open")
        }
        val nonce = rest.copyOfRange(XWING_CIPHERTEXT_BYTES, XWING_CIPHERTEXT_BYTES + NONCE_BYTES)
        val box = rest.copyOfRange(XWING_CIPHERTEXT_BYTES + NONCE_BYTES, rest.size)
        ByteArray(box.size - TAG_BYTES).also {
            val ok = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
                it, null, null, box, box.size.toLong(), null, 0, nonce, sharedSecret,
            )
            if (ok != 0) throw EzprivException("cannot open")
        }
    }
    val plain = strip(opened, frame(listOf(suite.toString(), "ezpriv/value", context)))
    val signed = strip(opened, frame(listOf(suite.toString(), "ezpriv/signed-value", context)))
    if (signerPublicKey == null) {
        if (plain != null) return unpad(plain)
        throw EzprivException(if (signed == null) "wrong context" else "signed, pass signerPublicKey")
    }
    if (signed == null) throw EzprivException(if (plain == null) "wrong context" else "not signed")
    if (signerPublicKey.size != KEY_BYTES) throw EzprivException("signerPublicKey must be 32 bytes")
    if (signed.size < SIGNATURE_BYTES) throw EzprivException("ciphertext too short")
    val value = unpad(signed.copyOfRange(SIGNATURE_BYTES, signed.size))
    val message = frame(listOf("ezpriv/sig", "ezpriv/signed-value", context)).toByteArray(Charsets.UTF_8) + publicKey + value
    if (sodium.crypto_sign_verify_detached(signed.copyOfRange(0, SIGNATURE_BYTES), message, message.size.toLong(), signerPublicKey) != 0) {
        throw EzprivException("bad signature")
    }
    return value
}

/** The bytes after `header`, or null when `opened` starts with something else. */
internal fun strip(opened: ByteArray, header: String): ByteArray? {
    val bytes = header.toByteArray(Charsets.UTF_8)
    if (opened.size < bytes.size || !opened.copyOfRange(0, bytes.size).contentEquals(bytes)) return null
    return opened.copyOfRange(bytes.size, opened.size)
}

/** Drops the trailing zeros and the 0x80 before them. See SPEC.md, "Padding". */
internal fun unpad(padded: ByteArray): ByteArray {
    val end = padded.indexOfLast { it != 0.toByte() }
    if (end < 0 || padded[end] != 0x80.toByte()) throw EzprivException("bad padding")
    return padded.copyOfRange(0, end)
}
