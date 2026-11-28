package bridger.wifi.transport

import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import kotlin.experimental.xor

/**
 * Cryptographic primitives for the secure module link.
 *
 * Design:
 *  - Pre-shared key (PSK) authentication with an HMAC-SHA256 challenge/response
 *    handshake (mutual, zero credentials on the wire).
 *  - Directional AES-256-GCM session keys derived with HKDF-SHA256.
 *  - Every record carries a monotonic sequence number bound into the GCM AAD,
 *    giving replay protection on top of TCP ordering.
 *
 * Uses only javax.crypto / java.security APIs that exist on both the JVM and
 * Android (API 24+; PBKDF2-HMAC-SHA256 falls back to SHA1 below API 26).
 */
object BridgeCrypto {

    const val KEY_BYTES = 32
    const val NONCE_BYTES = 12
    const val TAG_BITS = 128
    private const val GCM_TRANSFORM = "AES/GCM/NoPadding"

    private val random = SecureRandom()

    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { random.nextBytes(it) }

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    /** Constant-time comparison — never leak key material through timing. */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i] xor b[i]).toInt()
        return diff == 0
    }

    /** HKDF-SHA256 (RFC 5869), extract + expand. */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(length in 1..255 * 32) { "invalid HKDF output length" }
        val prk = hmacSha256(salt, ikm)
        val out = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(t)
            mac.update(info)
            mac.update(counter.toByte())
            t = mac.doFinal()
            val n = minOf(t.size, length - offset)
            System.arraycopy(t, 0, out, offset, n)
            offset += n
            counter++
        }
        return out
    }

    /** AES-256-GCM seal. Returns nonce || ciphertext || tag. */
    fun seal(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray): ByteArray {
        require(nonce.size == NONCE_BYTES) { "nonce must be $NONCE_BYTES bytes" }
        val cipher = Cipher.getInstance(GCM_TRANSFORM)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        val sealed = cipher.doFinal(plaintext)
        return nonce + sealed
    }

    /** AES-256-GCM open. Input is nonce || ciphertext || tag. */
    fun open(key: ByteArray, sealed: ByteArray, aad: ByteArray): ByteArray {
        require(sealed.size > NONCE_BYTES + TAG_BITS / 8) { "record too short" }
        val nonce = sealed.copyOfRange(0, NONCE_BYTES)
        val body = sealed.copyOfRange(NONCE_BYTES, sealed.size)
        val cipher = Cipher.getInstance(GCM_TRANSFORM)
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(body)
    }

    fun hex(bytes: ByteArray): String =
        bytes.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }

    fun unhex(s: String): ByteArray {
        val clean = s.trim()
        require(clean.length % 2 == 0) { "hex string must have even length" }
        return ByteArray(clean.length / 2) { i ->
            ((Character.digit(clean[i * 2], 16) shl 4) + Character.digit(clean[i * 2 + 1], 16)).toByte()
        }
    }
}

/**
 * Pre-shared key material for the secure link.
 *
 * Prefer [generate] (random 256-bit key) shared out-of-band, e.g. in a key file
 * with 0600 permissions. [fromPassphrase] exists for human-friendly setups and
 * stretches with PBKDF2 (210k iterations).
 */
class LinkKey private constructor(val bytes: ByteArray) {

    init {
        require(bytes.size == BridgeCrypto.KEY_BYTES) { "link key must be 32 bytes" }
    }

    fun hex(): String = BridgeCrypto.hex(bytes)

    companion object {
        fun generate(): LinkKey = LinkKey(BridgeCrypto.randomBytes(BridgeCrypto.KEY_BYTES))

        fun fromHex(hex: String): LinkKey = LinkKey(BridgeCrypto.unhex(hex))

        fun fromPassphrase(passphrase: String, salt: String = "android-bridger-wifi/v1"): LinkKey {
            require(passphrase.length >= 8) { "passphrase must be at least 8 characters" }
            val spec = PBEKeySpec(passphrase.toCharArray(), salt.toByteArray(Charsets.UTF_8), 210_000, 256)
            val key = try {
                SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
            } catch (e: java.security.NoSuchAlgorithmException) {
                // Android < API 26 only ships PBKDF2WithHmacSHA1.
                SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec).encoded
            } finally {
                spec.clearPassword()
            }
            return LinkKey(key)
        }
    }
}

/** Directional session keys derived after a successful handshake. */
class SessionKeys(val clientToServer: ByteArray, val serverToClient: ByteArray) {
    companion object {
        fun derive(psk: ByteArray, clientNonce: ByteArray, serverNonce: ByteArray): SessionKeys {
            val salt = clientNonce + serverNonce
            return SessionKeys(
                clientToServer = BridgeCrypto.hkdfSha256(psk, salt, "wifi-bridge/c2s".toByteArray(), 32),
                serverToClient = BridgeCrypto.hkdfSha256(psk, salt, "wifi-bridge/s2c".toByteArray(), 32)
            )
        }
    }
}
