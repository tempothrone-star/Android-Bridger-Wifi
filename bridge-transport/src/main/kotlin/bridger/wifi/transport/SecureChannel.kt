package bridger.wifi.transport

import bridger.wifi.core.Json
import bridger.wifi.core.JsonValue
import bridger.wifi.core.jsonObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.atomic.AtomicLong

/** Wire record types (post-handshake, encrypted). */
enum class MessageType(val tag: Byte) {
    REQUEST(1), RESPONSE(2), EVENT(3), PING(4), PONG(5), CLOSE(6);

    companion object {
        fun fromTag(tag: Byte): MessageType =
            entries.firstOrNull { it.tag == tag }
                ?: throw LinkProtocolException("unknown message type $tag")
    }
}

open class LinkException(message: String, cause: Throwable? = null) : RuntimeException(message, cause)
class LinkAuthException(message: String) : LinkException(message)
class LinkReplayException(message: String) : LinkException(message)
class LinkProtocolException(message: String) : LinkException(message)
class LinkClosedException(message: String = "link closed") : LinkException(message)

/**
 * Length-prefixed framing: `[4-byte big-endian length][payload]`.
 * A hard cap prevents memory-exhaustion attacks from hostile peers.
 */
object FrameCodec {
    const val MAX_FRAME_BYTES = 1 shl 20 // 1 MiB

    fun write(out: DataOutputStream, payload: ByteArray) {
        require(payload.size <= MAX_FRAME_BYTES) { "frame too large: ${payload.size}" }
        out.writeInt(payload.size)
        out.write(payload)
        out.flush()
    }

    /** Blocking read; returns null on clean EOF. */
    fun read(input: DataInputStream): ByteArray? {
        val len = try {
            input.readInt()
        } catch (e: EOFException) {
            return null
        }
        if (len < 0 || len > MAX_FRAME_BYTES) {
            throw LinkProtocolException("invalid frame length $len")
        }
        val buf = ByteArray(len)
        input.readFully(buf)
        return buf
    }
}

/**
 * An authenticated, encrypted, replay-protected record channel.
 *
 * Record layout inside each frame:
 *   `[1-byte type][8-byte big-endian sequence][12-byte nonce][AES-GCM ct+tag]`
 * The type and sequence are bound into the GCM AAD, so tampering with either
 * invalidates the tag. Sequences must strictly increase per direction.
 */
class SecureChannel(
    private val input: DataInputStream,
    private val output: DataOutputStream,
    private val sendKey: ByteArray,
    private val recvKey: ByteArray,
    val sessionId: String,
    val peerId: String
) {
    data class Record(val type: MessageType, val payload: ByteArray)

    private val sendSeq = AtomicLong(0)
    private val lastRecvSeq = AtomicLong(-1)
    private val writeLock = Any()
    @Volatile private var closed = false

    val recordsSent: Long get() = sendSeq.get()

    fun send(type: MessageType, payload: ByteArray) {
        if (closed) throw LinkClosedException()
        // Sequence assignment MUST happen under the write lock: otherwise two
        // concurrent senders can seal seq N and N+1 but write them out of
        // order, and the peer's replay guard would reject the later arrival.
        synchronized(writeLock) {
            val seq = sendSeq.getAndIncrement()
            val nonce = BridgeCrypto.randomBytes(BridgeCrypto.NONCE_BYTES)
            val aad = aad(type, seq)
            val sealed = BridgeCrypto.seal(sendKey, nonce, payload, aad)
            val record = ByteArray(9 + sealed.size)
            record[0] = type.tag
            for (i in 0 until 8) record[1 + i] = (seq shr (56 - 8 * i)).toByte()
            System.arraycopy(sealed, 0, record, 9, sealed.size)
            FrameCodec.write(output, record)
        }
    }

    /** Blocking receive. Throws on tampering, replay or protocol violations. */
    fun receive(): Record? {
        if (closed) return null
        val record = FrameCodec.read(input) ?: return null
        if (record.size < 9 + BridgeCrypto.NONCE_BYTES + 16) {
            throw LinkProtocolException("truncated record")
        }
        val type = MessageType.fromTag(record[0])
        var seq = 0L
        for (i in 0 until 8) seq = (seq shl 8) or (record[1 + i].toLong() and 0xFF)
        val previous = lastRecvSeq.get()
        if (seq <= previous) {
            throw LinkReplayException("sequence $seq <= last seen $previous")
        }
        val sealed = record.copyOfRange(9, record.size)
        val plaintext = try {
            BridgeCrypto.open(recvKey, sealed, aad(type, seq))
        } catch (e: javax.crypto.AEADBadTagException) {
            throw LinkAuthException("record authentication failed (tampered or wrong key)")
        }
        lastRecvSeq.set(seq)
        return Record(type, plaintext)
    }

    fun close() {
        closed = true
        try {
            send(MessageType.CLOSE, ByteArray(0))
        } catch (e: Exception) {
            // best effort
        }
        try { input.close() } catch (e: Exception) {}
        try { output.close() } catch (e: Exception) {}
    }

    private fun aad(type: MessageType, seq: Long): ByteArray {
        val aad = ByteArray(9)
        aad[0] = type.tag
        for (i in 0 until 8) aad[1 + i] = (seq shr (56 - 8 * i)).toByte()
        return aad
    }
}

/**
 * Mutual PSK handshake.
 *
 *   C → S  hello      {v, cn, id}
 *   S → C  challenge  {sn, proof = HMAC(psk, "server" || cn || sn)}
 *   C → S  auth       {proof = HMAC(psk, "client" || cn || sn)}
 *   S → C  ready      {sid}
 *
 * Both sides prove knowledge of the PSK without ever transmitting it, then
 * derive directional AES-256-GCM keys via HKDF over the exchanged nonces.
 */
object LinkHandshake {

    private const val LABEL_SERVER = "wifi-bridge/server"
    private const val LABEL_CLIENT = "wifi-bridge/client"

    fun client(
        input: DataInputStream,
        output: DataOutputStream,
        key: LinkKey,
        clientId: String,
        timeoutMs: Long = 10_000
    ): SecureChannel {
        val deadline = System.currentTimeMillis() + timeoutMs
        val cn = BridgeCrypto.randomBytes(32)
        sendJson(output, jsonObject(
            "t" to "hello",
            "v" to bridger.wifi.core.BridgeVersion.WIRE_PROTOCOL_VERSION,
            "cn" to BridgeCrypto.hex(cn),
            "id" to clientId
        ))
        val challenge = readJson(input, deadline)
        if (challenge.string("t") != "challenge") {
            throw LinkProtocolException("expected challenge, got ${challenge.string("t")}")
        }
        val sn = BridgeCrypto.unhex(challenge.string("sn") ?: throw LinkProtocolException("missing sn"))
        val expected = BridgeCrypto.hmacSha256(key.bytes, label(LABEL_SERVER, cn, sn))
        val proof = BridgeCrypto.unhex(challenge.string("proof") ?: throw LinkProtocolException("missing proof"))
        if (!BridgeCrypto.constantTimeEquals(expected, proof)) {
            throw LinkAuthException("server failed authentication — wrong pre-shared key")
        }
        val clientProof = BridgeCrypto.hmacSha256(key.bytes, label(LABEL_CLIENT, cn, sn))
        sendJson(output, jsonObject("t" to "auth", "proof" to BridgeCrypto.hex(clientProof)))
        val ready = readJson(input, deadline)
        when (ready.string("t")) {
            "ready" -> {}
            "error" -> throw LinkAuthException(ready.string("message") ?: "server rejected handshake")
            else -> throw LinkProtocolException("expected ready, got ${ready.string("t")}")
        }
        val sid = ready.string("sid") ?: "unknown"
        val keys = SessionKeys.derive(key.bytes, cn, sn)
        return SecureChannel(input, output, keys.clientToServer, keys.serverToClient, sid, "server")
    }

    fun server(
        input: DataInputStream,
        output: DataOutputStream,
        key: LinkKey,
        timeoutMs: Long = 10_000
    ): SecureChannel {
        val deadline = System.currentTimeMillis() + timeoutMs
        val hello = readJson(input, deadline)
        if (hello.string("t") != "hello") {
            throw LinkProtocolException("expected hello, got ${hello.string("t")}")
        }
        val v = hello.int("v") ?: 0
        if (v != bridger.wifi.core.BridgeVersion.WIRE_PROTOCOL_VERSION) {
            sendJson(output, jsonObject("t" to "error", "message" to "unsupported protocol version $v"))
            throw LinkProtocolException("unsupported protocol version $v")
        }
        val cn = BridgeCrypto.unhex(hello.string("cn") ?: throw LinkProtocolException("missing cn"))
        val clientId = hello.string("id") ?: "anonymous"
        val sn = BridgeCrypto.randomBytes(32)
        val serverProof = BridgeCrypto.hmacSha256(key.bytes, label(LABEL_SERVER, cn, sn))
        sendJson(output, jsonObject(
            "t" to "challenge",
            "sn" to BridgeCrypto.hex(sn),
            "proof" to BridgeCrypto.hex(serverProof)
        ))
        val auth = readJson(input, deadline)
        if (auth.string("t") != "auth") {
            throw LinkProtocolException("expected auth, got ${auth.string("t")}")
        }
        val expected = BridgeCrypto.hmacSha256(key.bytes, label(LABEL_CLIENT, cn, sn))
        val proof = BridgeCrypto.unhex(auth.string("proof") ?: throw LinkProtocolException("missing proof"))
        if (!BridgeCrypto.constantTimeEquals(expected, proof)) {
            sendJson(output, jsonObject("t" to "error", "message" to "client authentication failed"))
            throw LinkAuthException("client failed authentication — wrong pre-shared key")
        }
        val sid = BridgeCrypto.hex(BridgeCrypto.randomBytes(8))
        sendJson(output, jsonObject("t" to "ready", "sid" to sid))
        val keys = SessionKeys.derive(key.bytes, cn, sn)
        return SecureChannel(input, output, keys.serverToClient, keys.clientToServer, sid, clientId)
    }

    private fun label(role: String, cn: ByteArray, sn: ByteArray): ByteArray =
        role.toByteArray(Charsets.UTF_8) + cn + sn

    private fun sendJson(out: DataOutputStream, value: JsonValue.Obj) {
        FrameCodec.write(out, Json.write(value).toByteArray(Charsets.UTF_8))
    }

    private fun readJson(input: DataInputStream, deadline: Long): JsonValue.Obj {
        if (System.currentTimeMillis() > deadline) throw LinkException("handshake timeout")
        val frame = FrameCodec.read(input) ?: throw LinkClosedException("peer closed during handshake")
        return Json.parseObject(frame.toString(Charsets.UTF_8))
    }
}
