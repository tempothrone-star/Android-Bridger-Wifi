package bridger.wifi.transport

import bridger.wifi.core.BridgeErrorCode
import bridger.wifi.core.BridgeResult
import bridger.wifi.core.Json
import bridger.wifi.core.JsonValue
import bridger.wifi.core.jsonObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.concurrent.atomic.AtomicLong

/**
 * A network module exposed over the secure link. The daemon plugs the
 * universal bridge in here; Android apps can act as clients or servers.
 */
interface ModuleService {
    fun methods(): List<String>
    fun handle(method: String, params: JsonValue.Obj): BridgeResult<JsonValue>
}

/**
 * Secure link server — accepts authenticated module connections and serves
 * RPC requests. Every record is AES-256-GCM encrypted and replay-protected.
 */
class LinkServer(
    val port: Int,
    val key: LinkKey,
    val service: ModuleService,
    val bindAddress: String = "127.0.0.1",
    private val maxConnections: Int = 32
) {
    private var serverSocket: ServerSocket? = null
    private var acceptor: Thread? = null
    private val connections = CopyOnWriteArrayList<ServerConnection>()
    private val workers = Executors.newCachedThreadPool { r ->
        Thread(r, "link-server-worker").apply { isDaemon = true }
    }
    val stats = LinkStats()
    @Volatile private var running = false

    val actualPort: Int get() = serverSocket?.localPort ?: port
    val connectionCount: Int get() = connections.size

    private inner class ServerConnection(val socket: Socket, val channel: SecureChannel) {
        fun serve() {
            try {
                while (running) {
                    val record = channel.receive() ?: break
                    stats.recordsReceived.incrementAndGet()
                    stats.bytesReceived.addAndGet(record.payload.size.toLong())
                    when (record.type) {
                        MessageType.REQUEST -> workers.execute { handleRequest(record.payload) }
                        MessageType.PING -> channel.send(MessageType.PONG, record.payload)
                        MessageType.CLOSE -> break
                        else -> {}
                    }
                }
            } catch (e: LinkAuthException) {
                stats.authFailures.incrementAndGet()
                stats.lastError = e.message
            } catch (e: Exception) {
                stats.lastError = e.message
            } finally {
                connections.remove(this)
                try { socket.close() } catch (e: Exception) {}
            }
        }

        private fun handleRequest(payload: ByteArray) {
            val response = try {
                val req = Json.parseObject(payload.toString(Charsets.UTF_8))
                val id = req.string("id") ?: "0"
                val method = req.string("method") ?: ""
                val params = req.obj("params") ?: JsonValue.Obj(emptyMap())
                val result = service.handle(method, params)
                when (result) {
                    is BridgeResult.Success -> jsonObject("id" to id, "ok" to true, "result" to result.value)
                    is BridgeResult.Failure -> jsonObject(
                        "id" to id, "ok" to false,
                        "error" to result.error.name, "message" to result.message
                    )
                }
            } catch (e: Exception) {
                jsonObject("id" to "0", "ok" to false, "error" to "INTERNAL", "message" to (e.message ?: "internal error"))
            }
            try {
                val bytes = Json.write(response).toByteArray(Charsets.UTF_8)
                channel.send(MessageType.RESPONSE, bytes)
                stats.recordsSent.incrementAndGet()
                stats.bytesSent.addAndGet(bytes.size.toLong())
            } catch (e: Exception) {
                stats.lastError = e.message
            }
        }

        fun sendEvent(topic: String, payload: JsonValue) {
            try {
                channel.send(MessageType.EVENT, Json.write(jsonObject("topic" to topic, "data" to payload)).toByteArray(Charsets.UTF_8))
                stats.recordsSent.incrementAndGet()
            } catch (e: Exception) {
                connections.remove(this)
            }
        }
    }

    fun start(): Int {
        val ss = ServerSocket()
        ss.reuseAddress = true
        ss.bind(InetSocketAddress(bindAddress, port))
        serverSocket = ss
        running = true
        stats.connected = true
        acceptor = Thread({
            while (running) {
                try {
                    val socket = ss.accept()
                    if (connections.size >= maxConnections) {
                        socket.close()
                        continue
                    }
                    socket.tcpNoDelay = true // low latency: disable Nagle
                    socket.keepAlive = true
                    workers.execute {
                        try {
                            val input = DataInputStream(socket.getInputStream())
                            val output = DataOutputStream(socket.getOutputStream())
                            val t0 = System.nanoTime()
                            val channel = LinkHandshake.server(input, output, key)
                            stats.handshakeMs = (System.nanoTime() - t0) / 1_000_000
                            stats.sessionId = channel.sessionId
                            stats.peer = channel.peerId
                            val conn = ServerConnection(socket, channel)
                            connections.add(conn)
                            conn.serve()
                        } catch (e: LinkAuthException) {
                            stats.authFailures.incrementAndGet()
                            stats.lastError = e.message
                            try { socket.close() } catch (e2: Exception) {}
                        } catch (e: Exception) {
                            stats.lastError = e.message
                            try { socket.close() } catch (e2: Exception) {}
                        }
                    }
                } catch (e: Exception) {
                    if (running) stats.lastError = e.message
                }
            }
        }, "link-server-acceptor").apply { isDaemon = true; start() }
        return ss.localPort
    }

    fun broadcastEvent(topic: String, payload: JsonValue) {
        for (conn in connections) conn.sendEvent(topic, payload)
    }

    fun stop() {
        running = false
        stats.connected = false
        try { serverSocket?.close() } catch (e: Exception) {}
        for (conn in connections) {
            try { conn.socket.close() } catch (e: Exception) {}
        }
        connections.clear()
        workers.shutdownNow()
    }
}

/**
 * Secure link client with request/response correlation, heartbeat latency
 * measurement and optional auto-reconnect with exponential backoff.
 */
class LinkClient(
    val host: String,
    val port: Int,
    val key: LinkKey,
    val clientId: String = "client-${BridgeCrypto.hex(BridgeCrypto.randomBytes(4))}",
    val autoReconnect: Boolean = false
) {
    fun interface EventListener {
        fun onEvent(topic: String, data: JsonValue)
    }

    private var socket: Socket? = null
    private var channel: SecureChannel? = null
    private var reader: Thread? = null
    private val pending = ConcurrentHashMap<String, CompletableFuture<JsonValue>>()
    private val eventListeners = CopyOnWriteArrayList<EventListener>()
    private val scheduler = Executors.newScheduledThreadPool(1) { r ->
        Thread(r, "link-client-scheduler").apply { isDaemon = true }
    }
    private val requestId = AtomicLong(0)
    private val backoffMs = AtomicLong(1000)
    val stats = LinkStats()
    @Volatile private var closed = false

    val isConnected: Boolean get() = channel != null && stats.connected

    fun connect(timeoutMs: Long = 10_000) {
        check(!closed) { "client is closed" }
        val t0 = System.nanoTime()
        val s = Socket()
        s.tcpNoDelay = true
        s.keepAlive = true
        s.connect(InetSocketAddress(host, port), timeoutMs.toInt())
        val input = DataInputStream(s.getInputStream())
        val output = DataOutputStream(s.getOutputStream())
        val ch = LinkHandshake.client(input, output, key, clientId, timeoutMs)
        socket = s
        channel = ch
        stats.connected = true
        stats.sessionId = ch.sessionId
        stats.peer = "$host:$port"
        stats.handshakeMs = (System.nanoTime() - t0) / 1_000_000
        stats.lastError = null
        backoffMs.set(1000)
        reader = Thread({ readLoop(ch) }, "link-client-reader").apply { isDaemon = true; start() }
    }

    private fun readLoop(ch: SecureChannel) {
        try {
            while (!closed) {
                val record = ch.receive() ?: break
                stats.recordsReceived.incrementAndGet()
                stats.bytesReceived.addAndGet(record.payload.size.toLong())
                when (record.type) {
                    MessageType.RESPONSE -> {
                        val obj = Json.parseObject(record.payload.toString(Charsets.UTF_8))
                        val id = obj.string("id") ?: "0"
                        val future = pending.remove(id)
                        if (future != null) {
                            if (obj.bool("ok") == true) {
                                future.complete(obj["result"] ?: JsonValue.Null)
                            } else {
                                future.completeExceptionally(
                                    LinkException("${obj.string("error")}: ${obj.string("message")}")
                                )
                            }
                        }
                    }
                    MessageType.EVENT -> {
                        val obj = Json.parseObject(record.payload.toString(Charsets.UTF_8))
                        val topic = obj.string("topic") ?: "unknown"
                        val data = obj["data"] ?: JsonValue.Null
                        for (l in eventListeners) {
                            try { l.onEvent(topic, data) } catch (e: Exception) {}
                        }
                    }
                    MessageType.PONG -> {
                        val obj = Json.parseObject(record.payload.toString(Charsets.UTF_8))
                        val sent = obj.long("ts") ?: continue
                        val rtt = System.nanoTime() / 1000 - sent
                        stats.recordRtt(rtt)
                    }
                    MessageType.CLOSE -> break
                    else -> {}
                }
            }
        } catch (e: LinkAuthException) {
            stats.authFailures.incrementAndGet()
            stats.lastError = e.message
        } catch (e: Exception) {
            stats.lastError = e.message
        } finally {
            stats.connected = false
            channel = null
            failAllPending(LinkClosedException("connection lost"))
            if (autoReconnect && !closed) scheduleReconnect()
        }
    }

    private fun scheduleReconnect() {
        val delay = backoffMs.get()
        backoffMs.set(minOf(delay * 2, 30_000))
        scheduler.schedule({
            if (closed) return@schedule
            try {
                stats.reconnects.incrementAndGet()
                connect()
            } catch (e: Exception) {
                stats.lastError = e.message
                scheduleReconnect()
            }
        }, delay, TimeUnit.MILLISECONDS)
    }

    private fun failAllPending(cause: Throwable) {
        val it = pending.entries.iterator()
        while (it.hasNext()) {
            it.next().value.completeExceptionally(cause)
            it.remove()
        }
    }

    /** Invoke a remote module method. The future completes with the result JSON. */
    fun request(
        method: String,
        params: JsonValue.Obj = JsonValue.Obj(emptyMap()),
        timeoutMs: Long = 30_000
    ): CompletableFuture<JsonValue> {
        val ch = channel
        if (ch == null || !stats.connected) {
            return CompletableFuture.failedFuture(LinkClosedException("not connected"))
        }
        val id = requestId.incrementAndGet().toString()
        val future = CompletableFuture<JsonValue>()
        pending[id] = future
        val payload = Json.write(jsonObject("id" to id, "method" to method, "params" to params))
            .toByteArray(Charsets.UTF_8)
        try {
            ch.send(MessageType.REQUEST, payload)
            stats.recordsSent.incrementAndGet()
            stats.bytesSent.addAndGet(payload.size.toLong())
        } catch (e: Exception) {
            pending.remove(id)
            return CompletableFuture.failedFuture(e)
        }
        scheduler.schedule({
            val f = pending.remove(id)
            f?.completeExceptionally(TimeoutException("request '$method' timed out after ${timeoutMs}ms"))
        }, timeoutMs, TimeUnit.MILLISECONDS)
        return future
    }

    fun addEventListener(listener: EventListener): AutoCloseable {
        eventListeners.add(listener)
        return AutoCloseable { eventListeners.remove(listener) }
    }

    /** Periodic encrypted ping to measure end-to-end module latency. */
    fun startHeartbeat(intervalMs: Long = 5_000) {
        scheduler.scheduleAtFixedRate({
            val ch = channel ?: return@scheduleAtFixedRate
            try {
                val ts = System.nanoTime() / 1000
                ch.send(MessageType.PING, Json.write(jsonObject("ts" to ts)).toByteArray(Charsets.UTF_8))
            } catch (e: Exception) {
                stats.lastError = e.message
            }
        }, 0, intervalMs, TimeUnit.MILLISECONDS)
    }

    fun close() {
        closed = true
        stats.connected = false
        scheduler.shutdownNow()
        failAllPending(LinkClosedException("client closed"))
        try { channel?.close() } catch (e: Exception) {}
        try { socket?.close() } catch (e: Exception) {}
        channel = null
    }
}

/**
 * Adapts any [ModuleService] into a latency-aware facade used by the CLI and
 * tests: requests carry microsecond timestamps so RTT is always measurable.
 */
class LinkProbe(private val client: LinkClient) {
    fun ping(): Long {
        val t0 = System.nanoTime()
        client.request("ping", timeoutMs = 5_000).get(6, TimeUnit.SECONDS)
        return (System.nanoTime() - t0) / 1000
    }
}
