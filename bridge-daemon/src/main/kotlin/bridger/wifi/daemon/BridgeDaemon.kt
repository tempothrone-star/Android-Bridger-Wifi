package bridger.wifi.daemon

import bridger.wifi.core.*
import bridger.wifi.exec.ProcessRunner
import bridger.wifi.tools.aircrack.AircrackSuite
import bridger.wifi.tools.aircrack.toJson
import bridger.wifi.transport.LinkKey
import bridger.wifi.transport.LinkServer
import bridger.wifi.transport.ModuleBus
import bridger.wifi.universal.BridgeConfig
import bridger.wifi.universal.PlatformDetector
import bridger.wifi.universal.UniversalWifiBridge
import bridger.wifi.universal.WifiModuleService
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import java.io.IOException
import java.net.InetSocketAddress
import java.security.SecureRandom
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

/**
 * HTTP + SSE daemon exposing the unified bridge to web and remote modules.
 *
 * Security model:
 *  - Binds 127.0.0.1 by default; loopback clients are trusted.
 *  - Binding a non-loopback address in live mode REQUIRES a bearer token
 *    (auto-generated when not supplied) — the daemon refuses to start open.
 *  - `--demo` runs the simulated backend only (no real radio access) and is
 *    the single mode where unauthenticated remote access is permitted; every
 *    response is labelled as simulated.
 *  - Cross-host module traffic uses the separate authenticated/encrypted
 *    [LinkServer] (AES-256-GCM + PSK handshake), never plain HTTP.
 */
class BridgeDaemon(
    val bridge: UniversalWifiBridge,
    val host: String = "127.0.0.1",
    val port: Int = 8090,
    val demo: Boolean = false,
    token: String? = null,
    val linkPort: Int? = null,
    val linkKey: LinkKey? = null,
    val pollIntervalMs: Long = 5_000
) {
    private lateinit var server: HttpServer
    private var linkServer: LinkServer? = null
    /** Read-only aircrack-ng suite probe (default policy: no cracking/injection). */
    private val auditSuite = AircrackSuite(ProcessRunner(useSudo = false))
    private val sseClients = CopyOnWriteArrayList<SseClient>()
    private val startedAt = System.currentTimeMillis()
    private val requestCount = AtomicLong(0)
    private val poller: Thread?
    @Volatile private var running = false

    val token: String? = when {
        demo -> null // simulated data only — open by design, clearly labelled
        token != null -> token
        isLoopback(host) -> null
        else -> generateToken()
    }

    val actualPort: Int get() = if (::server.isInitialized) server.address.port else port

    /** Actual port of the secure module link (ephemeral when linkPort=0). */
    val linkActualPort: Int? get() = linkServer?.actualPort

    init {
        require(demo || token != null || isLoopback(host)) {
            "refusing to bind $host without a token in live mode (pass --token or use --demo)"
        }
        poller = if (pollIntervalMs > 0) Thread({ pollLoop() }, "daemon-poller").apply { isDaemon = true } else null
    }

    fun start(): Int {
        server = HttpServer.create(InetSocketAddress(host, port), 0)
        server.executor = Executors.newCachedThreadPool { r -> Thread(r, "daemon-http").apply { isDaemon = true } }

        server.createContext("/") { exchange -> handle(exchange) }
        server.start()
        running = true

        // Fan bus events out to SSE clients and the secure link.
        bridge.bus.subscribe("wifi.event") { env ->
            broadcastSse("wifi.event", env.payload)
            linkServer?.broadcastEvent("wifi.event", env.payload)
        }

        if (linkPort != null && linkKey != null) {
            val ls = LinkServer(linkPort, linkKey, WifiModuleService(bridge), bindAddress = host)
            ls.start()
            linkServer = ls
        }

        poller?.start()
        return actualPort
    }

    fun stop() {
        running = false
        poller?.interrupt()
        for (client in sseClients) client.close()
        sseClients.clear()
        linkServer?.stop()
        if (::server.isInitialized) server.stop(0)
    }

    // ---------------------------------------------------------------- routing

    private fun handle(exchange: HttpExchange) {
        requestCount.incrementAndGet()
        val path = exchange.requestURI.path.trimEnd('/')
        val method = exchange.requestMethod
        val isSse = path == "/api/events" && method == "GET"
        try {
            when {
                path == "" || path == "/" -> serveAsset(exchange, "web/index.html", "text/html; charset=utf-8")
                path == "/app.js" -> serveAsset(exchange, "web/app.js", "application/javascript; charset=utf-8")
                path == "/style.css" -> serveAsset(exchange, "web/style.css", "text/css; charset=utf-8")
                path == "/favicon.ico" -> { exchange.sendResponseHeaders(204, -1); exchange.close() }
                path.startsWith("/api/") -> {
                    if (!authorized(exchange)) {
                        respondJson(exchange, 401, jsonObject("ok" to false, "error" to "AUTH_FAILED", "message" to "bearer token required"))
                        return
                    }
                    routeApi(exchange, path.removePrefix("/api").trimStart('/'), method)
                }
                else -> respondJson(exchange, 404, jsonObject("ok" to false, "error" to "NOT_FOUND", "message" to "no route $path"))
            }
        } catch (e: Exception) {
            if (!isSse) {
                try {
                    respondJson(exchange, 500, jsonObject("ok" to false, "error" to "INTERNAL", "message" to (e.message ?: "internal error")))
                } catch (e2: Exception) { /* client gone */ }
            }
        } finally {
            // SSE exchanges stay open — their writer thread owns the lifecycle.
            if (!isSse) {
                try { exchange.close() } catch (e: Exception) {}
            }
        }
    }

    private fun routeApi(exchange: HttpExchange, route: String, method: String) {
        when {
            route == "health" && method == "GET" -> respondJson(exchange, 200, jsonObject(
                "ok" to true,
                "name" to BridgeVersion.NAME,
                "version" to BridgeVersion.VERSION,
                "platform" to PlatformDetector.current().name,
                "platformDetail" to PlatformDetector.description(),
                "mode" to if (demo) "demo" else "live",
                "uptimeMs" to System.currentTimeMillis() - startedAt,
                "requests" to requestCount.get(),
                "sseClients" to sseClients.size,
                "linkEnabled" to (linkServer != null)
            ))

            route == "tools" && method == "GET" ->
                respondResult(exchange, bridge.tools().asSuccess()) { jsonArray(it.map { t -> t.toJson() }) }

            route == "refresh-tools" && method == "POST" ->
                respondResult(exchange, bridge.refreshTools().asSuccess()) { jsonArray(it.map { t -> t.toJson() }) }

            route == "scan" && method == "GET" -> {
                val rescan = exchange.requestURI.query?.contains("rescan=false") != true
                val iface = queryParam(exchange, "interface")
                respondResult(exchange, bridge.scan(ScanRequest(interfaceName = iface, rescan = rescan))) { it.toJson() }
            }

            route == "status" && method == "GET" ->
                respondResult(exchange, bridge.status(queryParam(exchange, "interface"))) { it?.toJson() ?: JsonValue.Null }

            route == "interfaces" && method == "GET" ->
                respondResult(exchange, bridge.interfaces()) { jsonArray(it.map { i -> i.toJson() }) }

            route == "signal" && method == "GET" ->
                respondResult(exchange, bridge.signal(queryParam(exchange, "interface"))) { it?.toJson() ?: JsonValue.Null }

            route == "radio" && method == "GET" ->
                respondResult(exchange, bridge.radioState()) { it.toJson() }

            route == "radio" && method == "POST" -> {
                val body = readJsonBody(exchange)
                val enabled = body.bool("enabled")
                if (enabled == null) {
                    respondJson(exchange, 400, jsonObject("ok" to false, "error" to "INVALID_REQUEST", "message" to "missing 'enabled'"))
                } else {
                    respondResult(exchange, bridge.setRadio(enabled)) { it.toJson() }
                }
            }

            route == "connect" && method == "POST" -> {
                val body = readJsonBody(exchange)
                val request = try {
                    ConnectionRequest.fromJson(body)
                } catch (e: IllegalArgumentException) {
                    respondJson(exchange, 400, jsonObject("ok" to false, "error" to "INVALID_REQUEST", "message" to (e.message ?: "invalid request")))
                    return
                }
                respondResult(exchange, bridge.connect(request)) { it.toJson() }
            }

            route == "disconnect" && method == "POST" -> {
                val body = readJsonBody(exchange)
                respondResult(exchange, bridge.disconnect(body.string("interfaceName"))) { JsonValue.Str("disconnected") }
            }

            route == "saved" && method == "GET" ->
                respondResult(exchange, bridge.savedNetworks()) { jsonArray(it.map { s -> s.toJson() }) }

            route == "forget" && method == "POST" -> {
                val body = readJsonBody(exchange)
                val ssid = body.string("ssid")
                if (ssid == null) {
                    respondJson(exchange, 400, jsonObject("ok" to false, "error" to "INVALID_REQUEST", "message" to "missing 'ssid'"))
                } else {
                    respondResult(exchange, bridge.forgetNetwork(ssid)) { JsonValue.Str("forgotten") }
                }
            }

            route == "link" && method == "GET" -> {
                val ls = linkServer
                if (ls == null) {
                    respondJson(exchange, 200, jsonObject("ok" to true, "result" to jsonObject("enabled" to false)))
                } else {
                    respondJson(exchange, 200, jsonObject(
                        "ok" to true,
                        "result" to jsonObject(
                            "enabled" to true,
                            "port" to ls.actualPort,
                            "connections" to ls.connectionCount,
                            "stats" to ls.stats.toJson()
                        )
                    ))
                }
            }

            // Aircrack-ng suite: READ-ONLY probes over HTTP. Active audit
            // operations (capture/crack/injection) are deliberately CLI/API
            // only — they need local authorization, never a remote trigger.
            route == "aircrack/tools" && method == "GET" ->
                respondResult(exchange, auditSuite.probeAll().asSuccess()) { jsonArray(it.map { t -> t.toJson() }) }

            route == "aircrack/monitor" && method == "GET" ->
                respondResult(exchange, auditSuite.monitorInterfaces()) { jsonArray(it.map { m -> m.toJson() }) }

            route == "events" && method == "GET" -> serveSse(exchange)

            else -> respondJson(exchange, 404, jsonObject("ok" to false, "error" to "NOT_FOUND", "message" to "no API route '$route'"))
        }
    }

    // -------------------------------------------------------------- security

    private fun authorized(exchange: HttpExchange): Boolean {
        val required = token ?: return true // demo mode or loopback live mode
        val header = exchange.requestHeaders.getFirst("Authorization")
        if (header != null && header == "Bearer $required") return true
        // EventSource cannot set headers — allow ?token= for the SSE route.
        val queryToken = queryParam(exchange, "token")
        if (queryToken == required) return true
        val cookie = exchange.requestHeaders.getFirst("Cookie")
        if (cookie != null && cookie.split(';').any { it.trim() == "bridge_token=$required" }) return true
        return false
    }

    // ------------------------------------------------------------------- SSE

    private inner class SseClient(val exchange: HttpExchange) {
        private val queue = LinkedBlockingQueue<String>(256)
        private val writer: Thread
        @Volatile private var open = true

        init {
            exchange.responseHeaders.set("Content-Type", "text/event-stream; charset=utf-8")
            exchange.responseHeaders.set("Cache-Control", "no-cache")
            exchange.responseHeaders.set("Connection", "keep-alive")
            exchange.responseHeaders.set("X-Accel-Buffering", "no")
            exchange.sendResponseHeaders(200, 0)
            writer = Thread({
                try {
                    val out = exchange.responseBody
                    out.write("retry: 3000\n\n".toByteArray())
                    out.flush()
                    while (open && running) {
                        val message = queue.poll(15, TimeUnit.SECONDS)
                        if (message != null) {
                            out.write(message.toByteArray())
                        } else {
                            out.write(": heartbeat\n\n".toByteArray()) // keep-alive
                        }
                        out.flush()
                    }
                } catch (e: Exception) {
                    // client disconnected
                } finally {
                    open = false
                    sseClients.remove(this)
                    try { exchange.close() } catch (e2: Exception) {}
                }
            }, "sse-writer").apply { isDaemon = true; start() }
        }

        fun send(event: String, data: JsonValue) {
            if (!open) return
            val payload = "event: $event\ndata: ${Json.write(data)}\n\n"
            if (!queue.offer(payload)) {
                queue.poll() // drop oldest for slow clients
                queue.offer(payload)
            }
        }

        fun close() {
            open = false
            writer.interrupt()
        }
    }

    private fun serveSse(exchange: HttpExchange) {
        val client = SseClient(exchange)
        sseClients.add(client)
        client.send("hello", jsonObject("mode" to if (demo) "demo" else "live", "version" to BridgeVersion.VERSION))
        // The exchange stays open; do not close it in the handler's finally.
    }

    private fun broadcastSse(event: String, data: JsonValue) {
        for (client in sseClients) client.send(event, data)
    }

    // ---------------------------------------------------------------- poller

    private var lastSsid: String? = null
    private var lastRssi: Int? = null

    private fun pollLoop() {
        while (running) {
            try {
                Thread.sleep(pollIntervalMs)
                if (!running) break
                val status = bridge.status()
                if (status is BridgeResult.Success) {
                    val info = status.value
                    val ssid = info?.ssid
                    if (ssid != lastSsid) {
                        lastSsid = ssid
                        bridge.bus.publish("wifi.event", "poller",
                            WifiEvent.ConnectionChanged(System.currentTimeMillis(), "poller", info?.connected == true, ssid, info?.bssid).toJson())
                    }
                    val rssi = info?.signal?.rssiDbm
                    if (rssi != null && rssi != lastRssi) {
                        lastRssi = rssi
                        bridge.bus.publish("wifi.event", "poller",
                            WifiEvent.SignalChanged(System.currentTimeMillis(), "poller", info.signal!!).toJson())
                    }
                }
            } catch (e: InterruptedException) {
                break
            } catch (e: Exception) {
                // keep polling
            }
        }
    }

    // --------------------------------------------------------------- helpers

    private fun serveAsset(exchange: HttpExchange, resource: String, contentType: String) {
        val bytes = javaClass.classLoader.getResourceAsStream(resource)?.use { it.readBytes() }
        if (bytes == null) {
            respondJson(exchange, 500, jsonObject("ok" to false, "error" to "INTERNAL", "message" to "missing asset $resource"))
            return
        }
        exchange.responseHeaders.set("Content-Type", contentType)
        exchange.sendResponseHeaders(200, bytes.size.toLong())
        exchange.responseBody.use { it.write(bytes) }
    }

    private fun readJsonBody(exchange: HttpExchange): JsonValue.Obj {
        val text = exchange.requestBody.use { it.readBytes() }.toString(Charsets.UTF_8)
        if (text.isBlank()) return JsonValue.Obj(emptyMap())
        return Json.parseObject(text)
    }

    private fun queryParam(exchange: HttpExchange, name: String): String? {
        val query = exchange.requestURI.query ?: return null
        for (pair in query.split('&')) {
            val idx = pair.indexOf('=')
            if (idx > 0 && pair.substring(0, idx) == name) {
                return java.net.URLDecoder.decode(pair.substring(idx + 1), "UTF-8")
            }
        }
        return null
    }

    private fun <T> respondResult(exchange: HttpExchange, result: BridgeResult<T>, toJson: (T) -> JsonValue) {
        val status = when {
            result.isSuccess -> 200
            result is BridgeResult.Failure && result.error == BridgeErrorCode.INVALID_REQUEST -> 400
            result is BridgeResult.Failure && result.error == BridgeErrorCode.NOT_FOUND -> 404
            result is BridgeResult.Failure && result.error == BridgeErrorCode.UNSUPPORTED -> 501
            else -> 502
        }
        respondJson(exchange, status, result.toJson(toJson))
    }

    private fun respondJson(exchange: HttpExchange, status: Int, body: JsonValue.Obj) {
        val bytes = Json.write(body).toByteArray(Charsets.UTF_8)
        exchange.responseHeaders.set("Content-Type", "application/json; charset=utf-8")
        exchange.responseHeaders.set("Cache-Control", "no-store")
        exchange.sendResponseHeaders(status, bytes.size.toLong())
        exchange.responseBody.use { it.write(bytes) }
    }

    companion object {
        fun isLoopback(host: String): Boolean =
            host == "127.0.0.1" || host == "localhost" || host == "::1"

        fun generateToken(): String {
            val bytes = ByteArray(24)
            SecureRandom().nextBytes(bytes)
            return bytes.joinToString("") { (it.toInt() and 0xFF).toString(16).padStart(2, '0') }
        }
    }
}
