package bridger.wifi.tests

import bridger.wifi.core.Json
import bridger.wifi.core.JsonValue
import bridger.wifi.daemon.BridgeDaemon
import bridger.wifi.testkit.Assert.assertContains
import bridger.wifi.testkit.Assert.assertEquals
import bridger.wifi.testkit.Assert.assertNotNull
import bridger.wifi.testkit.Assert.assertThrows
import bridger.wifi.testkit.Assert.assertTrue
import bridger.wifi.testkit.suite
import bridger.wifi.universal.BridgeConfig
import bridger.wifi.universal.SimulatedWifiAdapter
import bridger.wifi.universal.UniversalWifiBridge
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration

private val http: HttpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()

private fun get(port: Int, path: String, token: String? = null): HttpResponse<String> {
    val builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:$port$path")).GET()
    if (token != null) builder.header("Authorization", "Bearer $token")
    return http.send(builder.build(), HttpResponse.BodyHandlers.ofString())
}

private fun post(port: Int, path: String, body: String, token: String? = null): HttpResponse<String> {
    val builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:$port$path"))
        .header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(body))
    if (token != null) builder.header("Authorization", "Bearer $token")
    return http.send(builder.build(), HttpResponse.BodyHandlers.ofString())
}

private fun daemonWithSim(demo: Boolean = true, host: String = "127.0.0.1", token: String? = null): Pair<BridgeDaemon, UniversalWifiBridge> {
    val bridge = UniversalWifiBridge(listOf(SimulatedWifiAdapter(latencyMs = 0)), BridgeConfig(includeSimulator = true))
    val daemon = BridgeDaemon(bridge, host = host, port = 0, demo = demo, token = token, pollIntervalMs = 0)
    daemon.start()
    return daemon to bridge
}

val daemonSuite = suite("daemon: HTTP + SSE integration") {

    test("health, dashboard and static assets") {
        val (daemon, bridge) = daemonWithSim()
        try {
            val port = daemon.actualPort
            val health = get(port, "/api/health")
            assertEquals(200, health.statusCode())
            val h = Json.parseObject(health.body())
            assertEquals(true, h.bool("ok"))
            assertEquals("demo", h.string("mode"))
            assertNotNull(h.string("version"))

            val index = get(port, "/")
            assertEquals(200, index.statusCode())
            assertContains(index.body(), "Android-Bridger-Wifi")
            assertContains(index.body(), "app.js")

            assertEquals(200, get(port, "/app.js").statusCode())
            assertEquals(200, get(port, "/style.css").statusCode())
            assertEquals(404, get(port, "/api/nope").statusCode())
        } finally {
            daemon.stop(); bridge.close()
        }
    }

    test("full REST surface over the simulator") {
        val (daemon, bridge) = daemonWithSim()
        try {
            val port = daemon.actualPort

            val tools = Json.parseObject(get(port, "/api/tools").body())
            assertEquals(true, tools.bool("ok"))
            assertTrue((tools["result"] as JsonValue.Arr).objects().any { it.string("id") == "simulator" })

            val scan = Json.parseObject(get(port, "/api/scan").body())
            assertEquals(true, scan.bool("ok"))
            assertEquals(9, scan.obj("result")!!.arr("networks")!!.size)

            val connect = Json.parseObject(post(port, "/api/connect", """{"ssid":"FreeWiFi"}""").body())
            assertEquals(true, connect.bool("ok"))
            assertEquals("FreeWiFi", connect.obj("result")!!.string("ssid"))

            val status = Json.parseObject(get(port, "/api/status").body())
            assertEquals("FreeWiFi", status.obj("result")!!.string("ssid"))

            val radioOff = Json.parseObject(post(port, "/api/radio", """{"enabled":false}""").body())
            assertEquals("DISABLED", radioOff.obj("result")!!.string("state"))
            val radioOn = Json.parseObject(post(port, "/api/radio", """{"enabled":true}""").body())
            assertEquals("ENABLED", radioOn.obj("result")!!.string("state"))

            val saved = Json.parseObject(get(port, "/api/saved").body())
            assertTrue((saved["result"] as JsonValue.Arr).size >= 3)

            val forget = Json.parseObject(post(port, "/api/forget", """{"ssid":"Office-5G"}""").body())
            assertEquals(true, forget.bool("ok"))

            val ifaces = Json.parseObject(get(port, "/api/interfaces").body())
            assertEquals("wlan0", (ifaces["result"] as JsonValue.Arr).obj(0)!!.string("name"))

            val badConnect = post(port, "/api/connect", """{"passphrase":"x"}""")
            assertEquals(400, badConnect.statusCode())
        } finally {
            daemon.stop(); bridge.close()
        }
    }

    test("SSE stream delivers hello and bridge events") {
        val (daemon, bridge) = daemonWithSim()
        try {
            val port = daemon.actualPort
            val url = URI.create("http://127.0.0.1:$port/api/events").toURL()
            val conn = url.openConnection() as java.net.HttpURLConnection
            conn.connectTimeout = 5000
            conn.readTimeout = 8000
            assertEquals(200, conn.responseCode)
            assertEquals("text/event-stream; charset=utf-8", conn.getHeaderField("Content-Type"))
            val reader = conn.inputStream.bufferedReader()
            var sawHello = false
            var sawEvent = false
            val deadline = System.currentTimeMillis() + 6000
            // Trigger an event shortly after connecting.
            Thread {
                Thread.sleep(300)
                bridge.connect(bridger.wifi.core.ConnectionRequest("FreeWiFi"))
            }.start()
            while (System.currentTimeMillis() < deadline && (!sawHello || !sawEvent)) {
                val line = reader.readLine() ?: break
                if (line.startsWith("event: hello")) sawHello = true
                if (line.startsWith("event: wifi.event")) sawEvent = true
            }
            conn.disconnect()
            assertTrue(sawHello, "SSE hello frame")
            assertTrue(sawEvent, "SSE wifi.event frame")
        } finally {
            daemon.stop(); bridge.close()
        }
    }

    test("live mode on loopback needs no token") {
        val (daemon, bridge) = daemonWithSim(demo = false)
        try {
            val health = Json.parseObject(get(daemon.actualPort, "/api/health").body())
            assertEquals("live", health.string("mode"))
            assertEquals(200, get(daemon.actualPort, "/api/tools").statusCode())
        } finally {
            daemon.stop(); bridge.close()
        }
    }

    test("live mode on non-loopback refuses to start without a token") {
        val bridge = UniversalWifiBridge(listOf(SimulatedWifiAdapter(latencyMs = 0)))
        try {
            assertThrows<IllegalArgumentException> {
                BridgeDaemon(bridge, host = "0.0.0.0", port = 0, demo = false, token = null)
            }
        } finally {
            bridge.close()
        }
    }

    test("token-protected daemon enforces bearer auth") {
        val (daemon, bridge) = daemonWithSim(demo = false, host = "0.0.0.0", token = "test-token-abc123")
        try {
            val port = daemon.actualPort
            assertEquals(401, get(port, "/api/tools").statusCode())
            assertEquals(401, get(port, "/api/tools", "wrong-token").statusCode())
            assertEquals(200, get(port, "/api/tools", "test-token-abc123").statusCode())
            // Query-token fallback for EventSource.
            assertEquals(200, get(port, "/api/health?token=test-token-abc123").statusCode())
            // Static dashboard remains reachable (it prompts for the token).
            assertEquals(200, get(port, "/").statusCode())
        } finally {
            daemon.stop(); bridge.close()
        }
    }

    test("aircrack suite endpoints are read-only probes") {
        val (daemon, bridge) = daemonWithSim()
        try {
            val port = daemon.actualPort
            val tools = get(port, "/api/aircrack/tools")
            assertEquals(200, tools.statusCode())
            val body = Json.parseObject(tools.body())
            assertEquals(true, body.bool("ok"))
            val arr = body.arr("result")!!
            assertEquals(22, arr.size)
            val first = arr[0] as JsonValue.Obj
            assertNotNull(first.string("auditClass"))
            assertNotNull(first.string("purpose"))
            // Monitor listing: 200 where airmon-ng exists, 502 (TOOL_MISSING) otherwise.
            val monitor = get(port, "/api/aircrack/monitor")
            assertTrue(monitor.statusCode() == 200 || monitor.statusCode() == 502)
            // No active audit operations are exposed over HTTP.
            assertEquals(404, post(port, "/api/aircrack/deauth", "{}").statusCode())
            assertEquals(404, post(port, "/api/aircrack/crack", "{}").statusCode())
        } finally {
            daemon.stop(); bridge.close()
        }
    }

    test("secure link can run alongside the daemon") {
        val bridge = UniversalWifiBridge(listOf(SimulatedWifiAdapter(latencyMs = 0)))
        val key = bridger.wifi.transport.LinkKey.generate()
        val daemon = BridgeDaemon(bridge, host = "127.0.0.1", port = 0, demo = true, linkPort = 0, linkKey = key, pollIntervalMs = 0)
        daemon.start()
        val client = bridger.wifi.transport.LinkClient("127.0.0.1", daemon.linkActualPort!!, key)
        try {
            client.connect()
            val pong = client.request("ping").get(5, java.util.concurrent.TimeUnit.SECONDS) as JsonValue.Obj
            assertEquals(true, pong.bool("pong"))
            val link = Json.parseObject(get(daemon.actualPort, "/api/link").body())
            assertEquals(true, link.obj("result")!!.bool("enabled"))
        } finally {
            client.close(); daemon.stop(); bridge.close()
        }
    }
}
