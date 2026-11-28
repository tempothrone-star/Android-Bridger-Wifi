package bridger.wifi.tests

import bridger.wifi.core.*
import bridger.wifi.testkit.Assert.assertEquals
import bridger.wifi.testkit.Assert.assertFalse
import bridger.wifi.testkit.Assert.assertNotNull
import bridger.wifi.testkit.Assert.assertTrue
import bridger.wifi.testkit.suite
import bridger.wifi.transport.LinkClient
import bridger.wifi.transport.LinkKey
import bridger.wifi.transport.LinkServer
import bridger.wifi.universal.*
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

private fun fakeAdapter(
    id: String,
    priority: Int,
    capabilities: Set<Capability>,
    available: Boolean = true,
    scan: () -> BridgeResult<ScanOutcome> = { bridgeFailure(BridgeErrorCode.UNSUPPORTED, "no scan") },
    connect: (ConnectionRequest) -> BridgeResult<ConnectionInfo> = { bridgeFailure(BridgeErrorCode.UNSUPPORTED, "no connect") },
    interfaces: () -> BridgeResult<List<WifiInterface>> = { bridgeFailure(BridgeErrorCode.UNSUPPORTED, "no interfaces") }
): WifiToolAdapter = object : BaseWifiToolAdapter() {
    override val descriptor = ToolDescriptor(
        id = id, displayName = id, family = "fake",
        platforms = setOf(Platform.LINUX), capabilities = capabilities, priority = priority
    )
    override fun probe() = ToolAvailability(descriptor, available, reason = if (available) null else "fake unavailable")
    override fun scan(request: ScanRequest) = scan()
    override fun connect(request: ConnectionRequest) = connect(request)
    override fun interfaces() = interfaces()
}

private fun net(ssid: String, bssid: String?, rssi: Int, tool: String) = WifiNetwork(
    ssid = ssid, bssid = bssid, security = SecurityType.WPA2_PSK,
    frequencyMhz = 2437, signal = SignalQuality(rssiDbm = rssi), sourceTool = tool
)

val platformSuite = suite("universal: platform detection") {
    test("detects the host platform") {
        val p = PlatformDetector.current()
        // The CI sandbox is Linux; on other hosts the detector must still return a valid value.
        assertTrue(p in Platform.entries)
        assertNotNull(PlatformDetector.description())
    }
}

val simulatorSuite = suite("universal: simulated backend") {

    test("scan returns sorted plausible networks") {
        val sim = SimulatedWifiAdapter(latencyMs = 0)
        val result = sim.scan()
        assertTrue(result.isSuccess)
        val networks = (result as BridgeResult.Success).value.networks
        assertEquals(9, networks.size)
        val strengths = networks.map { it.signal?.effectivePercent ?: 0 }
        assertEquals(strengths.sortedDescending(), strengths)
        assertTrue(networks.any { it.ssid == "HomeNetwork" && it.inUse })
        assertTrue(networks.any { it.security == SecurityType.WPA3_SAE })
        assertTrue(networks.any { it.security == SecurityType.OWE })
    }

    test("connect requires passphrase for secured networks") {
        val sim = SimulatedWifiAdapter(latencyMs = 0)
        val missing = sim.connect(ConnectionRequest("HomeNetwork"))
        assertTrue(missing is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.INVALID_REQUEST, (missing as BridgeResult.Failure).error)
        val ok = sim.connect(ConnectionRequest("HomeNetwork", passphrase = "password123"))
        assertTrue(ok.isSuccess)
        assertEquals("HomeNetwork", (ok as BridgeResult.Success).value.ssid)
    }

    test("open networks connect without passphrase") {
        val sim = SimulatedWifiAdapter(latencyMs = 0)
        val ok = sim.connect(ConnectionRequest("FreeWiFi"))
        assertTrue(ok.isSuccess)
    }

    test("unknown network is NOT_FOUND") {
        val sim = SimulatedWifiAdapter(latencyMs = 0)
        val result = sim.connect(ConnectionRequest("DoesNotExist", passphrase = "password123"))
        assertTrue(result is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.NOT_FOUND, (result as BridgeResult.Failure).error)
    }

    test("disconnect, radio toggle and forget") {
        val sim = SimulatedWifiAdapter(latencyMs = 0)
        assertTrue(sim.disconnect().isSuccess)
        val status = sim.connection() as BridgeResult.Success
        assertFalse(status.value!!.connected)
        assertTrue(sim.setRadio(false).isSuccess)
        assertEquals(RadioState.DISABLED, (sim.radioState() as BridgeResult.Success).value)
        assertTrue(sim.scan() is BridgeResult.Failure) // radio off
        assertTrue(sim.setRadio(true).isSuccess)
        assertTrue(sim.forgetNetwork("CoffeeShop Guest").isSuccess)
        assertTrue(sim.forgetNetwork("CoffeeShop Guest") is BridgeResult.Failure)
        val saved = (sim.savedNetworks() as BridgeResult.Success).value
        assertFalse(saved.any { it.ssid == "CoffeeShop Guest" })
    }

    test("events are emitted on state changes") {
        val sim = SimulatedWifiAdapter(latencyMs = 0)
        val events = CopyOnWriteArrayList<WifiEvent>()
        sim.addEventListener { events.add(it) }
        sim.connect(ConnectionRequest("FreeWiFi"))
        sim.disconnect()
        sim.setRadio(false)
        assertTrue(events.any { it is WifiEvent.ConnectionChanged && it.connected })
        assertTrue(events.any { it is WifiEvent.ConnectionChanged && !it.connected })
        assertTrue(events.any { it is WifiEvent.RadioChanged })
    }
}

val dispatcherSuite = suite("universal: routing, fallback & merging") {

    test("routes to highest-priority available tool") {
        val low = fakeAdapter("low", 10, setOf(Capability.SCAN),
            scan = { ScanOutcome(listOf(net("LowNet", null, -80, "low")), listOf("low")).asSuccess() })
        val high = fakeAdapter("high", 90, setOf(Capability.SCAN),
            scan = { ScanOutcome(listOf(net("HighNet", null, -50, "high")), listOf("high")).asSuccess() })
        val bridge = UniversalWifiBridge(listOf(low, high))
        val result = bridge.scan() as BridgeResult.Success
        assertEquals("HighNet", result.value.networks[0].ssid)
        bridge.close()
    }

    test("unavailable tools are skipped") {
        val down = fakeAdapter("down", 100, setOf(Capability.SCAN), available = false,
            scan = { ScanOutcome(listOf(net("Ghost", null, -40, "down")), listOf("down")).asSuccess() })
        val up = fakeAdapter("up", 50, setOf(Capability.SCAN),
            scan = { ScanOutcome(listOf(net("Real", null, -60, "up")), listOf("up")).asSuccess() })
        val bridge = UniversalWifiBridge(listOf(down, up))
        val result = bridge.scan() as BridgeResult.Success
        assertEquals("Real", result.value.networks[0].ssid)
        bridge.close()
    }

    test("fallback chain on failure") {
        val failing = fakeAdapter("failing", 90, setOf(Capability.SCAN),
            scan = { bridgeFailure(BridgeErrorCode.IO_ERROR, "radio busy") })
        val working = fakeAdapter("working", 50, setOf(Capability.SCAN),
            scan = { ScanOutcome(listOf(net("FallbackNet", null, -60, "working")), listOf("working")).asSuccess() })
        val bridge = UniversalWifiBridge(listOf(failing, working))
        val result = bridge.scan() as BridgeResult.Success
        assertEquals("FallbackNet", result.value.networks[0].ssid)
        bridge.close()
    }

    test("all-fail produces aggregated failure") {
        val a = fakeAdapter("a", 90, setOf(Capability.SCAN), scan = { bridgeFailure(BridgeErrorCode.IO_ERROR, "a failed") })
        val b = fakeAdapter("b", 50, setOf(Capability.SCAN), scan = { bridgeFailure(BridgeErrorCode.TIMEOUT, "b timed out") })
        val bridge = UniversalWifiBridge(listOf(a, b))
        val result = bridge.scan()
        assertTrue(result is BridgeResult.Failure)
        val detail = (result as BridgeResult.Failure).detail ?: ""
        assertTrue("a failed" in detail && "b timed out" in detail)
        bridge.close()
    }

    test("no tool for capability is TOOL_MISSING") {
        val bridge = UniversalWifiBridge(listOf(fakeAdapter("x", 10, emptySet())))
        val result = bridge.scan()
        assertTrue(result is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.TOOL_MISSING, (result as BridgeResult.Failure).error)
        bridge.close()
    }

    test("preferred tools override priority") {
        val a = fakeAdapter("a", 100, setOf(Capability.SCAN),
            scan = { ScanOutcome(listOf(net("FromA", null, -50, "a")), listOf("a")).asSuccess() })
        val b = fakeAdapter("b", 10, setOf(Capability.SCAN),
            scan = { ScanOutcome(listOf(net("FromB", null, -50, "b")), listOf("b")).asSuccess() })
        val bridge = UniversalWifiBridge(listOf(a, b), BridgeConfig(preferredTools = listOf("b")))
        val result = bridge.scan() as BridgeResult.Success
        assertEquals("FromB", result.value.networks[0].ssid)
        bridge.close()
    }

    test("merged scans dedupe by BSSID and keep strongest signal") {
        val a = fakeAdapter("a", 90, setOf(Capability.SCAN), scan = {
            ScanOutcome(listOf(
                net("Home", "AA:BB:CC:DD:EE:FF", -70, "a"),
                net("OnlyA", null, -60, "a")
            ), listOf("a")).asSuccess()
        })
        val b = fakeAdapter("b", 50, setOf(Capability.SCAN), scan = {
            ScanOutcome(listOf(
                net("Home", "AA:BB:CC:DD:EE:FF", -50, "b"),
                net("OnlyB", null, -80, "b")
            ), listOf("b")).asSuccess()
        })
        val bridge = UniversalWifiBridge(listOf(a, b), BridgeConfig(mergeScans = true))
        val result = bridge.scan() as BridgeResult.Success
        assertEquals(3, result.value.networks.size)
        val home = result.value.networks.first { it.ssid == "Home" }
        assertEquals(-50, home.signal?.rssiDbm) // stronger wins
        assertEquals(listOf("a", "b"), result.value.sourceTools)
        bridge.close()
    }

    test("interface inventories merge across tools") {
        val a = fakeAdapter("a", 90, setOf(Capability.INTERFACES), interfaces = {
            listOf(WifiInterface("wlan0", mac = "AA:BB:CC:DD:EE:FF", state = InterfaceState.UP, sourceTool = "a")).asSuccess()
        })
        val b = fakeAdapter("b", 50, setOf(Capability.INTERFACES), interfaces = {
            listOf(
                WifiInterface("wlan0", ipv4 = "192.168.1.42", sourceTool = "b"),
                WifiInterface("wlan1", state = InterfaceState.DOWN, sourceTool = "b")
            ).asSuccess()
        })
        val bridge = UniversalWifiBridge(listOf(a, b))
        val ifaces = (bridge.interfaces() as BridgeResult.Success).value
        assertEquals(2, ifaces.size)
        val wlan0 = ifaces.first { it.name == "wlan0" }
        assertEquals("AA:BB:CC:DD:EE:FF", wlan0.mac)
        assertEquals("192.168.1.42", wlan0.ipv4)
        assertEquals(InterfaceState.UP, wlan0.state)
        bridge.close()
    }

    test("events fan out to listeners and the bus") {
        val sim = SimulatedWifiAdapter(latencyMs = 0)
        val bridge = UniversalWifiBridge(listOf(sim))
        val events = CopyOnWriteArrayList<WifiEvent>()
        val busLatch = CountDownLatch(1)
        bridge.addEventListener { events.add(it) }
        bridge.bus.subscribe("wifi.event") { busLatch.countDown() }
        bridge.scan()
        bridge.connect(ConnectionRequest("FreeWiFi"))
        assertTrue(events.any { it is WifiEvent.ScanCompleted })
        assertTrue(events.any { it is WifiEvent.ConnectionChanged && it.connected })
        assertTrue(busLatch.await(3, TimeUnit.SECONDS))
        bridge.close()
    }

    test("async facade completes off-thread") {
        val sim = SimulatedWifiAdapter(latencyMs = 10)
        val bridge = UniversalWifiBridge(listOf(sim))
        val future = bridge.async().scan()
        val result = future.get(5, TimeUnit.SECONDS)
        assertTrue(result.isSuccess)
        bridge.close()
    }

    test("create() assembles platform tools plus simulator") {
        val bridge = UniversalWifiBridge.create(BridgeConfig(includeSimulator = true))
        val tools = bridge.refreshTools()
        assertTrue(tools.any { it.descriptor.id == "simulator" && it.available })
        if (PlatformDetector.current() == Platform.LINUX) {
            assertTrue(tools.any { it.descriptor.id == "nmcli" })
        }
        // Simulator guarantees a working scan even without WiFi hardware.
        assertTrue(bridge.scan().isSuccess)
        bridge.close()
    }
}

val moduleServiceSuite = suite("universal: secure-link module service (end-to-end)") {

    test("full RPC surface over the encrypted link") {
        val sim = SimulatedWifiAdapter(latencyMs = 0)
        val bridge = UniversalWifiBridge(listOf(sim))
        val service = WifiModuleService(bridge)
        val key = LinkKey.generate()
        val server = LinkServer(port = 0, key = key, service = service)
        val port = server.start()
        val client = LinkClient("127.0.0.1", port, key, clientId = "android-module")
        try {
            client.connect()

            val pong = client.request("ping").get(5, TimeUnit.SECONDS) as JsonValue.Obj
            assertEquals(true, pong.bool("pong"))

            val tools = client.request("tools").get(5, TimeUnit.SECONDS) as JsonValue.Arr
            assertTrue(tools.objects().any { it.string("id") == "simulator" })

            val scan = client.request("scan", jsonObject("rescan" to true)).get(5, TimeUnit.SECONDS) as JsonValue.Obj
            val networks = scan.arr("networks")!!
            assertEquals(9, networks.size)
            assertNotNull(networks.obj(0)?.string("ssid"))

            val connect = client.request("connect", jsonObject(
                "ssid" to "FreeWiFi"
            )).get(5, TimeUnit.SECONDS) as JsonValue.Obj
            assertEquals("FreeWiFi", connect.string("ssid"))
            assertEquals(true, connect.bool("connected"))

            val status = client.request("status").get(5, TimeUnit.SECONDS) as JsonValue.Obj
            assertEquals("FreeWiFi", status.string("ssid"))

            val radio = client.request("setRadio", jsonObject("enabled" to false)).get(5, TimeUnit.SECONDS) as JsonValue.Obj
            assertEquals("DISABLED", radio.string("state"))
            client.request("setRadio", jsonObject("enabled" to true)).get(5, TimeUnit.SECONDS)

            val saved = client.request("savedNetworks").get(5, TimeUnit.SECONDS) as JsonValue.Arr
            assertTrue(saved.size >= 3)

            val forgotten = client.request("forgetNetwork", jsonObject("ssid" to "Office-5G")).get(5, TimeUnit.SECONDS)
            assertEquals("forgotten", (forgotten as JsonValue.Str).value)
        } finally {
            client.close()
            server.stop()
            bridge.close()
        }
    }

    test("invalid requests surface INVALID_REQUEST") {
        val sim = SimulatedWifiAdapter(latencyMs = 0)
        val bridge = UniversalWifiBridge(listOf(sim))
        val service = WifiModuleService(bridge)
        val result = service.handle("connect", jsonObject("passphrase" to "x"))
        assertTrue(result is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.INVALID_REQUEST, (result as BridgeResult.Failure).error)
        val unknown = service.handle("nope", JsonValue.Obj(emptyMap()))
        assertTrue(unknown is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.UNSUPPORTED, (unknown as BridgeResult.Failure).error)
        bridge.close()
    }

    test("bridge events broadcast to link clients") {
        val sim = SimulatedWifiAdapter(latencyMs = 0)
        val bridge = UniversalWifiBridge(listOf(sim))
        val service = WifiModuleService(bridge)
        val key = LinkKey.generate()
        val server = LinkServer(port = 0, key = key, service = service)
        val port = server.start()
        // Forward bus events onto the link.
        bridge.bus.subscribe("wifi.event") { env -> server.broadcastEvent("wifi.event", env.payload) }
        val client = LinkClient("127.0.0.1", port, key)
        val latch = CountDownLatch(1)
        var payload: JsonValue? = null
        try {
            client.connect()
            client.addEventListener { topic, data -> if (topic == "wifi.event") { payload = data; latch.countDown() } }
            val deadline = System.currentTimeMillis() + 3000
            while (server.connectionCount == 0 && System.currentTimeMillis() < deadline) Thread.sleep(10)
            bridge.connect(ConnectionRequest("FreeWiFi"))
            assertTrue(latch.await(5, TimeUnit.SECONDS))
            assertEquals("connectionChanged", (payload as JsonValue.Obj).string("type"))
        } finally {
            client.close()
            server.stop()
            bridge.close()
        }
    }
}
