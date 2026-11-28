package bridger.wifi.tests

import bridger.wifi.core.*
import bridger.wifi.testkit.Assert.assertContains
import bridger.wifi.testkit.Assert.assertEquals
import bridger.wifi.testkit.Assert.assertFalse
import bridger.wifi.testkit.Assert.assertNotNull
import bridger.wifi.testkit.Assert.assertNull
import bridger.wifi.testkit.Assert.assertThrows
import bridger.wifi.testkit.Assert.assertTrue
import bridger.wifi.testkit.suite

val coreJsonSuite = suite("core: JSON codec") {

    test("parses primitives") {
        assertEquals(JsonValue.Str("hi"), Json.parse("\"hi\""))
        assertEquals(JsonValue.Num(42.0), Json.parse("42"))
        assertEquals(JsonValue.Num(-3.5), Json.parse("-3.5"))
        assertEquals(JsonValue.Bool(true), Json.parse("true"))
        assertEquals(JsonValue.Null, Json.parse("null"))
    }

    test("parses nested objects and arrays") {
        val v = Json.parseObject("""{"a":[1,2,{"b":"c"}],"d":{"e":false},"n":null}""")
        assertEquals(3, v.arr("a")!!.size)
        assertEquals("c", v.arr("a")!!.obj(2)!!.string("b"))
        assertEquals(false, v.obj("d")!!.bool("e"))
        assertNull(v["n"] as? JsonValue.Str)
        assertTrue(v["n"] is JsonValue.Null)
    }

    test("handles escapes and unicode") {
        val v = Json.parseObject("""{"s":"line\nbreak\t\"quoted\" \\ \u00e9"}""")
        assertEquals("line\nbreak\t\"quoted\" \\ é", v.string("s"))
    }

    test("round-trips through writer") {
        val src = """{"ssid":"Caf\u00e9 \"Guest\"","rssi":-67,"open":true,"list":[1,2,3],"nil":null}"""
        val parsed = Json.parse(src)
        val written = Json.write(parsed)
        assertEquals(parsed, Json.parse(written))
    }

    test("writer escapes control characters") {
        val s = Json.write(jsonObject("k" to "a\u0001b\nc"))
        assertContains(s, "\\u0001")
        assertContains(s, "\\n")
    }

    test("rejects malformed input") {
        assertThrows<JsonParseException> { Json.parse("{") }
        assertThrows<JsonParseException> { Json.parse("{\"a\":}") }
        assertThrows<JsonParseException> { Json.parse("[1,]") }
        assertThrows<JsonParseException> { Json.parse("tru") }
        assertThrows<JsonParseException> { Json.parse("{} extra") }
    }

    test("builders produce equivalent trees") {
        val built = jsonObject("name" to "wlan0", "up" to true, "idx" to 3, "tags" to listOf("a", "b"))
        val parsed = Json.parseObject("""{"name":"wlan0","up":true,"idx":3,"tags":["a","b"]}""")
        assertEquals(parsed, built)
    }
}

val coreSignalSuite = suite("core: signal math & identifiers") {

    test("rssi to percent mapping") {
        assertEquals(0, SignalMath.rssiToPercent(-100))
        assertEquals(100, SignalMath.rssiToPercent(-50))
        assertEquals(50, SignalMath.rssiToPercent(-75))
        assertEquals(0, SignalMath.rssiToPercent(-120))
        assertEquals(100, SignalMath.rssiToPercent(-30))
    }

    test("frequency to channel mapping") {
        assertEquals(1, SignalMath.frequencyToChannel(2412))
        assertEquals(6, SignalMath.frequencyToChannel(2437))
        assertEquals(14, SignalMath.frequencyToChannel(2484))
        assertEquals(36, SignalMath.frequencyToChannel(5180))
        assertEquals(149, SignalMath.frequencyToChannel(5745))
        assertEquals(1, SignalMath.frequencyToChannel(5955))
        assertNull(SignalMath.frequencyToChannel(900))
    }

    test("bars") {
        assertEquals(5, SignalMath.rssiToBars(-50))
        assertEquals(3, SignalMath.rssiToBars(-70))
        assertEquals(1, SignalMath.rssiToBars(-95))
        assertEquals(0, SignalMath.rssiToBars(null))
    }

    test("mac normalisation") {
        assertEquals("AA:BB:CC:DD:EE:FF", Identifiers.normalizeMac("aa-bb-cc-dd-ee-ff"))
        assertEquals("AA:BB:CC:DD:EE:FF", Identifiers.normalizeMac("AA:BB:CC:DD:EE:FF"))
        assertNull(Identifiers.normalizeMac("not-a-mac"))
        assertNull(Identifiers.normalizeMac(null))
    }

    test("ssid unescaping") {
        assertEquals("a:b", Identifiers.unescapeSsid("a\\:b"))
        assertEquals("a\\b", Identifiers.unescapeSsid("a\\\\b"))
        assertEquals("a\u0000b", Identifiers.unescapeSsid("a\\x00b"))
        assertEquals("plain", Identifiers.unescapeSsid("plain"))
    }

    test("ssid unquoting") {
        assertEquals("Home", Identifiers.unquote("\"Home\""))
        assertNull(Identifiers.unquote("\"<unknown ssid>\""))
        assertEquals("Home", Identifiers.unquote("Home"))
    }

    test("effective percent falls back to rssi") {
        assertEquals(60, SignalQuality(rssiDbm = -70).effectivePercent)
        assertEquals(80, SignalQuality(qualityPercent = 80, rssiDbm = -90).effectivePercent)
        assertNull(SignalQuality().effectivePercent)
    }
}

val coreSecuritySuite = suite("core: security classification") {

    test("capability strings (iw / wpa_cli / Android)") {
        assertEquals(SecurityType.OPEN, SecurityClassifier.fromCapabilities("[ESS]"))
        assertEquals(SecurityType.WPA2_PSK, SecurityClassifier.fromCapabilities("[WPA2-PSK-CCMP][ESS]"))
        assertEquals(SecurityType.WPA2_PSK, SecurityClassifier.fromCapabilities("[RSN-PSK-CCMP][ESS]"))
        assertEquals(SecurityType.WPA_PSK, SecurityClassifier.fromCapabilities("[WPA-PSK-TKIP][ESS]"))
        assertEquals(SecurityType.WPA3_SAE, SecurityClassifier.fromCapabilities("[RSN-SAE-CCMP][ESS]"))
        assertEquals(SecurityType.WPA3_SAE, SecurityClassifier.fromCapabilities("[WPA3-SAE-CCMP][ESS]"))
        assertEquals(SecurityType.WPA2_EAP, SecurityClassifier.fromCapabilities("[WPA2-EAP-CCMP][ESS]"))
        assertEquals(SecurityType.OWE, SecurityClassifier.fromCapabilities("[OWE][ESS]"))
        assertEquals(SecurityType.WEP, SecurityClassifier.fromCapabilities("[WEP][ESS]"))
    }

    test("nmcli security column") {
        assertEquals(SecurityType.OPEN, SecurityClassifier.fromNmcli("--"))
        assertEquals(SecurityType.OPEN, SecurityClassifier.fromNmcli(""))
        assertEquals(SecurityType.WPA2_PSK, SecurityClassifier.fromNmcli("WPA2"))
        assertEquals(SecurityType.WPA2_PSK, SecurityClassifier.fromNmcli("WPA1 WPA2"))
        assertEquals(SecurityType.WPA2_EAP, SecurityClassifier.fromNmcli("802.1X"))
        assertEquals(SecurityType.WPA3_SAE, SecurityClassifier.fromNmcli("WPA3"))
        assertEquals(SecurityType.OWE, SecurityClassifier.fromNmcli("OWE"))
        assertEquals(SecurityType.WEP, SecurityClassifier.fromNmcli("WEP"))
    }

    test("netsh authentication column") {
        assertEquals(SecurityType.OPEN, SecurityClassifier.fromNetsh("Open"))
        assertEquals(SecurityType.WPA2_PSK, SecurityClassifier.fromNetsh("WPA2-Personal"))
        assertEquals(SecurityType.WPA3_SAE, SecurityClassifier.fromNetsh("WPA3-Personal"))
        assertEquals(SecurityType.WPA2_EAP, SecurityClassifier.fromNetsh("WPA2-Enterprise"))
        assertEquals(SecurityType.WEP, SecurityClassifier.fromNetsh("WEP"))
    }

    test("airport security column") {
        assertEquals(SecurityType.OPEN, SecurityClassifier.fromAirport("NONE"))
        assertEquals(SecurityType.WPA2_PSK, SecurityClassifier.fromAirport("WPA2(PSK/AES/AES)"))
        assertEquals(SecurityType.WPA_PSK, SecurityClassifier.fromAirport("WPA(PSK/TKIP/TKIP)"))
        assertEquals(SecurityType.WPA2_EAP, SecurityClassifier.fromAirport("WPA2(EAP/AES/AES)"))
    }

    test("labels") {
        assertEquals("WPA2", SecurityClassifier.label(SecurityType.WPA2_PSK))
        assertEquals("Open", SecurityClassifier.label(SecurityType.OPEN))
    }
}

val coreModelSuite = suite("core: models & results") {

    test("network band and channel derived from frequency") {
        val n = WifiNetwork("Home", frequencyMhz = 2437)
        assertEquals("2.4 GHz", n.band)
        assertEquals(6, n.channel)
        assertEquals("5 GHz", WifiNetwork("X", frequencyMhz = 5180).band)
        assertEquals("6 GHz", WifiNetwork("X", frequencyMhz = 5955).band)
    }

    test("merge key prefers bssid") {
        assertEquals("aa:bb:cc:dd:ee:ff", WifiNetwork("Home", bssid = "AA:BB:CC:DD:EE:FF").mergeKey)
        assertEquals("home", WifiNetwork("Home").mergeKey)
    }

    test("connection request validation") {
        assertThrows<IllegalArgumentException> { ConnectionRequest(ssid = "") }
        assertThrows<IllegalArgumentException> { ConnectionRequest(ssid = "X", passphrase = "short") }
        ConnectionRequest(ssid = "X", passphrase = "longenough")
        ConnectionRequest(ssid = "X")
    }

    test("result helpers") {
        val ok: BridgeResult<Int> = 5.asSuccess()
        assertTrue(ok.isSuccess)
        assertEquals(5, (ok as BridgeResult.Success).value)
        val err = bridgeFailure(BridgeErrorCode.TIMEOUT, "too slow")
        assertFalse(err.isSuccess)
        assertTrue(BridgeErrorCode.TIMEOUT.retryable)
        assertFalse(BridgeErrorCode.UNSUPPORTED.retryable)
    }

    test("base adapter reports unsupported honestly") {
        val adapter = object : BaseWifiToolAdapter() {
            override val descriptor = ToolDescriptor(
                id = "dummy", displayName = "Dummy", family = "test",
                platforms = setOf(Platform.LINUX), capabilities = emptySet()
            )
            override fun probe() = ToolAvailability(descriptor, available = false, reason = "test")
        }
        val r = adapter.scan()
        assertTrue(r is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.UNSUPPORTED, (r as BridgeResult.Failure).error)
        assertNotNull(adapter.descriptor.id)
    }
}
