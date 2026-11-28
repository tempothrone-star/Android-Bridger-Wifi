package bridger.wifi.tests

import bridger.wifi.core.*
import bridger.wifi.exec.ExecResult
import bridger.wifi.exec.ProcessRunner
import bridger.wifi.testkit.Assert.assertContains
import bridger.wifi.testkit.Assert.assertEquals
import bridger.wifi.testkit.Assert.assertFalse
import bridger.wifi.testkit.Assert.assertNotNull
import bridger.wifi.testkit.Assert.assertTrue
import bridger.wifi.testkit.fixture
import bridger.wifi.testkit.suite
import bridger.wifi.tools.desktop.MacosAdapter
import bridger.wifi.tools.desktop.MacosParser
import bridger.wifi.tools.desktop.NetshAdapter
import bridger.wifi.tools.desktop.NetshParser

val netshSuite = suite("desktop: netsh parser (Windows)") {

    test("interface details") {
        val conns = NetshParser.parseInterfaces(fixture("netsh-interfaces.txt"))
        assertEquals(1, conns.size)
        val c = conns[0]
        assertEquals("Wi-Fi", c.interfaceName)
        assertTrue(c.connected)
        assertEquals("HomeNetwork", c.ssid)
        assertEquals("A0:B1:C2:D3:E4:F5", c.bssid)
        assertEquals(SecurityType.WPA2_PSK, c.security)
        assertEquals(2437, c.frequencyMhz)
        assertEquals(82, c.signal?.qualityPercent)
        assertEquals(270, c.signal?.linkSpeedMbps)
    }

    test("networks with multiple BSSIDs per SSID") {
        val networks = NetshParser.parseNetworks(fixture("netsh-networks.txt"))
        assertEquals(4, networks.size) // HomeNetwork has 2 BSSIDs
        assertEquals("HomeNetwork", networks[0].ssid)
        assertEquals("A0:B1:C2:D3:E4:F5", networks[0].bssid)
        assertEquals(82, networks[0].signal?.qualityPercent)
        assertEquals(6, networks[0].channel)
        assertEquals("A0:B1:C2:D3:E4:F6", networks[1].bssid)
        assertEquals(36, networks[1].channel)
        assertEquals("5 GHz", networks[1].band)
        assertEquals(SecurityType.WPA_PSK, networks[2].security)
        assertEquals(SecurityType.OPEN, networks[3].security)
    }

    test("profiles") {
        val profiles = NetshParser.parseProfiles(fixture("netsh-profiles.txt"))
        assertEquals(3, profiles.size)
        assertEquals("HomeNetwork", profiles[0].ssid)
        assertEquals("Office-5G", profiles[2].ssid)
    }

    test("radio state from interface table") {
        assertEquals(RadioState.ENABLED, NetshParser.parseRadioState(fixture("netsh-interface-show.txt")))
        val disabled = fixture("netsh-interface-show.txt").replace("Enabled        Connected      Dedicated        Wi-Fi", "Disabled       Disconnected   Dedicated        Wi-Fi")
        assertEquals(RadioState.DISABLED, NetshParser.parseRadioState(disabled))
    }

    test("profile XML escapes credentials and picks auth") {
        val xml = NetshParser.profileXml("Net<>&\"'", "pass&<word", SecurityType.WPA2_PSK)
        assertContains(xml, "<authentication>WPA2PSK</authentication>")
        assertContains(xml, "<encryption>AES</encryption>")
        assertContains(xml, "Net&lt;&gt;&amp;&quot;&apos;")
        assertContains(xml, "pass&amp;&lt;word")
        assertFalse(xml.contains("pass&<word"))
        val wpa3 = NetshParser.profileXml("X", "password123", SecurityType.WPA3_SAE)
        assertContains(wpa3, "<authentication>WPA3SAE</authentication>")
    }

    test("adapter probes unavailable off-Windows") {
        val adapter = NetshAdapter(ProcessRunner())
        val availability = adapter.probe()
        // This sandbox is Linux — the adapter must say so honestly.
        assertFalse(availability.available)
        assertNotNull(availability.reason)
    }
}

val macosSuite = suite("desktop: macOS parser") {

    test("hardware ports filtered to WiFi") {
        val ifaces = MacosParser.parseHardwarePorts(fixture("macos-hardware-ports.txt"))
        assertEquals(1, ifaces.size)
        assertEquals("en0", ifaces[0].name)
        assertEquals("A0:B1:C2:D3:E4:F5", ifaces[0].mac)
    }

    test("airport network association") {
        val conn = MacosParser.parseAirportNetwork("Current Wi-Fi Network: HomeNetwork\n", "en0")
        assertNotNull(conn)
        assertTrue(conn!!.connected)
        assertEquals("HomeNetwork", conn.ssid)
        val none = MacosParser.parseAirportNetwork("You are not associated with an AirPort network.\n", "en0")
        assertNotNull(none)
        assertFalse(none!!.connected)
    }

    test("airport power") {
        assertEquals(RadioState.ENABLED, MacosParser.parseAirportPower("Wi-Fi Power (en0): On\n"))
        assertEquals(RadioState.DISABLED, MacosParser.parseAirportPower("Wi-Fi Power (en0): Off\n"))
    }

    test("airport scan columns") {
        val networks = MacosParser.parseAirportScan(fixture("macos-airport-scan.txt"))
        assertEquals(5, networks.size)
        assertEquals("HomeNetwork", networks[0].ssid)
        assertEquals("A0:B1:C2:D3:E4:F5", networks[0].bssid)
        assertEquals(-54, networks[0].signal?.rssiDbm)
        assertEquals(6, networks[0].channel)
        assertEquals(SecurityType.WPA2_PSK, networks[0].security)
        assertEquals("CoffeeShop Guest", networks[1].ssid)
        assertEquals(SecurityType.WPA_PSK, networks[1].security)
        assertEquals(SecurityType.OPEN, networks[2].security)
        assertEquals(SecurityType.WPA2_EAP, networks[4].security)
    }

    test("preferred networks") {
        val saved = MacosParser.parsePreferredNetworks(fixture("macos-preferred.txt"))
        assertEquals(3, saved.size)
        assertEquals("HomeNetwork", saved[0].ssid)
    }

    test("adapter probes unavailable off-macOS") {
        val adapter = MacosAdapter(ProcessRunner())
        val availability = adapter.probe()
        assertFalse(availability.available)
        assertNotNull(availability.reason)
    }

    test("scan reports honest limitation without airport") {
        val fake = object : ProcessRunner() {
            override fun which(executable: String) = "/usr/sbin/$executable"
            override fun exists(executable: String) = false
            override fun run(command: List<String>, timeoutMs: Long, stdin: String?): ExecResult =
                ExecResult(command, 0, "", "", 1, false)
        }
        val adapter = MacosAdapter(fake)
        val result = adapter.scan()
        assertTrue(result is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.UNSUPPORTED, (result as BridgeResult.Failure).error)
    }
}
