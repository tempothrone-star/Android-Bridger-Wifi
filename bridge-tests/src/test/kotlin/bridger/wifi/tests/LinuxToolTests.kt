package bridger.wifi.tests

import bridger.wifi.core.*
import bridger.wifi.exec.*
import bridger.wifi.testkit.Assert.assertEquals
import bridger.wifi.testkit.Assert.assertFalse
import bridger.wifi.testkit.Assert.assertNotNull
import bridger.wifi.testkit.Assert.assertNull
import bridger.wifi.testkit.Assert.assertTrue
import bridger.wifi.testkit.fixture
import bridger.wifi.testkit.suite
import bridger.wifi.tools.linux.*

val nmcliSuite = suite("linux: nmcli parser") {

    test("wifi list with escaped BSSIDs and security variants") {
        val networks = NmcliParser.parseWifiList(fixture("nmcli-wifi-list.txt"))
        assertEquals(7, networks.size)
        val home = networks[0]
        assertEquals("HomeNetwork", home.ssid)
        assertEquals("A0:B1:C2:D3:E4:F5", home.bssid)
        assertTrue(home.inUse)
        assertEquals(SecurityType.WPA2_PSK, home.security)
        assertEquals(2437, home.frequencyMhz)
        assertEquals(6, home.channel)
        assertEquals(78, home.signal?.qualityPercent)
        assertEquals(270, home.signal?.linkSpeedMbps)
        assertEquals(SecurityType.WPA2_PSK, networks[1].security) // WPA1 WPA2
        assertEquals(SecurityType.OPEN, networks[2].security)
        assertEquals(SecurityType.WPA3_SAE, networks[3].security)
        assertEquals(SecurityType.WPA2_EAP, networks[4].security)
        assertEquals(SecurityType.WEP, networks[5].security)
        assertEquals("Hidden:Net", networks[6].ssid) // escaped colon in SSID
        assertEquals("5 GHz", networks[3].band)
    }

    test("device status filters wifi devices") {
        val ifaces = NmcliParser.parseDeviceStatus(fixture("nmcli-device-status.txt"))
        assertEquals(1, ifaces.size)
        assertEquals("wlan0", ifaces[0].name)
        assertEquals(InterfaceState.UP, ifaces[0].state)
    }

    test("ip info extracts address and gateway") {
        val (addr, gw) = NmcliParser.parseIpInfo(fixture("nmcli-ip-info.txt"))
        assertEquals("192.168.1.42", addr)
        assertEquals("192.168.1.1", gw)
    }

    test("radio state") {
        assertEquals(RadioState.ENABLED, NmcliParser.parseRadioState("enabled\n"))
        assertEquals(RadioState.DISABLED, NmcliParser.parseRadioState("disabled\n"))
        assertEquals(RadioState.UNKNOWN, NmcliParser.parseRadioState("???"))
    }

    test("saved connections filter wireless profiles") {
        val saved = NmcliParser.parseConnections(fixture("nmcli-connections.txt"))
        assertEquals(3, saved.size)
        assertEquals("HomeNetwork", saved[0].ssid)
        assertTrue(saved.all { it.sourceTool == "nmcli" })
    }
}

val iwSuite = suite("linux: iw parser") {

    test("dev inventory with interface types") {
        val ifaces = IwParser.parseDev(fixture("iw-dev.txt"))
        assertEquals(2, ifaces.size)
        assertEquals("wlan0", ifaces[0].name)
        assertEquals("A0:B1:C2:D3:E4:F5", ifaces[0].mac)
        assertEquals(InterfaceType.STATION, ifaces[0].type)
        assertEquals(InterfaceType.MONITOR, ifaces[1].type)
    }

    test("link details") {
        val conn = IwParser.parseLink(fixture("iw-link.txt"), "wlan0")
        assertNotNull(conn)
        assertTrue(conn!!.connected)
        assertEquals("HomeNetwork", conn.ssid)
        assertEquals("A0:B1:C2:D3:E4:F5", conn.bssid)
        assertEquals(2437, conn.frequencyMhz)
        assertEquals(-54, conn.signal?.rssiDbm)
        assertEquals(144.4, conn.signal?.rxBitrateMbps)
        assertEquals(144.4, conn.signal?.txBitrateMbps)
    }

    test("not connected") {
        assertNull(IwParser.parseLink("Not connected.\n", "wlan0"))
    }

    test("scan with RSN/WPA/SAE/EAP/open/WEP classification") {
        val networks = IwParser.parseScan(fixture("iw-scan.txt"), "wlan0")
        assertEquals(6, networks.size)
        assertEquals(SecurityType.WPA2_PSK, networks[0].security)
        assertEquals("HomeNetwork", networks[0].ssid)
        assertEquals(-54, networks[0].signal?.rssiDbm)
        assertEquals(SecurityType.WPA2_PSK, networks[1].security) // WPA+RSN -> WPA2
        assertEquals(SecurityType.OPEN, networks[2].security)
        assertEquals(SecurityType.WPA3_SAE, networks[3].security)
        assertEquals(SecurityType.WPA2_EAP, networks[4].security)
        assertEquals(SecurityType.WEP, networks[5].security)
        assertEquals("5 GHz", networks[3].band)
    }
}

val iwctlSuite = suite("linux: iwctl parser") {

    test("device list") {
        val ifaces = IwctlParser.parseDeviceList(fixture("iwctl-device-list.txt"))
        assertEquals(2, ifaces.size)
        assertEquals("wlan0", ifaces[0].name)
        assertEquals("A0:B1:C2:D3:E4:F5", ifaces[0].mac)
        assertEquals(InterfaceState.UP, ifaces[0].state)
        assertEquals(InterfaceState.DOWN, ifaces[1].state)
        assertEquals(InterfaceType.AP, ifaces[1].type)
    }

    test("available networks with star signals") {
        val networks = IwctlParser.parseNetworks(fixture("iwctl-networks.txt"))
        assertEquals(5, networks.size)
        assertEquals("HomeNetwork", networks[0].ssid)
        assertEquals(SecurityType.WPA2_PSK, networks[0].security)
        assertEquals(-50, networks[0].signal?.rssiDbm)
        assertEquals("CoffeeShop Guest", networks[1].ssid) // multi-word SSID
        assertEquals(SecurityType.OPEN, networks[2].security)
        assertEquals(SecurityType.WPA2_EAP, networks[4].security)
    }

    test("station show") {
        val conn = IwctlParser.parseStationShow(fixture("iwctl-station-show.txt"), "wlan0")
        assertNotNull(conn)
        assertTrue(conn!!.connected)
        assertEquals("HomeNetwork", conn.ssid)
        assertEquals("192.168.1.42", conn.ipv4)
        assertEquals(-54, conn.signal?.rssiDbm)
    }

    test("known networks") {
        val saved = IwctlParser.parseKnownNetworks(fixture("iwctl-known-networks.txt"))
        assertEquals(3, saved.size)
        assertEquals("HomeNetwork", saved[0].ssid)
        assertTrue(saved[0].autoConnect)
        assertFalse(saved[1].autoConnect)
        assertEquals(SecurityType.OPEN, saved[2].security)
    }

    test("ANSI colour codes are stripped") {
        val coloured = "\u001B[1m                               Available networks\u001B[0m\n" +
            "      Network name                    Security  Signal\n" +
            "      \u001B[32mHomeNetwork\u001B[0m                     psk       ****\n"
        val networks = IwctlParser.parseNetworks(coloured)
        assertEquals(1, networks.size)
        assertEquals("HomeNetwork", networks[0].ssid)
    }
}

val wpaCliSuite = suite("linux: wpa_cli parser") {

    test("status properties") {
        val conn = WpaCliParser.parseStatus(fixture("wpa-status.txt"), "wlan0")
        assertTrue(conn.connected)
        assertEquals("HomeNetwork", conn.ssid)
        assertEquals("A0:B1:C2:D3:E4:F5", conn.bssid)
        assertEquals(2437, conn.frequencyMhz)
        assertEquals("192.168.1.42", conn.ipv4)
        assertEquals(SecurityType.WPA2_PSK, conn.security)
    }

    test("scan results table") {
        val networks = WpaCliParser.parseScanResults(fixture("wpa-scan-results.txt"))
        assertEquals(6, networks.size)
        assertEquals("HomeNetwork", networks[0].ssid)
        assertTrue(networks[0].inUse)
        assertEquals(-54, networks[0].signal?.rssiDbm)
        assertEquals(SecurityType.WPA2_PSK, networks[1].security)
        assertEquals(SecurityType.OPEN, networks[2].security)
        assertEquals(SecurityType.WPA3_SAE, networks[3].security)
        assertEquals(SecurityType.WPA2_EAP, networks[4].security)
        assertEquals(SecurityType.WEP, networks[5].security)
    }

    test("network list and lookup") {
        val saved = WpaCliParser.parseNetworks(fixture("wpa-list-networks.txt"))
        assertEquals(3, saved.size)
        assertFalse(saved[2].autoConnect)
        assertEquals("1", WpaCliParser.findNetworkId(fixture("wpa-list-networks.txt"), "CoffeeShop Guest"))
        assertNull(WpaCliParser.findNetworkId(fixture("wpa-list-networks.txt"), "NoSuchNet"))
    }
}

val connmanSuite = suite("linux: connmanctl parser") {

    test("services with hex-decoded SSIDs") {
        val networks = ConnmanctlParser.parseServices(fixture("connman-services.txt"))
        assertEquals(3, networks.size) // ethernet filtered out
        assertEquals("HomeNetwork", networks[0].ssid)
        assertEquals("A0:B1:C2:D3:E4:F5", networks[0].bssid)
        assertTrue(networks[0].inUse)
        assertEquals(SecurityType.WPA2_PSK, networks[0].security)
        assertEquals("CoffeeShop Guest", networks[1].ssid)
        assertEquals(SecurityType.OPEN, networks[2].security)
        assertFalse(networks[1].inUse)
    }

    test("service id decoding") {
        val (mac, ssid) = ConnmanctlParser.decodeServiceId("wifi_a0b1c2d3e4f5_486f6d654e6574776f726b_managed_psk")!!
        assertEquals("A0:B1:C2:D3:E4:F5", mac)
        assertEquals("HomeNetwork", ssid)
    }

    test("service lookup and connected detection") {
        val services = fixture("connman-services.txt")
        assertEquals(
            "wifi_a0b1c2d3e4f5_436f6666656553686f70204775657374_managed_psk",
            ConnmanctlParser.findServiceId(services, "CoffeeShop Guest")
        )
        val connected = ConnmanctlParser.connectedNetwork(services)
        assertNotNull(connected)
        assertEquals("HomeNetwork", connected!!.ssid)
        assertTrue(connected.connected)
    }

    test("technologies and radio power") {
        val tech = fixture("connman-technologies.txt")
        val ifaces = ConnmanctlParser.parseTechnologies(tech)
        assertEquals(1, ifaces.size)
        assertEquals("wifi", ifaces[0].name)
        assertEquals(InterfaceState.UP, ifaces[0].state)
        assertEquals(RadioState.ENABLED, ConnmanctlParser.wifiPowered(tech))
    }
}

val iwconfigSuite = suite("linux: iwconfig/iwlist parser") {

    test("iwconfig blocks skip non-wireless interfaces") {
        val blocks = IwconfigParser.parseBlocks(fixture("iwconfig.txt"))
        assertEquals(1, blocks.size)
        val conn = blocks[0]
        assertEquals("wlan0", conn.interfaceName)
        assertTrue(conn.connected)
        assertEquals("HomeNetwork", conn.ssid)
        assertEquals("A0:B1:C2:D3:E4:F5", conn.bssid)
        assertEquals(2437, conn.frequencyMhz)
        assertEquals(-52, conn.signal?.rssiDbm)
        assertEquals(82, conn.signal?.qualityPercent) // 58/70
        assertEquals(144, conn.signal?.linkSpeedMbps)
    }

    test("iwlist scan cells") {
        val networks = IwlistParser.parseScan(fixture("iwlist-scan.txt"))
        assertEquals(4, networks.size)
        assertEquals("HomeNetwork", networks[0].ssid)
        assertEquals(SecurityType.WPA2_PSK, networks[0].security)
        assertEquals(6, networks[0].channel)
        assertEquals(SecurityType.WPA_PSK, networks[1].security)
        assertEquals(SecurityType.OPEN, networks[2].security)
        assertEquals(SecurityType.WEP, networks[3].security)
        assertEquals(-88, networks[3].signal?.rssiDbm)
    }
}

val ipSuite = suite("linux: ip parser") {

    test("JSON links") {
        val ifaces = IpParser.parseJsonLinks(fixture("ip-link.json"))
        assertEquals(4, ifaces.size)
        val wlan0 = ifaces.first { it.name == "wlan0" }
        assertEquals("A0:B1:C2:D3:E4:F5", wlan0.mac)
        assertEquals(InterfaceState.UP, wlan0.state)
        assertEquals(InterfaceState.DOWN, ifaces.first { it.name == "wlan1" }.state)
    }

    test("JSON addresses") {
        val addrs = IpParser.parseJsonAddresses(fixture("ip-addr.json"))
        assertEquals("192.168.1.42", addrs["wlan0"]?.first)
        assertEquals("fe80::a2b1:c2ff:fed3:e4f5", addrs["wlan0"]?.second)
        assertEquals("127.0.0.1", addrs["lo"]?.first)
    }

    test("text link fallback") {
        val text = """
            1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000
                link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
            3: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DORMANT group default qlen 1000
                link/ether a0:b1:c2:d3:e4:f5 brd ff:ff:ff:ff:ff:ff
        """.trimIndent()
        val ifaces = IpParser.parseTextLinks(text)
        assertEquals(2, ifaces.size)
        assertEquals("wlan0", ifaces[1].name)
        assertEquals("A0:B1:C2:D3:E4:F5", ifaces[1].mac)
        assertEquals(InterfaceState.UP, ifaces[1].state)
    }

    test("adapter filters wifi interfaces via sysfs predicate") {
        val fake = object : ProcessRunner() {
            override fun run(command: List<String>, timeoutMs: Long, stdin: String?): ExecResult {
                val out = when {
                    command.contains("-j") && command.contains("link") -> fixture("ip-link.json")
                    command.contains("-j") && command.contains("addr") -> fixture("ip-addr.json")
                    else -> ""
                }
                return ExecResult(command, 0, out, "", 1, false)
            }
            override fun which(executable: String) = "/usr/sbin/$executable"
        }
        val adapter = IpAdapter(fake, isWifiInterface = { it == "wlan0" || it == "wlan1" })
        val result = adapter.interfaces()
        assertTrue(result.isSuccess)
        val ifaces = (result as BridgeResult.Success).value
        assertEquals(2, ifaces.size)
        assertEquals("192.168.1.42", ifaces.first { it.name == "wlan0" }.ipv4)
    }
}

val rfkillSuite = suite("linux: rfkill parser") {

    test("classic format unblocked") {
        assertEquals(RadioState.ENABLED, RfkillParser.parseState(fixture("rfkill-classic.txt")))
    }

    test("classic format soft blocked") {
        assertEquals(RadioState.BLOCKED_SOFT, RfkillParser.parseState(fixture("rfkill-blocked.txt")))
    }

    test("table format (util-linux >= 2.38)") {
        assertEquals(RadioState.ENABLED, RfkillParser.parseState(fixture("rfkill-table.txt")))
        val blocked = "ID TYPE DEVICE      SOFT      HARD\n 0 wlan phy0        blocked   unblocked\n"
        assertEquals(RadioState.BLOCKED_SOFT, RfkillParser.parseState(blocked))
        val hard = "ID TYPE DEVICE      SOFT      HARD\n 0 wlan phy0        unblocked blocked\n"
        assertEquals(RadioState.BLOCKED_HARD, RfkillParser.parseState(hard))
    }

    test("empty output is unknown") {
        assertEquals(RadioState.UNKNOWN, RfkillParser.parseState(""))
    }
}

val processRunnerSuite = suite("linux: process runner") {

    test("captures stdout and exit code") {
        val runner = ProcessRunner()
        val result = runner.run(listOf("/bin/sh", "-c", "echo hello-bridge"))
        assertTrue(result.ok)
        assertEquals("hello-bridge", result.stdout.trim())
        assertEquals(0, result.exitCode)
    }

    test("captures stderr and non-zero exit") {
        val runner = ProcessRunner()
        val result = runner.run(listOf("/bin/sh", "-c", "echo oops >&2; exit 3"))
        assertFalse(result.ok)
        assertEquals(3, result.exitCode)
        assertEquals("oops", result.stderr.trim())
    }

    test("hard timeout kills the child") {
        val runner = ProcessRunner()
        val result = runner.run(listOf("/bin/sh", "-c", "sleep 30"), timeoutMs = 300)
        assertTrue(result.timedOut)
        assertFalse(result.ok)
    }

    test("large output does not deadlock") {
        val runner = ProcessRunner()
        val result = runner.run(listOf("/bin/sh", "-c", "for i in \$(seq 1 5000); do echo line-\$i; done"), timeoutMs = 10_000)
        assertTrue(result.ok)
        assertEquals(5000, result.stdout.lineSequence().count { it.isNotBlank() })
    }

    test("which resolves executables on PATH") {
        val runner = ProcessRunner()
        assertNotNull(runner.which("sh"))
        assertNull(runner.which("definitely-not-a-real-tool-xyz"))
    }

    test("stdin is delivered") {
        val runner = ProcessRunner()
        val result = runner.run(listOf("/bin/cat"), stdin = "piped-input")
        assertTrue(result.ok)
        assertEquals("piped-input", result.stdout.trim())
    }
}

val linuxCatalogSuite = suite("linux: tool catalog & honest probing") {

    test("catalog exposes all eight Linux tools") {
        val adapters = LinuxToolCatalog.all()
        assertEquals(8, adapters.size)
        val ids = adapters.map { it.descriptor.id }.toSet()
        assertEquals(setOf("nmcli", "iwctl", "iw", "wpa_cli", "connmanctl", "iwconfig", "ip", "rfkill"), ids)
    }

    test("missing tools probe as unavailable with reasons") {
        val fake = object : ProcessRunner() {
            override fun which(executable: String): String? = null
            override fun run(command: List<String>, timeoutMs: Long, stdin: String?): ExecResult =
                ExecResult(command, 127, "", "not found", 0, false)
        }
        for (adapter in LinuxToolCatalog.all(fake)) {
            val availability = adapter.probe()
            assertFalse(availability.available, "${adapter.descriptor.id} should be unavailable")
            assertNotNull(availability.reason)
        }
    }

    test("nmcli adapter routes scan through the runner") {
        val fake = object : ProcessRunner() {
            var lastCommand: List<String> = emptyList()
            override fun which(executable: String) = "/usr/bin/$executable"
            override fun run(command: List<String>, timeoutMs: Long, stdin: String?): ExecResult {
                lastCommand = command
                return when {
                    command.contains("--version") -> ExecResult(command, 0, "nmcli tool, version 1.42.4", "", 1, false)
                    command.contains("list") -> ExecResult(command, 0, fixture("nmcli-wifi-list.txt"), "", 1, false)
                    else -> ExecResult(command, 0, "", "", 1, false)
                }
            }
        }
        val adapter = NmcliAdapter(fake)
        val probe = adapter.probe()
        assertTrue(probe.available)
        assertEquals("1.42.4", probe.version)
        val scan = adapter.scan(ScanRequest(rescan = false))
        assertTrue(scan.isSuccess)
        assertEquals(7, (scan as BridgeResult.Success).value.networks.size)
        assertTrue(fake.lastCommand.contains("--rescan"))
        assertTrue(fake.lastCommand.contains("no"))
    }

    test("iw adapter refuses WPA connects honestly") {
        val fake = object : ProcessRunner() {
            override fun which(executable: String) = "/usr/sbin/$executable"
            override fun run(command: List<String>, timeoutMs: Long, stdin: String?): ExecResult =
                ExecResult(command, 0, fixture("iw-dev.txt"), "", 1, false)
        }
        val adapter = IwAdapter(fake)
        val result = adapter.connect(ConnectionRequest("Secure", passphrase = "password123", security = SecurityType.WPA2_PSK))
        assertTrue(result is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.UNSUPPORTED, (result as BridgeResult.Failure).error)
    }
}
