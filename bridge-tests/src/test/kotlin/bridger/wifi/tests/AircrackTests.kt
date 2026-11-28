package bridger.wifi.tests

import bridger.wifi.core.BridgeErrorCode
import bridger.wifi.core.BridgeResult
import bridger.wifi.core.InterfaceType
import bridger.wifi.core.JsonValue
import bridger.wifi.core.ScanRequest
import bridger.wifi.core.SecurityType
import bridger.wifi.exec.ExecResult
import bridger.wifi.exec.ProcessRunner
import bridger.wifi.testkit.Assert.assertContains
import bridger.wifi.testkit.Assert.assertEquals
import bridger.wifi.testkit.Assert.assertFalse
import bridger.wifi.testkit.Assert.assertNotNull
import bridger.wifi.testkit.Assert.assertTrue
import bridger.wifi.testkit.fixture
import bridger.wifi.testkit.suite
import bridger.wifi.tools.aircrack.AircrackCatalog
import bridger.wifi.tools.aircrack.AircrackParser
import bridger.wifi.tools.aircrack.AircrackSuite
import bridger.wifi.tools.aircrack.AirodumpAdapter
import bridger.wifi.tools.aircrack.AuditClass
import bridger.wifi.tools.aircrack.AuditPolicy
import bridger.wifi.universal.SimulatedWifiAdapter
import bridger.wifi.universal.UniversalWifiBridge
import bridger.wifi.universal.WifiModuleService
import java.io.File

// ---------------------------------------------------------------- test doubles

/** Scripted ProcessRunner: records commands, returns canned results. */
private class FakeRunner(
    private val present: Set<String> = emptySet(),
    private val handler: (List<String>) -> ExecResult = { cmd -> ExecResult(cmd, 0, "", "", 1, false) }
) : ProcessRunner() {
    val commands = ArrayList<List<String>>()
    override fun which(executable: String): String? =
        if (executable in present) "/usr/bin/$executable" else null
    override fun run(command: List<String>, timeoutMs: Long, stdin: String?): ExecResult {
        commands.add(command)
        return handler(command)
    }
}

private fun ok(cmd: List<String>, out: String) = ExecResult(cmd, 0, out, "", 5, false)

private fun tempFile(content: String = "x"): String {
    val f = File.createTempFile("aircrack-test", ".cap")
    f.writeText(content)
    f.deleteOnExit()
    return f.absolutePath
}

/** Fake airodump that "writes" the fixture CSV to the --write prefix. */
private fun capturingRunner(csv: String, present: Set<String> = setOf("airodump-ng")) =
    FakeRunner(present) { cmd ->
        if (cmd.contains("airodump-ng")) {
            val idx = cmd.indexOf("--write")
            if (idx >= 0) {
                val f = File(cmd[idx + 1] + "-01.csv")
                f.parentFile?.mkdirs()
                f.writeText(csv)
                f.deleteOnExit()
            }
            ExecResult(cmd, -1, "", "", 1200, timedOut = true) // killed by the timer = normal
        } else ok(cmd, "")
    }

// ------------------------------------------------------------------- CSV suite

val aircrackCsvSuite = suite("aircrack: airodump-ng CSV") {

    test("network section parses all fields") {
        val (networks, _) = AircrackParser.parseCsv(fixture("airodump-csv.txt"))
        assertEquals(8, networks.size)
        val home = networks.first { it.bssid == "A0:B1:C2:D3:E4:F5" }
        assertEquals("HomeNetwork", home.ssid)
        assertEquals(6, home.channel)
        assertEquals(270, home.speedMbps)
        assertEquals(-48, home.powerDbm)
        assertEquals(412L, home.beacons)
        assertEquals("WPA2", home.privacy)
        assertEquals("CCMP", home.cipher)
        assertEquals("PSK", home.authentication)
        assertEquals("2026-11-28 09:58:01", home.firstSeen)
    }

    test("hidden networks keep an empty SSID") {
        val (networks, _) = AircrackParser.parseCsv(fixture("airodump-csv.txt"))
        val hidden = networks.first { it.bssid == "11:22:33:44:55:88" }
        assertTrue(hidden.hidden)
        assertEquals("", hidden.ssid)
    }

    test("ESSID containing commas survives") {
        val (networks, _) = AircrackParser.parseCsv(fixture("airodump-csv.txt"))
        val cafe = networks.first { it.bssid == "11:22:33:44:55:77" }
        assertEquals("Cafe, Guest WiFi", cafe.ssid)
    }

    test("security classification across privacy/cipher/auth") {
        val (networks, _) = AircrackParser.parseCsv(fixture("airodump-csv.txt"))
        fun sec(bssid: String) = networks.first { it.bssid == bssid }.security
        assertEquals(SecurityType.WPA2_PSK, sec("A0:B1:C2:D3:E4:F5"))
        assertEquals(SecurityType.WPA3_SAE, sec("AA:BB:CC:DD:EE:02"))
        assertEquals(SecurityType.WPA2_EAP, sec("AA:BB:CC:DD:EE:03"))
        assertEquals(SecurityType.WEP, sec("AA:BB:CC:DD:EE:04"))
        assertEquals(SecurityType.OPEN, sec("AA:BB:CC:DD:EE:01"))
        assertEquals(SecurityType.WPA2_PSK, sec("11:22:33:44:55:99")) // mixed WPA2 WPA
    }

    test("OWE / enterprise edge cases") {
        assertEquals(SecurityType.OWE, AircrackParser.securityFrom("OWE", "CCMP", "OWE"))
        assertEquals(SecurityType.WPA3_EAP, AircrackParser.securityFrom("WPA3", "CCMP", "MGT"))
        assertEquals(SecurityType.WPA_EAP, AircrackParser.securityFrom("WPA", "TKIP", "MGT"))
        assertEquals(SecurityType.OPEN, AircrackParser.securityFrom("OPN", "", ""))
        assertEquals(SecurityType.WPA3_SAE, AircrackParser.securityFrom("WPA3 WPA2", "CCMP", "SAE PSK"))
    }

    test("channel to frequency mapping") {
        assertEquals(2412, AircrackParser.channelToFrequency(1))
        assertEquals(2437, AircrackParser.channelToFrequency(6))
        assertEquals(2484, AircrackParser.channelToFrequency(14))
        assertEquals(5180, AircrackParser.channelToFrequency(36))
        assertEquals(5745, AircrackParser.channelToFrequency(149))
        assertEquals(null, AircrackParser.channelToFrequency(0))
        assertEquals(null, AircrackParser.channelToFrequency(200))
    }

    test("client section parses associations and probes") {
        val (_, clients) = AircrackParser.parseCsv(fixture("airodump-csv.txt"))
        assertEquals(3, clients.size)
        val assoc = clients.first { it.stationMac == "DE:AD:BE:EF:00:01" }
        assertTrue(assoc.associated)
        assertEquals("A0:B1:C2:D3:E4:F5", assoc.bssid)
        assertEquals(812L, assoc.packets)
        assertEquals(-55, assoc.powerDbm)
        val probing = clients.first { it.stationMac == "DE:AD:BE:EF:00:03" }
        assertFalse(probing.associated)
        assertEquals(listOf("FreeWiFi", "HomeNetwork-5G"), probing.probedEssids)
    }

    test("projection into the universal WifiNetwork model") {
        val (networks, _) = AircrackParser.parseCsv(fixture("airodump-csv.txt"))
        val wifi = networks.first { it.bssid == "A0:B1:C2:D3:E4:F5" }.toWifiNetwork()
        assertEquals("HomeNetwork", wifi.ssid)
        assertEquals(SecurityType.WPA2_PSK, wifi.security)
        assertEquals(2437, wifi.frequencyMhz)
        assertEquals(6, wifi.channel)
        assertEquals(-48, wifi.signal?.rssiDbm)
        assertEquals("airodump-ng", wifi.sourceTool)
    }

    test("malformed rows are skipped without crashing") {
        val (networks, clients) = AircrackParser.parseCsv(
            "BSSID, header\n\ngarbage line\nNOT-A-MAC, 1, 2, 3\n\nStation MAC, header\n\nalso garbage\n"
        )
        assertEquals(0, networks.size)
        assertEquals(0, clients.size)
    }
}

// ---------------------------------------------------------------- airmon suite

val airmonSuite = suite("aircrack: airmon-ng") {

    test("modern PHY table") {
        val ifaces = AircrackParser.parseInterfaces(fixture("airmon-list-modern.txt"))
        assertEquals(3, ifaces.size)
        val mon = ifaces.first { it.name == "wlan0mon" }
        assertTrue(mon.monitorMode)
        assertEquals("phy0", mon.phy)
        assertEquals("iwlwifi", mon.driver)
        assertFalse(ifaces.first { it.name == "wlan0" }.monitorMode)
        assertEquals("rt2800usb", ifaces.first { it.name == "wlan1" }.driver)
    }

    test("legacy table with monitor annotation") {
        val ifaces = AircrackParser.parseInterfaces(fixture("airmon-list-legacy.txt"))
        assertEquals(2, ifaces.size)
        val wlan0 = ifaces.first { it.name == "wlan0" }
        assertTrue(wlan0.monitorMode)
        assertEquals("phy0", wlan0.phy)
        assertEquals("iwlwifi", wlan0.driver)
        assertFalse(ifaces.first { it.name == "wlan1" }.monitorMode)
    }

    test("start parses modern mac80211 vif output") {
        val result = AircrackParser.parseStart(fixture("airmon-start.txt"), "wlan0")
        assertEquals("wlan0mon", result.monitorInterface)
        assertFalse(result.alreadyEnabled)
        assertTrue(result.messages.any { it.contains("monitor mode vif enabled") })
    }

    test("start parses legacy mon0 output") {
        val result = AircrackParser.parseStart(fixture("airmon-start-legacy.txt"), "wlan0")
        assertEquals("mon0", result.monitorInterface)
    }

    test("start detects already-enabled monitor mode") {
        val result = AircrackParser.parseStart(fixture("airmon-start-already.txt"), "wlan0")
        assertTrue(result.alreadyEnabled)
        assertEquals("wlan0mon", result.monitorInterface)
    }

    test("check parses interfering PIDs") {
        val procs = AircrackParser.parseCheck(fixture("airmon-check.txt"))
        assertEquals(3, procs.size)
        assertEquals(623, procs[0].pid)
        assertEquals("NetworkManager", procs[0].name)
        assertEquals(1234, procs[2].pid)
        assertEquals("dhclient", procs[2].name)
    }

    test("suite version banners") {
        assertEquals("1.7", AircrackParser.parseVersion("Aircrack-ng 1.7  - (C) 2006-2022 Thomas d'Otreppe"))
        assertEquals("1.7", AircrackParser.parseVersion("Airodump-ng 1.7  - (C) 2006-2022 Thomas d'Otreppe"))
        assertEquals("1.6", AircrackParser.parseVersion("Aireplay-ng 1.6 - (C) 2006-2020"))
        assertEquals(null, AircrackParser.parseVersion("no version here"))
    }
}

// ---------------------------------------------------------- output parser suite

val aircrackOutputSuite = suite("aircrack: aircrack/aireplay/airdecap output") {

    test("WPA passphrase recovery") {
        val result = AircrackParser.parseCrack(fixture("aircrack-wpa-found.txt"), 12_000)
        assertTrue(result.keyFound)
        assertEquals("correct horse", result.key)
        assertEquals("A0:B1:C2:D3:E4:F5", result.bssid)
        assertEquals("HomeNetwork", result.ssid)
        assertEquals("WPA (1 handshake)", result.encryption)
        assertEquals(48213L, result.packetsRead)
    }

    test("WEP hex key + ASCII recovery") {
        val result = AircrackParser.parseCrack(fixture("aircrack-wep-found.txt"), 3_000)
        assertTrue(result.keyFound)
        assertEquals("3132333435", result.key)
        assertEquals("12345", result.asciiKey)
    }

    test("key not found is reported honestly") {
        val result = AircrackParser.parseCrack(fixture("aircrack-notfound.txt"), 291_000)
        assertFalse(result.keyFound)
        assertEquals(null, result.key)
        assertEquals(48213L, result.packetsRead)
    }

    test("capture target inventory") {
        val targets = AircrackParser.parseTargets(fixture("aircrack-targets.txt"))
        assertEquals(3, targets.size)
        assertEquals("HomeNetwork", targets[0].ssid)
        assertEquals("WPA", targets[0].privacy)
        assertEquals(1523L, targets[1].ivs)
        assertEquals("WEP", targets[1].privacy)
        assertEquals("OPN", targets[2].privacy)
    }

    test("deauth frame accounting") {
        val result = AircrackParser.parseInjection("deauth", fixture("aireplay-deauth.txt"))
        assertTrue(result.success)
        assertEquals(64, result.sent)
        assertEquals(63, result.acks)
    }

    test("fake authentication AID") {
        val result = AircrackParser.parseInjection("fakeauth", fixture("aireplay-fakeauth.txt"))
        assertTrue(result.success)
        assertEquals(1, result.associationId)
    }

    test("injection capability test") {
        val result = AircrackParser.parseInjection("test", fixture("aireplay-test.txt"))
        assertTrue(result.success)
        val failed = AircrackParser.parseInjection("test", "Trying broadcast probe requests...\nNo answer...")
        assertFalse(failed.success)
    }

    test("ARP replay accounting") {
        val result = AircrackParser.parseInjection("arp", fixture("aireplay-arp.txt"))
        assertTrue(result.success)
        assertEquals(1024, result.sent)
    }

    test("airdecap decryption summary") {
        val result = AircrackParser.parseDecrypt(fixture("airdecap.txt"), "audit-01-dec.cap")
        assertEquals(48213L, result.packetsRead)
        assertEquals(1500L, result.decryptedWep)
        assertEquals(39750L, result.decryptedWpa)
        assertEquals("audit-01-dec.cap", result.outputFile)
    }
}

// ------------------------------------------------------- policy & bridge suite

val aircrackPolicySuite = suite("aircrack: authorization policy & suite bridge") {

    test("default policy denies key recovery") {
        val suite = AircrackSuite(FakeRunner(setOf("aircrack-ng")))
        val result = suite.crack(tempFile())
        assertTrue(result is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.PERMISSION_DENIED, (result as BridgeResult.Failure).error)
        assertContains(result.message, "allowCracking")
    }

    test("default policy denies injection") {
        val suite = AircrackSuite(FakeRunner(setOf("aireplay-ng")))
        for (result in listOf(
            suite.deauth("wlan0mon", "A0:B1:C2:D3:E4:F5"),
            suite.fakeAuth("wlan0mon", "A0:B1:C2:D3:E4:F5"),
            suite.arpReplay("wlan0mon", "A0:B1:C2:D3:E4:F5"),
            suite.injectionTest("wlan0mon")
        )) {
            assertTrue(result is BridgeResult.Failure)
            assertEquals(BridgeErrorCode.PERMISSION_DENIED, (result as BridgeResult.Failure).error)
        }
    }

    test("authorized policy constructs correct crack command") {
        val cap = tempFile()
        val words = tempFile("password\ncorrect horse\n")
        val runner = FakeRunner(setOf("aircrack-ng")) { cmd -> ok(cmd, fixture("aircrack-wpa-found.txt")) }
        val suite = AircrackSuite(runner, AuditPolicy.AUTHORIZED)
        val result = suite.crack(cap, wordlist = words, bssid = "A0:B1:C2:D3:E4:F5")
        assertTrue(result is BridgeResult.Success)
        assertEquals("correct horse", (result as BridgeResult.Success).value.key)
        val cmd = runner.commands.last()
        assertEquals("aircrack-ng", cmd[0])
        assertTrue(cmd.containsAll(listOf("-b", "A0:B1:C2:D3:E4:F5", "-w", words, cap)))
    }

    test("authorized policy constructs correct deauth command") {
        val runner = FakeRunner(setOf("aireplay-ng")) { cmd -> ok(cmd, fixture("aireplay-deauth.txt")) }
        val suite = AircrackSuite(runner, AuditPolicy.AUTHORIZED)
        val result = suite.deauth("wlan0mon", "A0:B1:C2:D3:E4:F5", client = "DE:AD:BE:EF:00:01", count = 8)
        assertTrue(result is BridgeResult.Success)
        val cmd = runner.commands.last()
        assertEquals(listOf("aireplay-ng", "--deauth", "8", "-a", "A0:B1:C2:D3:E4:F5", "-c", "DE:AD:BE:EF:00:01", "wlan0mon"), cmd)
    }

    test("target scoping rejects out-of-scope BSSIDs") {
        val policy = AuditPolicy(allowActiveAttacks = true, authorizedTargets = setOf("AA:BB:CC:DD:EE:FF"))
        val suite = AircrackSuite(FakeRunner(setOf("aireplay-ng")), policy)
        val denied = suite.deauth("wlan0mon", "11:22:33:44:55:66")
        assertTrue(denied is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.PERMISSION_DENIED, (denied as BridgeResult.Failure).error)
        // Case-insensitive match passes the gate.
        val runner = FakeRunner(setOf("aireplay-ng")) { cmd -> ok(cmd, fixture("aireplay-deauth.txt")) }
        val scoped = AircrackSuite(runner, policy)
        assertTrue(scoped.deauth("wlan0mon", "aa:bb:cc:dd:ee:ff") is BridgeResult.Success)
    }

    test("infinite deauth (count 0) is refused") {
        val suite = AircrackSuite(FakeRunner(setOf("aireplay-ng")), AuditPolicy.AUTHORIZED)
        try {
            suite.deauth("wlan0mon", "A0:B1:C2:D3:E4:F5", count = 0)
            throw AssertionError("expected IllegalArgumentException")
        } catch (e: IllegalArgumentException) {
            assertContains(e.message ?: "", "1..1024")
        }
    }

    test("generic run gates by audit class") {
        val runner = FakeRunner(setOf("aireplay-ng", "wpaclean", "airbase-ng"))
        val suite = AircrackSuite(runner)
        // ACTIVE denied by default.
        val denied = suite.run("aireplay-ng", listOf("--test", "wlan0mon"))
        assertEquals(BridgeErrorCode.PERMISSION_DENIED, (denied as BridgeResult.Failure).error)
        val deniedAp = suite.run("airbase-ng", listOf("-e", "rogue", "wlan0mon"))
        assertEquals(BridgeErrorCode.PERMISSION_DENIED, (deniedAp as BridgeResult.Failure).error)
        // PASSIVE allowed without flags.
        val input = tempFile()
        val allowed = suite.run("wpaclean", listOf("out.cap", input))
        assertTrue(allowed is BridgeResult.Success)
        // Unknown tool rejected.
        val unknown = suite.run("nmap", listOf("-sS"))
        assertEquals(BridgeErrorCode.INVALID_REQUEST, (unknown as BridgeResult.Failure).error)
    }

    test("missing tools are reported honestly") {
        val suite = AircrackSuite(FakeRunner(), AuditPolicy.AUTHORIZED)
        val result = suite.crack(tempFile())
        assertTrue(result is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.TOOL_MISSING, (result as BridgeResult.Failure).error)
        assertContains((result as BridgeResult.Failure).detail ?: "", "aircrack-ng package")
    }

    test("bounded capture harvests the airodump CSV") {
        val runner = capturingRunner(fixture("airodump-csv.txt"))
        val suite = AircrackSuite(runner)
        val result = suite.capture("wlan0mon", seconds = 5, channel = 6)
        assertTrue(result is BridgeResult.Success)
        val cap = (result as BridgeResult.Success).value
        assertEquals(8, cap.networks.size)
        assertEquals(3, cap.clients.size)
        assertTrue(cap.captureFiles.any { it.endsWith("-01.csv") })
        val cmd = runner.commands.last()
        assertTrue(cmd.containsAll(listOf("airodump-ng", "--write-interval", "1", "--channel", "6", "wlan0mon")))
    }

    test("capture without a produced file fails cleanly") {
        val runner = FakeRunner(setOf("airodump-ng")) { cmd ->
            ExecResult(cmd, 1, "", "ioctl(SIOCSIWMODE) failed: Operation not permitted", 10, false)
        }
        val suite = AircrackSuite(runner)
        val result = suite.capture("wlan0", seconds = 2)
        assertTrue(result is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.PERMISSION_DENIED, (result as BridgeResult.Failure).error)
    }

    test("catalog covers the full suite with honest classes") {
        assertEquals(22, AircrackCatalog.tools.size)
        assertEquals(AuditClass.ACTIVE, AircrackCatalog.byId("aireplay-ng")!!.auditClass)
        assertEquals(AuditClass.ACTIVE, AircrackCatalog.byId("airbase-ng")!!.auditClass)
        assertEquals(AuditClass.ACTIVE, AircrackCatalog.byId("besside-ng")!!.auditClass)
        assertEquals(AuditClass.CRACKING, AircrackCatalog.byId("aircrack-ng")!!.auditClass)
        assertEquals(AuditClass.PASSIVE, AircrackCatalog.byId("airodump-ng")!!.auditClass)
        assertEquals(AuditClass.PASSIVE, AircrackCatalog.byId("wpaclean")!!.auditClass)
        assertEquals(AuditClass.CONFIG, AircrackCatalog.byId("airmon-ng")!!.auditClass)
        for (id in listOf("airserv-ng", "airtun-ng", "easside-ng", "wesside-ng", "tkiptun-ng",
            "packetforge-ng", "ivstools", "makeivs-ng", "buddy-ng", "airdecap-ng", "airdecloak-ng",
            "besside-ng-crawler", "airodump-ng-oui-update", "airgraph-ng", "airventriloquist-ng")) {
            assertNotNull(AircrackCatalog.byId(id), "missing catalog entry: $id")
        }
    }

    test("probe reports availability honestly") {
        val runner = FakeRunner(setOf("aircrack-ng", "airodump-ng")) { cmd ->
            ok(cmd, "Aircrack-ng 1.7  - (C) 2006-2022 Thomas d'Otreppe\nusage...")
        }
        val probed = AircrackSuite(runner).probeAll()
        assertEquals(22, probed.size)
        assertEquals(2, probed.count { it.available })
        val aircrack = probed.first { it.descriptor.id == "aircrack-ng" }
        assertEquals("1.7", aircrack.version)
        assertEquals("/usr/bin/aircrack-ng", aircrack.resolvedPath)
        val missing = probed.first { it.descriptor.id == "aireplay-ng" }
        assertFalse(missing.available)
        assertContains(missing.reason ?: "", "not found on PATH")
    }

    test("decrypt argument construction and validation") {
        val cap = tempFile()
        val runner = FakeRunner(setOf("airdecap-ng")) { cmd -> ok(cmd, fixture("airdecap.txt")) }
        val suite = AircrackSuite(runner)
        assertTrue(suite.decrypt(cap, wepKey = "3132333435") is BridgeResult.Success)
        assertTrue(runner.commands.last().containsAll(listOf("-w", "3132333435")))
        assertTrue(suite.decrypt(cap, wpaPassphrase = "correct horse", ssid = "HomeNetwork") is BridgeResult.Success)
        assertTrue(runner.commands.last().containsAll(listOf("-p", "correct horse", "-e", "HomeNetwork")))
        val invalid = suite.decrypt(cap)
        assertEquals(BridgeErrorCode.INVALID_REQUEST, (invalid as BridgeResult.Failure).error)
    }

    test("wpaclean argument order is output-then-input") {
        val input = tempFile()
        val runner = FakeRunner(setOf("wpaclean")) { cmd -> ok(cmd, "Net out.cap in.cap\nDone\n") }
        val suite = AircrackSuite(runner)
        assertTrue(suite.cleanCapture(input, "/tmp/out.cap") is BridgeResult.Success)
        assertEquals(listOf("wpaclean", "/tmp/out.cap", input), runner.commands.last())
    }
}

// ------------------------------------------------------------- adapter suite

val airodumpAdapterSuite = suite("aircrack: universal-API adapter") {

    test("probe is honest when the suite is absent") {
        val adapter = AirodumpAdapter(FakeRunner())
        val availability = adapter.probe()
        assertFalse(availability.available)
        assertContains(availability.reason ?: "", "airodump-ng")
        assertEquals("airodump-ng", adapter.descriptor.id)
        assertEquals(30, adapter.descriptor.priority)
    }

    test("interfaces map monitor state into the universal model") {
        val runner = FakeRunner(setOf("airmon-ng")) { cmd -> ok(cmd, fixture("airmon-list-modern.txt")) }
        val adapter = AirodumpAdapter(runner)
        val result = adapter.interfaces()
        assertTrue(result is BridgeResult.Success)
        val ifaces = (result as BridgeResult.Success).value
        assertEquals(3, ifaces.size)
        assertEquals(InterfaceType.MONITOR, ifaces.first { it.name == "wlan0mon" }.type)
        assertEquals(InterfaceType.STATION, ifaces.first { it.name == "wlan0" }.type)
        assertEquals("airmon-ng", ifaces.first().sourceTool)
    }

    test("scan without a monitor interface is refused with guidance") {
        val adapter = AirodumpAdapter(capturingRunner(fixture("airodump-csv.txt")))
        val result = adapter.scan(ScanRequest())
        assertTrue(result is BridgeResult.Failure)
        assertEquals(BridgeErrorCode.INVALID_REQUEST, (result as BridgeResult.Failure).error)
        assertContains((result as BridgeResult.Failure).detail ?: "", "startMonitor")
    }

    test("scan through a monitor interface produces universal networks") {
        val adapter = AirodumpAdapter(capturingRunner(fixture("airodump-csv.txt")))
        val result = adapter.scan(ScanRequest(interfaceName = "wlan0mon", timeoutMs = 8_000))
        assertTrue(result is BridgeResult.Success)
        val outcome = (result as BridgeResult.Success).value
        assertEquals(8, outcome.networks.size)
        assertEquals(listOf("airodump-ng"), outcome.sourceTools)
        assertEquals("HomeNetwork", outcome.networks.first { it.bssid == "A0:B1:C2:D3:E4:F5" }.ssid)
    }

    test("secure-link service exposes read-only aircrackTools") {
        val bridge = UniversalWifiBridge(listOf(SimulatedWifiAdapter(latencyMs = 0)))
        try {
            val service = WifiModuleService(bridge)
            assertTrue(service.methods().contains("aircrackTools"))
            val result = service.handle("aircrackTools", JsonValue.Obj(emptyMap()))
            assertTrue(result is BridgeResult.Success)
            val arr = ((result as BridgeResult.Success).value as JsonValue.Arr).items
            assertEquals(22, arr.size)
        } finally {
            bridge.close()
        }
    }
}
