package bridger.wifi.tools.aircrack

import bridger.wifi.core.BridgeErrorCode
import bridger.wifi.core.BridgeResult
import bridger.wifi.core.asSuccess
import bridger.wifi.core.bridgeFailure
import bridger.wifi.exec.ProcessRunner
import java.io.File

/**
 * The full aircrack-ng suite inventory. Every binary ships in the standard
 * `aircrack-ng` package (1.6/1.7); [AuditClass] drives authorization gating.
 */
object AircrackCatalog {

    val tools: List<SuiteToolDescriptor> = listOf(
        SuiteToolDescriptor("aircrack-ng", "aircrack-ng (key recovery)", "aircrack-ng", AuditClass.CRACKING,
            "WEP/WPA/WPA2-PSK key recovery from captured handshakes/IVs"),
        SuiteToolDescriptor("airodump-ng", "airodump-ng (capture)", "airodump-ng", AuditClass.PASSIVE,
            "802.11 packet capture + network/client discovery", needsMonitor = true, needsRoot = true),
        SuiteToolDescriptor("airmon-ng", "airmon-ng (monitor mode)", "airmon-ng", AuditClass.CONFIG,
            "Enable/disable monitor mode; detect interfering processes", needsRoot = true),
        SuiteToolDescriptor("aireplay-ng", "aireplay-ng (injection)", "aireplay-ng", AuditClass.ACTIVE,
            "Frame injection: deauth, fake auth, ARP replay, injection test", needsMonitor = true, needsRoot = true),
        SuiteToolDescriptor("airdecap-ng", "airdecap-ng (decryption)", "airdecap-ng", AuditClass.PASSIVE,
            "Decrypt WEP/WPA captures with a known key"),
        SuiteToolDescriptor("airdecloak-ng", "airdecloak-ng (cloaking removal)", "airdecloak-ng", AuditClass.PASSIVE,
            "Remove WEP cloaking frames from captures"),
        SuiteToolDescriptor("airbase-ng", "airbase-ng (soft AP)", "airbase-ng", AuditClass.ACTIVE,
            "Software access point for authorized client-side testing", needsMonitor = true, needsRoot = true),
        SuiteToolDescriptor("airserv-ng", "airserv-ng (card server)", "airserv-ng", AuditClass.CONFIG,
            "Serve a wireless card over TCP for remote capture", needsMonitor = true, needsRoot = true),
        SuiteToolDescriptor("airtun-ng", "airtun-ng (tunnel)", "airtun-ng", AuditClass.ACTIVE,
            "Virtual tunnel interface over 802.11", needsMonitor = true, needsRoot = true),
        SuiteToolDescriptor("besside-ng", "besside-ng (auto audit)", "besside-ng", AuditClass.ACTIVE,
            "Automated WEP/WPA handshake collection + cracking", needsMonitor = true, needsRoot = true),
        SuiteToolDescriptor("besside-ng-crawler", "besside-ng-crawler", "besside-ng-crawler", AuditClass.PASSIVE,
            "Crawl capture directories for EAPOL handshakes"),
        SuiteToolDescriptor("easside-ng", "easside-ng", "easside-ng", AuditClass.ACTIVE,
            "Communicate through WEP APs without the key (authorized audits)", needsMonitor = true, needsRoot = true),
        SuiteToolDescriptor("wesside-ng", "wesside-ng", "wesside-ng", AuditClass.ACTIVE,
            "Automated WEP key recovery via injection", needsMonitor = true, needsRoot = true),
        SuiteToolDescriptor("tkiptun-ng", "tkiptun-ng", "tkiptun-ng", AuditClass.ACTIVE,
            "TKIP MIC attack research tool", needsMonitor = true, needsRoot = true),
        SuiteToolDescriptor("airventriloquist-ng", "airventriloquist-ng", "airventriloquist-ng", AuditClass.ACTIVE,
            "Encrypted-frame injection research tool", needsMonitor = true, needsRoot = true),
        SuiteToolDescriptor("packetforge-ng", "packetforge-ng", "packetforge-ng", AuditClass.PASSIVE,
            "Craft encrypted packets offline for injection testing"),
        SuiteToolDescriptor("ivstools", "ivstools", "ivstools", AuditClass.PASSIVE,
            "Convert/merge .ivs capture files"),
        SuiteToolDescriptor("makeivs-ng", "makeivs-ng", "makeivs-ng", AuditClass.PASSIVE,
            "Generate synthetic IV test captures"),
        SuiteToolDescriptor("wpaclean", "wpaclean", "wpaclean", AuditClass.PASSIVE,
            "Strip captures down to handshake-only files"),
        SuiteToolDescriptor("buddy-ng", "buddy-ng", "buddy-ng", AuditClass.PASSIVE,
            "Helper server for easside-ng"),
        SuiteToolDescriptor("airodump-ng-oui-update", "airodump-ng OUI updater", "airodump-ng-oui-update", AuditClass.CONFIG,
            "Refresh the IEEE OUI vendor database"),
        SuiteToolDescriptor("airgraph-ng", "airgraph-ng", "airgraph-ng", AuditClass.PASSIVE,
            "Graph client/AP relationships from airodump CSV")
    )

    fun byId(id: String): SuiteToolDescriptor? = tools.firstOrNull { it.id == id }
}

/**
 * Typed bridge over the entire aircrack-ng suite.
 *
 * Passive operations (capture, decrypt, capture hygiene, monitor-mode
 * configuration) are always permitted. Key recovery and frame injection are
 * gated by [AuditPolicy] — construct with `AuditPolicy.AUTHORIZED` (or the
 * CLI `--authorize` flag) only for networks you own or are contracted to
 * audit. Every external command is bounded by a hard timeout.
 */
class AircrackSuite(
    private val runner: ProcessRunner = ProcessRunner(useSudo = true),
    val policy: AuditPolicy = AuditPolicy(),
    private val workDir: File = File(System.getProperty("java.io.tmpdir"), "wifi-bridge-aircrack")
) {

    // ------------------------------------------------------------------ probe

    /** Probe every suite binary (PATH lookup + version banner). */
    fun probeAll(): List<SuiteToolAvailability> = AircrackCatalog.tools.map { desc ->
        val path = runner.which(desc.executable)
        if (path == null) {
            SuiteToolAvailability(desc, false, null, null, "${desc.executable} not found on PATH (install the aircrack-ng package)")
        } else {
            // Suite tools print their version banner on --help / -h and exit 0/1.
            val help = runner.run(listOf(desc.executable, "--help"), timeoutMs = 5_000)
            val version = AircrackParser.parseVersion(help.stdout + "\n" + help.stderr)
            SuiteToolAvailability(desc, true, version, path, null)
        }
    }

    fun availability(id: String): SuiteToolAvailability? = probeAll().firstOrNull { it.descriptor.id == id }

    private fun require(id: String): BridgeResult.Failure? {
        val desc = AircrackCatalog.byId(id)
            ?: return BridgeResult.Failure(BridgeErrorCode.INVALID_REQUEST, "unknown suite tool '$id'")
        if (!runner.exists(desc.executable)) {
            return BridgeResult.Failure(BridgeErrorCode.TOOL_MISSING, "${desc.executable} not found on PATH",
                "install the aircrack-ng package (apt install aircrack-ng / pacman -S aircrack-ng / brew install aircrack-ng)")
        }
        return null
    }

    private fun gate(id: String, target: String? = null): BridgeResult.Failure? {
        val desc = AircrackCatalog.byId(id)
            ?: return BridgeResult.Failure(BridgeErrorCode.INVALID_REQUEST, "unknown suite tool '$id'")
        return policy.check(desc.auditClass, desc.executable, target) ?: require(id)
    }

    private fun execFailure(tool: String, stderr: String, timedOut: Boolean): BridgeResult.Failure {
        if (timedOut) return BridgeResult.Failure(BridgeErrorCode.TIMEOUT, "$tool timed out")
        val lower = stderr.lowercase()
        val code = when {
            "permission denied" in lower || "operation not permitted" in lower || "root" in lower -> BridgeErrorCode.PERMISSION_DENIED
            "no such device" in lower || "not found" in lower || "unknown" in lower -> BridgeErrorCode.NOT_FOUND
            "monitor mode" in lower -> BridgeErrorCode.INVALID_REQUEST
            else -> BridgeErrorCode.IO_ERROR
        }
        return BridgeResult.Failure(code, "$tool failed", stderr.trim().ifEmpty { null })
    }

    // --------------------------------------------------------------- airmon-ng

    /** List wireless interfaces and their monitor-mode state. */
    fun monitorInterfaces(): BridgeResult<List<MonitorInterface>> {
        require("airmon-ng")?.let { return it }
        val result = runner.run(listOf("airmon-ng"), timeoutMs = 10_000)
        if (!result.ok && result.stdout.isBlank()) return execFailure("airmon-ng", result.stderr, result.timedOut)
        return AircrackParser.parseInterfaces(result.stdout).asSuccess()
    }

    /** Enable monitor mode (optionally locked to a channel). */
    fun startMonitor(interfaceName: String, channel: Int? = null): BridgeResult<MonitorStartResult> {
        require("airmon-ng")?.let { return it }
        val cmd = buildList {
            add("airmon-ng"); add("start"); add(interfaceName)
            if (channel != null) add(channel.toString())
        }
        val result = runner.run(cmd, timeoutMs = 20_000)
        val parsed = AircrackParser.parseStart(result.stdout + result.stderr, interfaceName)
        if (parsed.monitorInterface == null) {
            return execFailure("airmon-ng start", result.stderr.ifBlank { result.stdout }, result.timedOut)
        }
        return parsed.asSuccess()
    }

    /** Disable monitor mode and restore managed mode. */
    fun stopMonitor(monitorInterface: String): BridgeResult<Unit> {
        require("airmon-ng")?.let { return it }
        val result = runner.run(listOf("airmon-ng", "stop", monitorInterface), timeoutMs = 20_000)
        if (!result.ok && result.stdout.isBlank()) return execFailure("airmon-ng stop", result.stderr, result.timedOut)
        return Unit.asSuccess()
    }

    /** List (or kill) processes that interfere with monitor mode. */
    fun checkInterference(kill: Boolean = false): BridgeResult<List<InterferingProcess>> {
        require("airmon-ng")?.let { return it }
        val cmd = if (kill) listOf("airmon-ng", "check", "kill") else listOf("airmon-ng", "check")
        val result = runner.run(cmd, timeoutMs = 15_000)
        if (!result.ok && result.stdout.isBlank()) return execFailure("airmon-ng check", result.stderr, result.timedOut)
        return AircrackParser.parseCheck(result.stdout).asSuccess()
    }

    // -------------------------------------------------------------- airodump-ng

    /**
     * Bounded passive capture. airodump-ng runs until stopped, so the bridge
     * runs it for [seconds] with `--write-interval 1` and harvests the CSV +
     * pcap when the timer expires. Requires an existing monitor interface.
     */
    fun capture(
        monitorInterface: String,
        seconds: Int = 15,
        channel: Int? = null,
        bssid: String? = null,
        outputPrefix: String? = null
    ): BridgeResult<CaptureResult> {
        require("airodump-ng")?.let { return it }
        require(seconds in 1..3600) { "capture seconds must be 1..3600" }
        workDir.mkdirs()
        val prefix = outputPrefix ?: File(workDir, "capture-${System.currentTimeMillis()}").absolutePath
        val cmd = buildList {
            add("airodump-ng")
            add("--write"); add(prefix)
            add("--write-interval"); add("1")
            add("--output-format"); add("pcap,csv")
            if (channel != null) { add("--channel"); add(channel.toString()) }
            if (bssid != null) { add("--bssid"); add(bssid) }
            add(monitorInterface)
        }
        // The timeout IS the capture duration — airodump never exits on its own.
        val result = runner.run(cmd, timeoutMs = seconds * 1000L + 2_000)
        val csv = File("$prefix-01.csv")
        if (!csv.exists()) {
            return execFailure("airodump-ng", result.stderr.ifBlank { "no capture file produced (monitor interface + root required)" }, false)
        }
        val (networks, clients) = AircrackParser.parseCsv(csv.readText())
        val files = listOf("$prefix-01.csv", "$prefix-01.cap", "$prefix-01.kismet.csv", "$prefix-01.kismet.netxml")
            .filter { File(it).exists() }
        return CaptureResult(monitorInterface, networks, clients, files, result.durationMs).asSuccess()
    }

    // -------------------------------------------------------------- aircrack-ng

    /**
     * Recover a key from a capture. WPA/WPA2 needs [wordlist]; WEP uses the
     * statistical attack (no wordlist). Gated by [AuditPolicy.allowCracking].
     */
    fun crack(
        captureFile: String,
        wordlist: String? = null,
        bssid: String? = null,
        timeoutMs: Long = 120_000
    ): BridgeResult<CrackResult> {
        gate("aircrack-ng", bssid)?.let { return it }
        if (!File(captureFile).exists()) {
            return bridgeFailure(BridgeErrorCode.NOT_FOUND, "capture file not found: $captureFile")
        }
        if (wordlist != null && !File(wordlist).exists()) {
            return bridgeFailure(BridgeErrorCode.NOT_FOUND, "wordlist not found: $wordlist")
        }
        val cmd = buildList {
            add("aircrack-ng")
            if (bssid != null) { add("-b"); add(bssid) }
            if (wordlist != null) { add("-w"); add(wordlist) }
            add(captureFile)
        }
        val result = runner.run(cmd, timeoutMs = timeoutMs)
        if (result.timedOut) return bridgeFailure(BridgeErrorCode.TIMEOUT, "aircrack-ng timed out after ${timeoutMs}ms",
            "longer wordlists need a larger --timeout")
        val parsed = AircrackParser.parseCrack(result.stdout + result.stderr, result.durationMs)
        if (!parsed.keyFound && !result.ok && parsed.packetsRead == null) {
            return execFailure("aircrack-ng", result.stderr.ifBlank { result.stdout }, false)
        }
        return parsed.asSuccess()
    }

    /** Inventory a capture file (targets + handshake/IV counts) without cracking. */
    fun inspect(captureFile: String): BridgeResult<List<AircrackNetwork>> {
        require("aircrack-ng")?.let { return it }
        if (!File(captureFile).exists()) {
            return bridgeFailure(BridgeErrorCode.NOT_FOUND, "capture file not found: $captureFile")
        }
        val result = runner.run(listOf("aircrack-ng", captureFile), timeoutMs = 15_000, stdin = "1\n")
        return AircrackParser.parseTargets(result.stdout + result.stderr).asSuccess()
    }

    // -------------------------------------------------------------- aireplay-ng

    /** Injection capability test (`aireplay-ng --test`). ACTIVE — gated. */
    fun injectionTest(monitorInterface: String, bssid: String? = null): BridgeResult<InjectionResult> {
        gate("aireplay-ng", bssid)?.let { return it }
        val cmd = buildList {
            add("aireplay-ng"); add("--test")
            if (bssid != null) { add("-a"); add(bssid) }
            add(monitorInterface)
        }
        val result = runner.run(cmd, timeoutMs = 30_000)
        return AircrackParser.parseInjection("test", result.stdout + result.stderr).asSuccess()
    }

    /** Deauthentication frames (authorized client-roaming / WIDS testing). ACTIVE — gated. */
    fun deauth(
        monitorInterface: String,
        bssid: String,
        client: String? = null,
        count: Int = 5
    ): BridgeResult<InjectionResult> {
        gate("aireplay-ng", bssid)?.let { return it }
        require(count in 1..1024) { "deauth count must be 1..1024 (0 = infinite is not allowed through the bridge)" }
        val cmd = buildList {
            add("aireplay-ng"); add("--deauth"); add(count.toString())
            add("-a"); add(bssid)
            if (client != null) { add("-c"); add(client) }
            add(monitorInterface)
        }
        val result = runner.run(cmd, timeoutMs = 30_000)
        val parsed = AircrackParser.parseInjection("deauth", result.stdout + result.stderr)
        if (!parsed.success && !result.ok) return execFailure("aireplay-ng", result.stderr.ifBlank { result.stdout }, result.timedOut)
        return parsed.asSuccess()
    }

    /** Fake authentication (`-1 0`). ACTIVE — gated. */
    fun fakeAuth(monitorInterface: String, bssid: String, essid: String? = null): BridgeResult<InjectionResult> {
        gate("aireplay-ng", bssid)?.let { return it }
        val cmd = buildList {
            add("aireplay-ng"); add("-1"); add("0"); add("-a"); add(bssid)
            if (essid != null) { add("-e"); add(essid) }
            add(monitorInterface)
        }
        val result = runner.run(cmd, timeoutMs = 30_000)
        return AircrackParser.parseInjection("fakeauth", result.stdout + result.stderr).asSuccess()
    }

    /** ARP-request replay (`-3`). ACTIVE — gated. */
    fun arpReplay(monitorInterface: String, bssid: String): BridgeResult<InjectionResult> {
        gate("aireplay-ng", bssid)?.let { return it }
        val result = runner.run(listOf("aireplay-ng", "-3", "-a", bssid, monitorInterface), timeoutMs = 30_000)
        return AircrackParser.parseInjection("arp", result.stdout + result.stderr).asSuccess()
    }

    // -------------------------------------------------------------- airdecap-ng

    /** Decrypt a capture with a known WEP hex key or WPA passphrase+SSID. */
    fun decrypt(
        captureFile: String,
        wepKey: String? = null,
        wpaPassphrase: String? = null,
        ssid: String? = null
    ): BridgeResult<DecryptResult> {
        require("airdecap-ng")?.let { return it }
        if (!File(captureFile).exists()) {
            return bridgeFailure(BridgeErrorCode.NOT_FOUND, "capture file not found: $captureFile")
        }
        if (wepKey == null && (wpaPassphrase == null || ssid == null)) {
            return bridgeFailure(BridgeErrorCode.INVALID_REQUEST, "provide wepKey, or wpaPassphrase + ssid")
        }
        val cmd = buildList {
            add("airdecap-ng")
            if (wepKey != null) { add("-w"); add(wepKey) }
            if (wpaPassphrase != null) { add("-p"); add(wpaPassphrase); add("-e"); add(ssid!!) }
            add(captureFile)
        }
        val result = runner.run(cmd, timeoutMs = 60_000)
        if (!result.ok) return execFailure("airdecap-ng", result.stderr.ifBlank { result.stdout }, result.timedOut)
        val out = captureFile.substringBeforeLast('.') + "-dec." + captureFile.substringAfterLast('.', "cap")
        return AircrackParser.parseDecrypt(result.stdout, out.takeIf { File(it).exists() }).asSuccess()
    }

    // ------------------------------------------------------------- capture hygiene

    /** wpaclean — reduce a capture to EAPOL handshakes only. */
    fun cleanCapture(input: String, output: String): BridgeResult<Unit> {
        require("wpaclean")?.let { return it }
        if (!File(input).exists()) return bridgeFailure(BridgeErrorCode.NOT_FOUND, "capture not found: $input")
        val result = runner.run(listOf("wpaclean", output, input), timeoutMs = 60_000)
        if (!result.ok) return execFailure("wpaclean", result.stderr.ifBlank { result.stdout }, result.timedOut)
        return Unit.asSuccess()
    }

    /** airdecloak-ng — strip WEP cloaking frames. */
    fun decloak(input: String, output: String, bssid: String): BridgeResult<Unit> {
        require("airdecloak-ng")?.let { return it }
        if (!File(input).exists()) return bridgeFailure(BridgeErrorCode.NOT_FOUND, "capture not found: $input")
        val result = runner.run(
            listOf("airdecloak-ng", "--infile", input, "--outfile", output, "--bssid", bssid),
            timeoutMs = 60_000
        )
        if (!result.ok) return execFailure("airdecloak-ng", result.stderr.ifBlank { result.stdout }, result.timedOut)
        return Unit.asSuccess()
    }

    // ------------------------------------------------------------- generic runs

    /**
     * Run any catalogued suite tool with raw arguments, gated by its
     * [AuditClass]. This covers the long tail (airbase-ng, airserv-ng,
     * airtun-ng, besside-ng, easside-ng, wesside-ng, tkiptun-ng,
     * packetforge-ng, ivstools, makeivs-ng, …) without a typed wrapper each.
     * Long-running servers are bounded by [timeoutMs]; use the CLI or your
     * own process supervision for indefinite runs.
     */
    fun run(toolId: String, args: List<String>, timeoutMs: Long = 30_000, target: String? = null): BridgeResult<SuiteRunResult> {
        gate(toolId, target)?.let { return it }
        val desc = AircrackCatalog.byId(toolId)!!
        val result = runner.run(listOf(desc.executable) + args, timeoutMs = timeoutMs)
        return SuiteRunResult(toolId, result.exitCode, result.timedOut, result.stdout, result.stderr, result.durationMs).asSuccess()
    }
}
