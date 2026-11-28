package bridger.wifi.cli

import bridger.wifi.core.*
import bridger.wifi.exec.ProcessRunner
import bridger.wifi.tools.aircrack.AircrackSuite
import bridger.wifi.tools.aircrack.AuditPolicy
import bridger.wifi.tools.aircrack.toJson
import bridger.wifi.transport.LinkClient
import bridger.wifi.transport.LinkKey
import bridger.wifi.transport.LinkServer
import bridger.wifi.universal.BridgeConfig
import bridger.wifi.universal.PlatformDetector
import bridger.wifi.universal.UniversalWifiBridge
import bridger.wifi.universal.WifiModuleService
import java.io.File
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/**
 * Unified CLI — one command surface over every bridged WiFi tool.
 *
 *   wifi-bridge tools
 *   wifi-bridge scan --json
 *   wifi-bridge connect --ssid HomeNetwork --password secret123
 *   wifi-bridge serve --demo --host 0.0.0.0 --port 8090
 *   wifi-bridge link-server --port 8091 --key-file bridge.psk
 *   wifi-bridge link-client --host 10.0.0.5 --port 8091 --key-file bridge.psk --method scan
 */
fun main(args: Array<String>) {
    if (args.isEmpty() || args[0] in listOf("help", "--help", "-h")) {
        printHelp()
        return
    }
    val command = args[0]
    val opts = parseOpts(args.drop(1))
    val json = opts.containsKey("json")

    try {
        when (command) {
            "version" -> println("${BridgeVersion.NAME} v${BridgeVersion.VERSION} (wire protocol ${BridgeVersion.WIRE_PROTOCOL_VERSION})")
            "serve" -> serve(opts)
            "link-server" -> linkServer(opts)
            "link-client" -> linkClient(opts, json)
            "aircrack" -> cmdAircrack(args.drop(1), json)
            else -> withBridge(opts) { bridge ->
                when (command) {
                    "tools" -> cmdTools(bridge, json)
                    "scan" -> cmdScan(bridge, opts, json)
                    "status" -> cmdStatus(bridge, opts, json)
                    "interfaces" -> cmdInterfaces(bridge, json)
                    "signal" -> cmdSignal(bridge, opts, json)
                    "connect" -> cmdConnect(bridge, opts, json)
                    "disconnect" -> cmdDisconnect(bridge, opts, json)
                    "radio" -> cmdRadio(bridge, opts, json)
                    "saved" -> cmdSaved(bridge, json)
                    "forget" -> cmdForget(bridge, opts, json)
                    else -> {
                        System.err.println("unknown command: $command")
                        printHelp()
                        exitProcess(2)
                    }
                }
            }
        }
    } catch (e: IllegalArgumentException) {
        System.err.println("!! ${e.message}")
        exitProcess(2)
    } catch (e: Exception) {
        System.err.println("!! ${e.message}")
        exitProcess(1)
    }
}

// ------------------------------------------------------------------ commands

private fun cmdTools(bridge: UniversalWifiBridge, json: Boolean) {
    val tools = bridge.refreshTools()
    if (json) {
        println(Json.write(jsonArray(tools.map { it.toJson() })))
        return
    }
    println("Platform: ${PlatformDetector.current()} — ${PlatformDetector.description()}")
    println()
    println("%-12s %-28s %-10s %-9s %s".format("ID", "TOOL", "STATE", "VERSION", "CAPABILITIES"))
    println("-".repeat(100))
    for (t in tools) {
        val state = if (t.available) "available" else "missing"
        val caps = t.descriptor.capabilities.joinToString(",") { it.name.lowercase() }
        println("%-12s %-28s %-10s %-9s %s".format(
            t.descriptor.id, t.descriptor.displayName.take(28), state, t.version ?: "-", caps))
        if (!t.available && t.reason != null) println("             ↳ ${t.reason}")
    }
}

private fun cmdScan(bridge: UniversalWifiBridge, opts: Map<String, String>, json: Boolean) {
    val request = ScanRequest(
        interfaceName = opts["iface"],
        rescan = !opts.containsKey("no-rescan")
    )
    when (val result = bridge.scan(request)) {
        is BridgeResult.Success -> {
            val outcome = result.value
            if (json) {
                println(Json.write(outcome.toJson()))
                return
            }
            println("%-24s %-10s %-8s %-7s %-18s %s".format("SSID", "SECURITY", "SIGNAL", "CHAN", "BSSID", "TOOL"))
            println("-".repeat(95))
            for (n in outcome.networks) {
                val pct = n.signal?.effectivePercent
                println("%-24s %-10s %-8s %-7s %-18s %s%s".format(
                    n.ssid.ifEmpty { "<hidden>" }.take(24),
                    SecurityClassifier.label(n.security),
                    pct?.let { "$it%" } ?: "-",
                    n.channel?.toString() ?: "-",
                    n.bssid ?: "-",
                    n.sourceTool ?: "-",
                    if (n.inUse) "  ●" else ""
                ))
            }
            println()
            println("${outcome.networks.size} networks · ${outcome.durationMs} ms · via ${outcome.sourceTools.joinToString("+")}")
        }
        is BridgeResult.Failure -> fail(result, json)
    }
}

private fun cmdStatus(bridge: UniversalWifiBridge, opts: Map<String, String>, json: Boolean) {
    when (val result = bridge.status(opts["iface"])) {
        is BridgeResult.Success -> {
            val info = result.value
            if (json) {
                println(Json.write(info?.toJson() ?: JsonValue.Null))
                return
            }
            if (info == null || !info.connected) {
                println("Not connected.")
                return
            }
            println("SSID      : ${info.ssid}")
            println("BSSID     : ${info.bssid ?: "-"}")
            println("Interface : ${info.interfaceName ?: "-"}")
            println("Frequency : ${info.frequencyMhz?.let { "$it MHz (ch ${info.channel})" } ?: "-"}")
            println("Signal    : ${info.signal?.rssiDbm?.let { "$it dBm" } ?: "-"} (${info.signal?.effectivePercent?.let { "$it%" } ?: "-"})")
            println("Link speed: ${info.signal?.linkSpeedMbps?.let { "$it Mbps" } ?: "-"}")
            println("IPv4      : ${info.ipv4 ?: "-"}")
            println("Gateway   : ${info.gateway ?: "-"}")
            println("Security  : ${SecurityClassifier.label(info.security)}")
            println("Source    : ${info.sourceTool ?: "-"}")
        }
        is BridgeResult.Failure -> fail(result, json)
    }
}

private fun cmdInterfaces(bridge: UniversalWifiBridge, json: Boolean) {
    when (val result = bridge.interfaces()) {
        is BridgeResult.Success -> {
            if (json) {
                println(Json.write(jsonArray(result.value.map { it.toJson() })))
                return
            }
            println("%-12s %-19s %-9s %-8s %-16s %s".format("NAME", "MAC", "STATE", "TYPE", "IPv4", "TOOL"))
            println("-".repeat(85))
            for (i in result.value) {
                println("%-12s %-19s %-9s %-8s %-16s %s".format(
                    i.name, i.mac ?: "-", i.state.name.lowercase(), i.type.name.lowercase(), i.ipv4 ?: "-", i.sourceTool ?: "-"))
            }
        }
        is BridgeResult.Failure -> fail(result, json)
    }
}

private fun cmdSignal(bridge: UniversalWifiBridge, opts: Map<String, String>, json: Boolean) {
    when (val result = bridge.signal(opts["iface"])) {
        is BridgeResult.Success -> {
            val s = result.value
            if (json) {
                println(Json.write(s?.toJson() ?: JsonValue.Null))
                return
            }
            if (s == null) { println("No signal data (not connected?)."); return }
            println("RSSI       : ${s.rssiDbm?.let { "$it dBm" } ?: "-"}")
            println("Quality    : ${s.effectivePercent?.let { "$it%" } ?: "-"}")
            println("Noise      : ${s.noiseDbm?.let { "$it dBm" } ?: "-"}")
            println("Link speed : ${s.linkSpeedMbps?.let { "$it Mbps" } ?: "-"}")
            println("TX bitrate : ${s.txBitrateMbps?.let { "$it Mbps" } ?: "-"}")
            println("RX bitrate : ${s.rxBitrateMbps?.let { "$it Mbps" } ?: "-"}")
        }
        is BridgeResult.Failure -> fail(result, json)
    }
}

private fun cmdConnect(bridge: UniversalWifiBridge, opts: Map<String, String>, json: Boolean) {
    val ssid = opts["ssid"] ?: throw IllegalArgumentException("--ssid is required")
    val request = ConnectionRequest(
        ssid = ssid,
        passphrase = opts["password"],
        interfaceName = opts["iface"],
        bssid = opts["bssid"],
        hidden = opts.containsKey("hidden"),
        security = opts["security"]?.let { runCatching { SecurityType.valueOf(it.uppercase()) }.getOrNull() } ?: SecurityType.UNKNOWN
    )
    when (val result = bridge.connect(request)) {
        is BridgeResult.Success -> {
            if (json) println(Json.write(result.value.toJson()))
            else println("Connected to ${result.value.ssid ?: ssid}${result.value.ipv4?.let { " ($it)" } ?: ""} via ${result.value.sourceTool}")
        }
        is BridgeResult.Failure -> fail(result, json)
    }
}

private fun cmdDisconnect(bridge: UniversalWifiBridge, opts: Map<String, String>, json: Boolean) {
    when (val result = bridge.disconnect(opts["iface"])) {
        is BridgeResult.Success -> if (json) println(Json.write(jsonObject("ok" to true))) else println("Disconnected.")
        is BridgeResult.Failure -> fail(result, json)
    }
}

private fun cmdRadio(bridge: UniversalWifiBridge, opts: Map<String, String>, json: Boolean) {
    val arg = opts["state"] ?: opts[""] // positional handled below
    val enabled = when (arg?.lowercase()) {
        "on", "enable", "true" -> true
        "off", "disable", "false" -> false
        null -> {
            when (val result = bridge.radioState()) {
                is BridgeResult.Success -> {
                    if (json) println(Json.write(result.value.toJson())) else println("Radio: ${result.value.name.lowercase()}")
                    return
                }
                is BridgeResult.Failure -> { fail(result, json); return }
            }
        }
        else -> throw IllegalArgumentException("radio expects on|off (got '$arg')")
    }
    when (val result = bridge.setRadio(enabled)) {
        is BridgeResult.Success -> if (json) println(Json.write(result.value.toJson())) else println("Radio: ${result.value.name.lowercase()}")
        is BridgeResult.Failure -> fail(result, json)
    }
}

private fun cmdSaved(bridge: UniversalWifiBridge, json: Boolean) {
    when (val result = bridge.savedNetworks()) {
        is BridgeResult.Success -> {
            if (json) {
                println(Json.write(jsonArray(result.value.map { it.toJson() })))
                return
            }
            if (result.value.isEmpty()) { println("No saved networks."); return }
            for (s in result.value) {
                println("%-28s %-10s auto=%-5s %s".format(s.ssid.take(28), SecurityClassifier.label(s.security), s.autoConnect, s.sourceTool ?: ""))
            }
        }
        is BridgeResult.Failure -> fail(result, json)
    }
}

private fun cmdForget(bridge: UniversalWifiBridge, opts: Map<String, String>, json: Boolean) {
    val ssid = opts["ssid"] ?: throw IllegalArgumentException("--ssid is required")
    when (val result = bridge.forgetNetwork(ssid)) {
        is BridgeResult.Success -> if (json) println(Json.write(jsonObject("ok" to true))) else println("Forgot '$ssid'.")
        is BridgeResult.Failure -> fail(result, json)
    }
}

// ---------------------------------------------------------------- aircrack

/**
 * `wifi-bridge aircrack <subcommand>` — the full aircrack-ng audit suite.
 * Passive operations run freely; cracking and injection need --authorize.
 */
private fun cmdAircrack(args: List<String>, json: Boolean) {
    val sub = args.firstOrNull() ?: throw IllegalArgumentException(
        "aircrack expects a subcommand: tools|monitor|capture|inspect|crack|test|deauth|fakeauth|arp|decrypt|clean|decloak|run"
    )
    // Collect positionals after the subcommand (e.g. `monitor start`, `run airbase-ng …`).
    val rest = args.drop(1)
    val positionals = rest.filter { !it.startsWith("--") }
    val opts = parseOpts(rest)
    val authorized = opts.containsKey("authorize")
    val policy = if (authorized) AuditPolicy.AUTHORIZED else AuditPolicy()
    val suite = AircrackSuite(
        runner = ProcessRunner(useSudo = opts.containsKey("sudo")),
        policy = policy
    )

    fun <T> emit(result: BridgeResult<T>, toJson: (T) -> JsonValue, text: (T) -> String) {
        when (result) {
            is BridgeResult.Success -> if (json) println(Json.write(toJson(result.value))) else println(text(result.value))
            is BridgeResult.Failure -> fail(result, json)
        }
    }

    when (sub) {
        "tools" -> {
            val tools = suite.probeAll()
            if (json) { println(Json.write(jsonArray(tools.map { it.toJson() }))); return }
            println("%-24s %-9s %-10s %-9s %s".format("TOOL", "CLASS", "STATE", "VERSION", "PURPOSE"))
            println("-".repeat(110))
            for (t in tools) {
                println("%-24s %-9s %-10s %-9s %s".format(
                    t.descriptor.id.take(24), t.descriptor.auditClass.name.lowercase(),
                    if (t.available) "available" else "missing", t.version ?: "-", t.descriptor.purpose))
            }
            val n = tools.count { it.available }
            println()
            println("$n/${tools.size} suite tools installed. ACTIVE/CRACKING operations require --authorize.")
        }
        "monitor" -> when (positionals.firstOrNull() ?: "list") {
            "list" -> emit(suite.monitorInterfaces(), { jsonArray(it.map { m -> m.toJson() }) }, { list ->
                list.joinToString("\n") { "%-12s %-8s %-16s %s".format(it.name, it.phy ?: "-", it.driver ?: "-", if (it.monitorMode) "MONITOR" else "managed") }
                    .ifEmpty { "No wireless interfaces reported by airmon-ng." }
            })
            "start" -> {
                val iface = opts["iface"] ?: throw IllegalArgumentException("monitor start needs --iface")
                emit(suite.startMonitor(iface, opts["channel"]?.toIntOrNull()), { it.toJson() },
                    { "Monitor mode: ${it.monitorInterface}${if (it.alreadyEnabled) " (already enabled)" else ""}" })
            }
            "stop" -> {
                val iface = opts["iface"] ?: throw IllegalArgumentException("monitor stop needs --iface")
                emit(suite.stopMonitor(iface), { jsonObject("ok" to true) }, { "Monitor mode stopped on $iface." })
            }
            "check" -> emit(suite.checkInterference(kill = opts.containsKey("kill")), { jsonArray(it.map { p -> p.toJson() }) }, { list ->
                if (list.isEmpty()) "No interfering processes." else
                    "Interfering processes:\n" + list.joinToString("\n") { "  ${it.pid}  ${it.name}" }
            })
            else -> throw IllegalArgumentException("monitor expects list|start|stop|check")
        }
        "capture" -> {
            val iface = opts["iface"] ?: throw IllegalArgumentException("capture needs --iface <monitor interface>")
            emit(
                suite.capture(iface, seconds = opts["seconds"]?.toIntOrNull() ?: 15,
                    channel = opts["channel"]?.toIntOrNull(), bssid = opts["bssid"], outputPrefix = opts["out"]),
                { it.toJson() },
                { cap ->
                    val nets = cap.networks.joinToString("\n") { n ->
                        "%-18s %-24s %-8s %-5s %-7s %s".format(n.bssid, n.ssid.ifEmpty { "<hidden>" }.take(24),
                            n.security.name, n.channel ?: "-", n.powerDbm?.let { "$it dBm" } ?: "-", "${n.beacons} bcns / ${n.ivs} IVs")
                    }
                    "Networks (${cap.networks.size}):\n$nets\n\nClients (${cap.clients.size}):\n" +
                        cap.clients.joinToString("\n") { c ->
                            "  ${c.stationMac}  ${c.packets} pkts  ${c.bssid ?: "(probing)"}  ${c.probedEssids.joinToString(",").ifEmpty { "-" }}"
                        } + "\n\nCapture files: ${cap.captureFiles.joinToString(", ")}"
                }
            )
        }
        "inspect" -> {
            val file = opts["capture"] ?: throw IllegalArgumentException("inspect needs --capture <file>")
            emit(suite.inspect(file), { jsonArray(it.map { n -> n.toJson() }) }, { list ->
                list.joinToString("\n") { "%-18s %-24s %s".format(it.bssid, it.ssid.ifEmpty { "<hidden>" }, it.privacy) }
                    .ifEmpty { "No crackable targets in capture." }
            })
        }
        "crack" -> {
            val file = opts["capture"] ?: throw IllegalArgumentException("crack needs --capture <file>")
            emit(
                suite.crack(file, wordlist = opts["wordlist"], bssid = opts["bssid"],
                    timeoutMs = opts["timeout"]?.toLongOrNull() ?: 120_000),
                { it.toJson() },
                { r ->
                    if (r.keyFound) "KEY FOUND: ${r.key}${r.asciiKey?.let { " (ASCII: $it)" } ?: ""}  [${r.ssid ?: r.bssid ?: "?"}]  ${r.durationMs} ms"
                    else "Key not recovered (${r.packetsRead ?: 0} packets read, ${r.durationMs} ms). Try a larger wordlist."
                }
            )
        }
        "test" -> {
            val iface = opts["iface"] ?: throw IllegalArgumentException("test needs --iface <monitor interface>")
            emit(suite.injectionTest(iface, opts["bssid"]), { it.toJson() },
                { if (it.success) "Injection is working." else "Injection test failed.\n${it.outputTail}" })
        }
        "deauth" -> {
            val iface = opts["iface"] ?: throw IllegalArgumentException("deauth needs --iface")
            val bssid = opts["bssid"] ?: throw IllegalArgumentException("deauth needs --bssid")
            emit(suite.deauth(iface, bssid, client = opts["client"], count = opts["count"]?.toIntOrNull() ?: 5),
                { it.toJson() },
                { "Deauth: sent=${it.sent ?: "?"} acks=${it.acks ?: "?"} success=${it.success}" })
        }
        "fakeauth" -> {
            val iface = opts["iface"] ?: throw IllegalArgumentException("fakeauth needs --iface")
            val bssid = opts["bssid"] ?: throw IllegalArgumentException("fakeauth needs --bssid")
            emit(suite.fakeAuth(iface, bssid, essid = opts["ssid"]), { it.toJson() },
                { "Fake auth: success=${it.success} AID=${it.associationId ?: "-"}" })
        }
        "arp" -> {
            val iface = opts["iface"] ?: throw IllegalArgumentException("arp needs --iface")
            val bssid = opts["bssid"] ?: throw IllegalArgumentException("arp needs --bssid")
            emit(suite.arpReplay(iface, bssid), { it.toJson() },
                { "ARP replay: sent=${it.sent ?: 0} success=${it.success}" })
        }
        "decrypt" -> {
            val file = opts["capture"] ?: throw IllegalArgumentException("decrypt needs --capture <file>")
            emit(suite.decrypt(file, wepKey = opts["wep-key"], wpaPassphrase = opts["password"], ssid = opts["ssid"]),
                { it.toJson() },
                { "Decrypted: ${it.decryptedWpa ?: it.decryptedWep ?: 0} packets → ${it.outputFile ?: "(none)"}" })
        }
        "clean" -> {
            val input = opts["capture"] ?: throw IllegalArgumentException("clean needs --capture <file>")
            val output = opts["out"] ?: throw IllegalArgumentException("clean needs --out <file>")
            emit(suite.cleanCapture(input, output), { jsonObject("ok" to true, "output" to output) },
                { "Handshake-only capture written to $output" })
        }
        "decloak" -> {
            val input = opts["capture"] ?: throw IllegalArgumentException("decloak needs --capture <file>")
            val output = opts["out"] ?: throw IllegalArgumentException("decloak needs --out <file>")
            val bssid = opts["bssid"] ?: throw IllegalArgumentException("decloak needs --bssid")
            emit(suite.decloak(input, output, bssid), { jsonObject("ok" to true, "output" to output) },
                { "Decloaked capture written to $output" })
        }
        "run" -> {
            val tool = positionals.firstOrNull() ?: throw IllegalArgumentException("run needs a suite tool id (see `aircrack tools`)")
            // Everything after the tool id is passed through verbatim, except
            // bridge-level flags (--authorize/--sudo/--json) and valued opts
            // (--timeout/--bssid) which are consumed by the bridge itself.
            val toolArgs = ArrayList<String>()
            var i = rest.indexOf(tool) + 1
            while (i < rest.size) {
                when (val token = rest[i]) {
                    "--authorize", "--sudo", "--json" -> i++
                    "--timeout", "--bssid" -> i += 2
                    else -> { toolArgs.add(token); i++ }
                }
            }
            emit(suite.run(tool, toolArgs, timeoutMs = opts["timeout"]?.toLongOrNull() ?: 30_000, target = opts["bssid"]),
                { it.toJson() },
                { "${it.tool}: exit=${it.exitCode}${if (it.timedOut) " (timed out — bounded run)" else ""}\n${it.stdout}${it.stderr}" })
        }
        else -> throw IllegalArgumentException("unknown aircrack subcommand: $sub")
    }
}

// -------------------------------------------------------------------- serve

private fun serve(opts: Map<String, String>) {
    // Delegate to the daemon entry point with reconstructed flags.
    val args = ArrayList<String>()
    for ((k, v) in opts) {
        if (k == "json") continue
        args.add("--$k")
        if (v != "true") args.add(v)
    }
    bridger.wifi.daemon.main(args.toTypedArray())
}

private fun linkServer(opts: Map<String, String>) {
    val port = opts["port"]?.toIntOrNull() ?: 8091
    val key = readKey(opts)
    val bridge = newBridge(opts)
    val server = LinkServer(port, key, WifiModuleService(bridge), bindAddress = opts["host"] ?: "127.0.0.1")
    server.start()
    bridge.bus.subscribe("wifi.event") { env -> server.broadcastEvent("wifi.event", env.payload) }
    println("Secure module link listening on ${opts["host"] ?: "127.0.0.1"}:$port")
    println("Methods: ${WifiModuleService(bridge).methods().joinToString(", ")}")
    println("PSK (hex): ${key.hex()}")
    Runtime.getRuntime().addShutdownHook(Thread { server.stop(); bridge.close() })
    Thread.currentThread().join()
}

private fun linkClient(opts: Map<String, String>, json: Boolean) {
    val host = opts["host"] ?: "127.0.0.1"
    val port = opts["port"]?.toIntOrNull() ?: 8091
    val method = opts["method"] ?: "ping"
    val key = readKey(opts)
    val params = opts["params"]?.let { Json.parseObject(it) } ?: JsonValue.Obj(emptyMap())
    val client = LinkClient(host, port, key, clientId = opts["client-id"] ?: "wifi-bridge-cli")
    client.connect()
    client.startHeartbeat(2000)
    try {
        val result = client.request(method, params, timeoutMs = opts["timeout"]?.toLongOrNull() ?: 30_000)
            .get(35, TimeUnit.SECONDS)
        if (json) println(Json.write(result))
        else println(Json.write(result))
        println("RTT: ${client.stats.lastRttMicros / 1000.0} ms · session ${client.stats.sessionId}")
    } finally {
        client.close()
    }
}

// ------------------------------------------------------------------ helpers

private fun withBridge(opts: Map<String, String>, block: (UniversalWifiBridge) -> Unit) {
    val bridge = newBridge(opts)
    try {
        block(bridge)
    } finally {
        bridge.close()
    }
}

private fun newBridge(opts: Map<String, String>): UniversalWifiBridge =
    UniversalWifiBridge.create(BridgeConfig(
        useSudo = opts.containsKey("sudo"),
        defaultInterface = opts["iface"],
        mergeScans = opts.containsKey("merge-scans"),
        includeSimulator = opts.containsKey("demo"),
        commandTimeoutMs = opts["timeout"]?.toLongOrNull() ?: 15_000
    ))

private fun readKey(opts: Map<String, String>): LinkKey = when {
    opts["key-file"] != null -> LinkKey.fromHex(File(opts["key-file"]!!).readText().trim())
    opts["passphrase"] != null -> LinkKey.fromPassphrase(opts["passphrase"]!!)
    opts["key"] != null -> LinkKey.fromHex(opts["key"]!!)
    else -> throw IllegalArgumentException("provide --key-file, --key or --passphrase for the secure link")
}

private fun fail(result: BridgeResult.Failure, json: Boolean) {
    if (json) {
        println(Json.write(jsonObject("ok" to false, "error" to result.error.name, "message" to result.message, "detail" to result.detail)))
    } else {
        System.err.println("!! [${result.error}] ${result.message}")
        if (result.detail != null) System.err.println("   ${result.detail}")
    }
    exitProcess(1)
}

private fun parseOpts(args: List<String>): Map<String, String> {
    val opts = LinkedHashMap<String, String>()
    var i = 0
    while (i < args.size) {
        val arg = args[i]
        if (arg.startsWith("--")) {
            val key = arg.removePrefix("--")
            val next = args.getOrNull(i + 1)
            if (next != null && !next.startsWith("--")) {
                opts[key] = next
                i += 2
            } else {
                opts[key] = "true"
                i++
            }
        } else {
            // positional (e.g. `radio on`)
            if (!opts.containsKey("")) opts[""] = arg
            i++
        }
    }
    return opts
}

private fun printHelp() {
    println("""
        ${BridgeVersion.NAME} v${BridgeVersion.VERSION} — universal WiFi bridge CLI

        Usage: wifi-bridge <command> [options]

        Commands:
          tools                     Probe every bridged tool on this platform
          scan                      Scan nearby networks
          status                    Current association details
          interfaces                Local WiFi interfaces
          signal                    Live signal metrics
          connect --ssid S          Associate with a network
                  [--password P] [--iface I] [--bssid B] [--hidden] [--security TYPE]
          disconnect [--iface I]    Disassociate
          radio [on|off]            Show or toggle the WiFi radio
          saved                     Stored network profiles
          forget --ssid S           Remove a stored profile
          serve [daemon options]    Run the HTTP/SSE daemon + web dashboard
          link-server --port P      Serve the secure module link (AES-256-GCM)
          link-client --host H --port P --method M [--params JSON]
          aircrack <subcommand>     Full aircrack-ng audit suite (see below)
          version                   Print version
          help                      This help

        Aircrack-ng subcommands (audit your own networks only):
          aircrack tools                          Probe all 22 suite binaries
          aircrack monitor list|start|stop|check  Monitor-mode control (--iface, --channel, --kill)
          aircrack capture --iface mon0           Bounded passive capture (--seconds, --channel, --bssid, --out)
          aircrack inspect --capture f.cap        List targets/handshakes in a capture
          aircrack crack --capture f.cap          Key recovery (--wordlist, --bssid) — needs --authorize
          aircrack test --iface mon0              Injection test — needs --authorize
          aircrack deauth --iface mon0 --bssid B  Deauth frames (--client, --count) — needs --authorize
          aircrack fakeauth --iface mon0 --bssid B  Fake authentication — needs --authorize
          aircrack arp --iface mon0 --bssid B     ARP replay — needs --authorize
          aircrack decrypt --capture f.cap        airdecap-ng (--wep-key | --password + --ssid)
          aircrack clean --capture f.cap --out o.cap    wpaclean handshake extraction
          aircrack decloak --capture f.cap --out o.cap --bssid B
          aircrack run <tool> [args…]             Any other suite tool, class-gated (--authorize)

        Global options:
          --json                    Machine-readable JSON output
          --demo                    Use the simulated backend (no real radio)
          --sudo                    Prefix privileged commands with sudo -n
          --iface I                 Default interface
          --merge-scans             Aggregate scans from all tools
          --timeout MS              Command timeout

        Secure link options:
          --key-file PATH           Hex PSK file (32 bytes)
          --key HEX                 Inline hex PSK
          --passphrase PW           Derive PSK via PBKDF2

        Examples:
          wifi-bridge tools
          wifi-bridge scan --json
          wifi-bridge connect --ssid HomeNetwork --password secret123
          wifi-bridge serve --demo --host 0.0.0.0 --port 8090
          wifi-bridge link-server --port 8091 --passphrase "correct horse battery staple"
          wifi-bridge link-client --port 8091 --passphrase "correct horse battery staple" --method scan
    """.trimIndent())
}
