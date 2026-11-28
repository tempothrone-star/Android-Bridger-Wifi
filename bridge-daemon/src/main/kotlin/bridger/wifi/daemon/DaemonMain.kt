package bridger.wifi.daemon

import bridger.wifi.core.BridgeVersion
import bridger.wifi.transport.LinkKey
import bridger.wifi.universal.BridgeConfig
import bridger.wifi.universal.PlatformDetector
import bridger.wifi.universal.UniversalWifiBridge
import java.io.File
import kotlin.system.exitProcess

/**
 * Daemon entry point.
 *
 *   DaemonMainKt --demo --host 0.0.0.0 --port 8090
 *   DaemonMainKt --port 8090 --sudo
 *   DaemonMainKt --host 0.0.0.0 --token <hex> --link-port 8091 --key-file bridge.psk
 */
fun main(args: Array<String>) {
    val opts = parseArgs(args)
    if (opts.containsKey("help")) {
        printHelp()
        return
    }

    val demo = opts.containsKey("demo")
    val host = opts["host"] ?: "127.0.0.1"
    val port = opts["port"]?.toIntOrNull() ?: 8090
    val pollMs = opts["poll-ms"]?.toLongOrNull() ?: 5_000

    val config = BridgeConfig(
        useSudo = opts.containsKey("sudo"),
        defaultInterface = opts["iface"],
        mergeScans = opts.containsKey("merge-scans"),
        includeSimulator = demo,
        commandTimeoutMs = opts["timeout"]?.toLongOrNull() ?: 15_000
    )
    val bridge = UniversalWifiBridge.create(config)

    val linkPort = opts["link-port"]?.toIntOrNull()
    val linkKey = when {
        opts["key-file"] != null -> LinkKey.fromHex(File(opts["key-file"]!!).readText().trim())
        opts["passphrase"] != null -> LinkKey.fromPassphrase(opts["passphrase"]!!)
        linkPort != null -> LinkKey.generate().also {
            println(">> generated link key (share out-of-band): ${it.hex()}")
        }
        else -> null
    }

    val daemon = try {
        BridgeDaemon(
            bridge = bridge,
            host = host,
            port = port,
            demo = demo,
            token = opts["token"],
            linkPort = linkPort,
            linkKey = linkKey,
            pollIntervalMs = pollMs
        )
    } catch (e: IllegalArgumentException) {
        System.err.println("!! ${e.message}")
        exitProcess(2)
    }

    val actualPort = daemon.start()
    println("════════════════════════════════════════════════════════════")
    println("  ${BridgeVersion.NAME} v${BridgeVersion.VERSION}")
    println("  platform : ${PlatformDetector.current()} — ${PlatformDetector.description()}")
    println("  mode     : ${if (demo) "DEMO (simulated data, no real radio access)" else "LIVE"}")
    println("  dashboard: http://$host:$actualPort/")
    if (daemon.token != null) println("  api token: ${daemon.token}")
    if (linkPort != null) println("  secure link: $host:$linkPort (AES-256-GCM, PSK handshake)")
    println("════════════════════════════════════════════════════════════")

    Runtime.getRuntime().addShutdownHook(Thread {
        println(">> shutting down")
        daemon.stop()
        bridge.close()
    })

    // Park the main thread; daemon threads serve requests.
    Thread.currentThread().join()
}

private fun parseArgs(args: Array<String>): Map<String, String> {
    val opts = HashMap<String, String>()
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
            i++
        }
    }
    return opts
}

private fun printHelp() {
    println("""
        ${BridgeVersion.NAME} daemon v${BridgeVersion.VERSION}

        Usage: DaemonMainKt [options]

          --host <addr>       Bind address (default 127.0.0.1)
          --port <port>       HTTP port (default 8090)
          --demo              Simulated backend + open UI (no real radio access)
          --token <hex>       Bearer token for non-loopback live mode
          --sudo              Prefix privileged Linux commands with sudo -n
          --iface <name>      Default interface (wlan0 / en0 / Wi-Fi)
          --merge-scans       Aggregate scans from every available tool
          --poll-ms <ms>      Status/signal poll interval (default 5000, 0=off)
          --timeout <ms>      External command timeout (default 15000)
          --link-port <port>  Also serve the secure module link (AES-256-GCM)
          --key-file <path>   Hex PSK file for the secure link
          --passphrase <pw>   Derive the link PSK from a passphrase
          --help              This help
    """.trimIndent())
}
