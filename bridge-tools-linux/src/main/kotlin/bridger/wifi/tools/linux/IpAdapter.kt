package bridger.wifi.tools.linux

import bridger.wifi.core.*
import bridger.wifi.exec.*
import java.io.File

/**
 * iproute2 bridge via `ip` — authoritative interface inventory and addressing.
 * WiFi interfaces are identified through sysfs (`/sys/class/net/<if>/phy80211`
 * or `wireless`), which works for every driver. JSON output (`ip -j`) is used
 * when available, with a text fallback for older iproute2.
 */
class IpAdapter(
    private val runner: ProcessRunner = ProcessRunner(),
    private val isWifiInterface: (String) -> Boolean = { name ->
        File("/sys/class/net/$name/phy80211").exists() || File("/sys/class/net/$name/wireless").exists()
    }
) : BaseWifiToolAdapter() {

    override val descriptor = ToolDescriptor(
        id = "ip",
        displayName = "iproute2 (ip)",
        family = "iproute2",
        platforms = setOf(Platform.LINUX),
        capabilities = setOf(Capability.INTERFACES),
        executable = "ip",
        priority = 50,
        notes = "Interface inventory + addressing; WiFi detection via sysfs."
    )

    override fun probe(): ToolAvailability {
        val t0 = System.nanoTime()
        val path = runner.which("ip")
            ?: return ToolAvailability(descriptor, false, reason = "ip not found on PATH",
                probeDurationMs = (System.nanoTime() - t0) / 1_000_000)
        val version = runner.run(listOf("ip", "-V"), timeoutMs = 5_000)
        val versionString = if (version.ok) Regex("iproute2-?([\\w.]+)").find(version.stdout)?.groupValues?.get(1) else null
        return ToolAvailability(
            descriptor, version.ok, versionString, path,
            reason = if (version.ok) null else "ip not usable",
            probeDurationMs = (System.nanoTime() - t0) / 1_000_000
        )
    }

    override fun interfaces(): BridgeResult<List<WifiInterface>> {
        val linkResult = runner.run(listOf("ip", "-j", "link", "show"), timeoutMs = 8_000)
        val links: List<WifiInterface> = if (linkResult.ok && linkResult.stdout.trimStart().startsWith("[")) {
            IpParser.parseJsonLinks(linkResult.stdout, descriptor.id)
        } else {
            val text = runner.run(listOf("ip", "link", "show"), timeoutMs = 8_000)
            if (!text.ok) return bridgeFailure(BridgeErrorCode.IO_ERROR, "ip link show failed", text.stderr.trim())
            IpParser.parseTextLinks(text.stdout, descriptor.id)
        }
        val wifi = links.filter { isWifiInterface(it.name) }
        if (wifi.isEmpty()) return wifi.asSuccess()

        // Enrich with addresses.
        val addrResult = runner.run(listOf("ip", "-j", "addr", "show"), timeoutMs = 8_000)
        val addresses: Map<String, Pair<String?, String?>> = if (addrResult.ok && addrResult.stdout.trimStart().startsWith("[")) {
            IpParser.parseJsonAddresses(addrResult.stdout)
        } else {
            val text = runner.run(listOf("ip", "addr", "show"), timeoutMs = 8_000)
            if (text.ok) IpParser.parseTextAddresses(text.stdout) else emptyMap()
        }
        return wifi.map { iface ->
            val addr = addresses[iface.name]
            iface.copy(ipv4 = addr?.first, ipv6 = addr?.second)
        }.asSuccess()
    }
}

/** Pure `ip` parsers (JSON + text fallback). */
object IpParser {

    fun parseJsonLinks(output: String, sourceTool: String = "ip"): List<WifiInterface> {
        val arr = Json.parse(output) as? JsonValue.Arr ?: return emptyList()
        return arr.objects().mapNotNull { obj ->
            val name = obj.string("ifname") ?: return@mapNotNull null
            val flags = obj.arr("flags")?.items?.mapNotNull { (it as? JsonValue.Str)?.value } ?: emptyList()
            val operstate = obj.string("operstate") ?: "UNKNOWN"
            WifiInterface(
                name = name,
                mac = Identifiers.normalizeMac(obj.string("address")),
                type = if (obj.string("link_type") == "ether") InterfaceType.STATION else InterfaceType.UNKNOWN,
                state = when {
                    operstate.equals("UP", true) || "LOWER_UP" in flags -> InterfaceState.UP
                    operstate.equals("DOWN", true) -> InterfaceState.DOWN
                    operstate.equals("DORMANT", true) -> InterfaceState.DORMANT
                    else -> InterfaceState.UNKNOWN
                },
                sourceTool = sourceTool
            )
        }
    }

    fun parseJsonAddresses(output: String): Map<String, Pair<String?, String?>> {
        val arr = Json.parse(output) as? JsonValue.Arr ?: return emptyMap()
        val result = HashMap<String, Pair<String?, String?>>()
        for (obj in arr.objects()) {
            val name = obj.string("ifname") ?: continue
            var v4: String? = null
            var v6: String? = null
            for (addr in obj.arr("addr_info")?.objects() ?: emptyList()) {
                when (addr.string("family")) {
                    "inet" -> if (v4 == null) v4 = addr.string("local")
                    "inet6" -> if (v6 == null) v6 = addr.string("local")
                }
            }
            result[name] = v4 to v6
        }
        return result
    }

    fun parseTextLinks(output: String, sourceTool: String = "ip"): List<WifiInterface> {
        val interfaces = ArrayList<WifiInterface>()
        var current: WifiInterface? = null
        for (line in output.lineSequence()) {
            val header = Regex("^\\d+: ([^:]+): <([^>]*)>").find(line)
            if (header != null) {
                current?.let { interfaces.add(it) }
                val name = header.groupValues[1].trim().substringBefore('@')
                val flags = header.groupValues[2].split(',')
                current = WifiInterface(
                    name = name,
                    state = if ("LOWER_UP" in flags || "UP" in flags) InterfaceState.UP else InterfaceState.DOWN,
                    type = InterfaceType.STATION,
                    sourceTool = sourceTool
                )
            } else if (current != null && line.trim().startsWith("link/ether")) {
                val mac = Regex("link/ether ([0-9a-fA-F:]{17})").find(line)?.groupValues?.get(1)
                current = current!!.copy(mac = Identifiers.normalizeMac(mac))
            }
        }
        current?.let { interfaces.add(it) }
        return interfaces
    }

    fun parseTextAddresses(output: String): Map<String, Pair<String?, String?>> {
        val result = HashMap<String, Pair<String?, String?>>()
        var currentName: String? = null
        for (line in output.lineSequence()) {
            val header = Regex("^\\d+: ([^:]+):").find(line)
            if (header != null) {
                currentName = header.groupValues[1].trim().substringBefore('@')
                continue
            }
            val name = currentName ?: continue
            val v4 = Regex("inet (\\d+\\.\\d+\\.\\d+\\.\\d+)").find(line)?.groupValues?.get(1)
            val v6 = Regex("inet6 ([0-9a-fA-F:]+)").find(line)?.groupValues?.get(1)
            if (v4 != null || v6 != null) {
                val existing = result[name] ?: (null to null)
                result[name] = (existing.first ?: v4) to (existing.second ?: v6)
            }
        }
        return result
    }
}
