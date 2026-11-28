package bridger.wifi.tools.aircrack

import bridger.wifi.core.SecurityType

/**
 * Pure parsers for aircrack-ng suite output. No processes, no I/O — every
 * function is exercised against captured fixtures in bridge-tests.
 */
object AircrackParser {

    private val MAC = Regex("^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")

    // ------------------------------------------------------------ airodump CSV

    /**
     * Parse the airodump-ng `--write` CSV file (network section + station
     * section). Handles ESSIDs containing commas (airodump does not quote
     * them — the ESSID is everything between field 13 and the trailing Key
     * field) and hidden networks (empty ESSID).
     */
    fun parseCsv(csv: String): Pair<List<AircrackNetwork>, List<AircrackClient>> {
        val networks = ArrayList<AircrackNetwork>()
        val clients = ArrayList<AircrackClient>()
        var section = 0 // 0 = networks, 1 = stations
        for (raw in csv.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            if (line.startsWith("Station MAC,")) { section = 1; continue }
            if (line.startsWith("BSSID,")) { section = 0; continue }
            val rawParts = line.split(",")
            val parts = rawParts.map { it.trim() }
            if (section == 0) {
                if (parts.size < 15 || !MAC.matches(parts[0])) continue
                // Fields: 0 BSSID, 1 first, 2 last, 3 channel, 4 speed,
                // 5 privacy, 6 cipher, 7 auth, 8 power, 9 beacons, 10 IV,
                // 11 LAN IP, 12 ID-length, 13..n-2 ESSID, n-1 Key.
                // Rejoin the RAW (untrimmed) ESSID pieces so "Cafe, Guest WiFi"
                // keeps its internal spacing.
                val essid = rawParts.subList(13, rawParts.size - 1).joinToString(",").trim()
                networks.add(
                    AircrackNetwork(
                        bssid = parts[0].uppercase(),
                        ssid = essid,
                        channel = parts[3].toIntOrNull()?.takeIf { it > 0 },
                        speedMbps = parts[4].toIntOrNull()?.takeIf { it > 0 },
                        privacy = parts[5],
                        cipher = parts[6],
                        authentication = parts[7],
                        powerDbm = parts[8].toIntOrNull()?.takeIf { it < 0 },
                        beacons = parts[9].toLongOrNull() ?: 0,
                        ivs = parts[10].toLongOrNull() ?: 0,
                        lanIp = parts[11].takeIf { it.isNotBlank() && it.any { c -> c.isDigit() } && !it.startsWith("0.  0.") },
                        firstSeen = parts[1].ifEmpty { null },
                        lastSeen = parts[2].ifEmpty { null }
                    )
                )
            } else {
                if (parts.size < 7 || !MAC.matches(parts[0])) continue
                // 0 MAC, 1 first, 2 last, 3 power, 4 packets, 5 BSSID, 6.. probed ESSIDs
                val bssid = parts[5].takeIf { MAC.matches(it) }?.uppercase()
                val probed = parts.subList(6, parts.size).joinToString(",")
                    .split(",").map { it.trim() }.filter { it.isNotEmpty() }
                clients.add(
                    AircrackClient(
                        stationMac = parts[0].uppercase(),
                        powerDbm = parts[3].toIntOrNull()?.takeIf { it < 0 },
                        packets = parts[4].toLongOrNull() ?: 0,
                        bssid = bssid,
                        probedEssids = probed,
                        firstSeen = parts[1].ifEmpty { null },
                        lastSeen = parts[2].ifEmpty { null }
                    )
                )
            }
        }
        return networks to clients
    }

    /** Channel number → centre frequency (2.4 + 5 GHz; 6 GHz ambiguous in CSV). */
    fun channelToFrequency(channel: Int): Int? = when (channel) {
        in 1..13 -> 2407 + channel * 5
        14 -> 2484
        in 32..177 -> 5000 + channel * 5
        else -> null
    }

    /** Normalise the airodump Privacy/Cipher/Auth triple. */
    fun securityFrom(privacy: String, cipher: String, auth: String): SecurityType {
        val p = privacy.uppercase()
        val c = cipher.uppercase()
        val a = auth.uppercase()
        return when {
            "OWE" in p || "OWE" in c || "OWE" in a -> SecurityType.OWE
            "OPN" in p || p == "OPEN" || (p.isEmpty() && c.isEmpty() && a.isEmpty()) -> SecurityType.OPEN
            "WEP" in p -> SecurityType.WEP
            "SAE" in a -> SecurityType.WPA3_SAE
            "MGT" in a || "EAP" in a || "802.1X" in a -> when {
                "WPA3" in p -> SecurityType.WPA3_EAP
                "WPA2" in p -> SecurityType.WPA2_EAP
                else -> SecurityType.WPA_EAP
            }
            "WPA3" in p -> SecurityType.WPA3_SAE
            "WPA2" in p -> SecurityType.WPA2_PSK
            "WPA" in p -> SecurityType.WPA_PSK
            "PSK" in a -> SecurityType.WPA2_PSK
            else -> SecurityType.UNKNOWN
        }
    }

    // ------------------------------------------------------------- airmon-ng

    /**
     * Parse `airmon-ng` interface listing. Modern format is tab/space
     * separated `PHY Interface Driver Chipset`; the legacy format is
     * `Interface Chipset Driver` with `(monitor mode enabled)` annotations.
     */
    fun parseInterfaces(output: String): List<MonitorInterface> {
        val result = LinkedHashMap<String, MonitorInterface>()
        var lastName: String? = null
        for (raw in output.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            if (line.contains("(monitor mode enabled") || line.contains("monitor mode vif enabled")) {
                // Legacy annotation applies to the previous interface row.
                val name = lastName
                if (name != null) result[name] = result[name]!!.copy(monitorMode = true)
                // Modern: "monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon"
                Regex("on \\[phy\\d+](\\S+)").find(line)?.groupValues?.get(1)?.let { mon ->
                    result[mon] = (result[mon] ?: MonitorInterface(name = mon)).copy(monitorMode = true)
                }
                continue
            }
            val header = line.lowercase()
            if (header.startsWith("phy\t") || header.startsWith("phy ") ||
                header.startsWith("interface\t") || header.startsWith("interface ")) continue
            val parts = line.split(Regex("\\t+|\\s{2,}")).map { it.trim() }.filter { it.isNotEmpty() }
            if (parts.isEmpty()) continue
            when {
                parts[0].startsWith("phy") && parts.size >= 2 && isIfaceName(parts[1]) -> {
                    val name = parts[1]
                    lastName = name
                    result[name] = MonitorInterface(
                        name = name,
                        phy = parts[0],
                        driver = parts.getOrNull(2),
                        chipset = parts.getOrNull(3),
                        monitorMode = name.endsWith("mon") || name.contains("mon.")
                    )
                }
                isIfaceName(parts[0]) -> {
                    val name = parts[0]
                    lastName = name
                    // Legacy: Interface Chipset Driver(- [phyX])
                    val driverRaw = parts.getOrNull(2) ?: parts.getOrNull(1)
                    val phy = driverRaw?.let { Regex("\\[(phy\\d+)]").find(it)?.groupValues?.get(1) }
                    result[name] = MonitorInterface(
                        name = name,
                        phy = phy,
                        driver = driverRaw?.substringBefore(" -")?.trim(),
                        chipset = if (parts.size >= 3) parts.getOrNull(1) else null,
                        monitorMode = name.endsWith("mon")
                    )
                }
            }
        }
        return result.values.toList()
    }

    private fun isIfaceName(s: String): Boolean =
        s.matches(Regex("[a-zA-Z][a-zA-Z0-9._-]{0,14}")) &&
            s.lowercase() !in setOf("phy", "interface", "driver", "chipset", "pid", "name")

    /** Parse `airmon-ng start <iface> [channel]` output. */
    fun parseStart(output: String, requested: String): MonitorStartResult {
        val messages = output.lineSequence().map { it.trim() }
            .filter { it.startsWith("(") || it.contains("monitor mode") || it.contains("ERROR") }
            .toList()
        val already = output.contains("monitor mode already enabled", ignoreCase = true)
        // Modern: "(monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon)"
        val modern = Regex("on \\[(phy\\d+)]([A-Za-z0-9._-]+)\\)").find(output)?.groupValues?.get(2)
        // Legacy: "(monitor mode enabled on mon0)" / "(monitor mode enabled)"
        val legacy = Regex("monitor mode enabled on ([A-Za-z0-9._-]+)\\)").find(output)?.groupValues?.get(1)
        val monitorIface = modern ?: legacy ?: if (already || output.contains("(monitor mode enabled)")) requested else null
        return MonitorStartResult(requested, monitorIface, already, messages)
    }

    /** Parse `airmon-ng check` — PIDs that fight monitor mode. */
    fun parseCheck(output: String): List<InterferingProcess> {
        val result = ArrayList<InterferingProcess>()
        for (raw in output.lineSequence()) {
            val m = Regex("^\\s*(\\d+)\\s+(\\S+)\\s*$").find(raw) ?: continue
            val pid = m.groupValues[1].toIntOrNull() ?: continue
            result.add(InterferingProcess(pid, m.groupValues[2]))
        }
        return result
    }

    // ------------------------------------------------------------ aircrack-ng

    /** Parse a completed aircrack-ng run (WEP hex/ASCII or WPA passphrase). */
    fun parseCrack(output: String, durationMs: Long): CrackResult {
        val found = output.contains("KEY FOUND!")
        // WPA:  KEY FOUND! [ password123 ]
        // WEP:  KEY FOUND! [ 31:32:33:34:35 ] (ASCII: 12345 )
        val keyMatch = Regex("KEY FOUND!\\s*\\[\\s*([^\\]]+?)\\s*]").find(output)
        val rawKey = keyMatch?.groupValues?.get(1)?.trim()
        val ascii = Regex("\\(ASCII:\\s*([^)]+?)\\s*\\)").find(output)?.groupValues?.get(1)
        val isWepHex = rawKey != null && rawKey.matches(Regex("[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2})+"))
        val bssid = Regex("^\\s*\\d+\\s+([0-9A-Fa-f:]{17})\\s+(.*?)\\s{2,}(WPA[^\\n]*|WEP[^\\n]*)$", RegexOption.MULTILINE)
            .find(output)
        val packets = Regex("Read\\s+([\\d,]+)\\s+packets").find(output)?.groupValues?.get(1)?.replace(",", "")?.toLongOrNull()
        return CrackResult(
            keyFound = found,
            key = rawKey?.let { if (isWepHex) it.replace(":", "") else it },
            asciiKey = ascii,
            bssid = bssid?.groupValues?.get(1)?.uppercase(),
            ssid = bssid?.groupValues?.get(2)?.trim()?.ifEmpty { null },
            encryption = bssid?.groupValues?.get(3)?.trim(),
            packetsRead = packets,
            durationMs = durationMs,
            outputTail = output.lines().filter { it.isNotBlank() }.takeLast(12).joinToString("\n")
        )
    }

    /** Parse the aircrack-ng target selection table (capture inventory). */
    fun parseTargets(output: String): List<AircrackNetwork> {
        val result = ArrayList<AircrackNetwork>()
        val row = Regex("^\\s*\\d+\\s+([0-9A-Fa-f:]{17})\\s+(.*?)\\s{2,}(WPA[^\\n]*|WEP[^\\n]*|None[^\\n]*)$", RegexOption.MULTILINE)
        for (m in row.findAll(output)) {
            val enc = m.groupValues[3].trim()
            result.add(
                AircrackNetwork(
                    bssid = m.groupValues[1].uppercase(),
                    ssid = m.groupValues[2].trim(),
                    channel = null, speedMbps = null,
                    privacy = when {
                        enc.startsWith("WPA") -> enc.substringBefore(" (")
                        enc.startsWith("WEP") -> "WEP"
                        else -> "OPN"
                    },
                    cipher = "", authentication = "",
                    powerDbm = null,
                    beacons = 0,
                    ivs = Regex("\\((\\d+) IVs?\\)").find(enc)?.groupValues?.get(1)?.toLongOrNull() ?: 0,
                    lanIp = null, firstSeen = null, lastSeen = null
                )
            )
        }
        return result
    }

    // ------------------------------------------------------------ aireplay-ng

    /** Parse aireplay-ng injection results (deauth / fakeauth / ARP / test). */
    fun parseInjection(operation: String, output: String): InjectionResult {
        val acks = Regex("\\[\\s*\\d+\\|\\s*(\\d+)\\s+ACKs?]").find(output)?.groupValues?.get(1)?.toIntOrNull()
        val sentDeauth = Regex("Sending\\s+(\\d+)\\s+directed DeAuth").find(output)?.groupValues?.get(1)?.toIntOrNull()
        val sentArp = Regex("sent\\s+(\\d+)\\s+packets").find(output)?.groupValues?.get(1)?.toIntOrNull()
        val aid = Regex("Association successful.*\\(AID:\\s*(\\d+)\\)").find(output)?.groupValues?.get(1)?.toIntOrNull()
        val success = when (operation) {
            "test" -> output.contains("Injection is working!")
            "fakeauth" -> output.contains("Association successful")
            "deauth" -> sentDeauth != null
            "arp" -> (sentArp ?: 0) > 0
            else -> output.contains("Injection is working!") || (acks ?: 0) > 0
        }
        return InjectionResult(
            operation = operation,
            success = success,
            sent = sentDeauth ?: sentArp,
            acks = acks,
            associationId = aid,
            outputTail = output.lines().filter { it.isNotBlank() }.takeLast(10).joinToString("\n")
        )
    }

    // ------------------------------------------------------------ airdecap-ng

    fun parseDecrypt(output: String, outputFile: String?): DecryptResult {
        fun num(label: String): Long? =
            Regex("$label\\s+(\\d+)").find(output)?.groupValues?.get(1)?.toLongOrNull()
        return DecryptResult(
            packetsRead = num("Total number of packets read"),
            decryptedWep = num("Number of decrypted WEP\\s+packets"),
            decryptedWpa = num("Number of decrypted WPA\\s+packets"),
            outputFile = outputFile,
            outputTail = output.lines().filter { it.isNotBlank() }.takeLast(10).joinToString("\n")
        )
    }

    // ---------------------------------------------------------------- version

    /** Suite binaries print e.g. "Aircrack-ng 1.7  - (C) 2006-2022 …". */
    fun parseVersion(output: String): String? =
        Regex("(?i)(?:aircrack|airodump|aireplay|airmon|airbase|airdecap|airserv|airtun|besside|easside|wesside|tkiptun|packetforge|wpaclean|makeivs|ivstools|buddy|airdecloak|airgraph)-ng\\s+v?([0-9][0-9A-Za-z.\\-]*)")
            .find(output)?.groupValues?.get(1)
}
