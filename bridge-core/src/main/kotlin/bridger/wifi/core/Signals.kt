package bridger.wifi.core

/** Shared radio / signal math used by every adapter and the dashboard. */
object SignalMath {

    /**
     * Convert RSSI (dBm) to a 0..100 quality percentage using the common
     * linear mapping (-100 dBm → 0 %, -50 dBm → 100 %).
     */
    fun rssiToPercent(rssiDbm: Int): Int =
        ((rssiDbm + 100) * 2).coerceIn(0, 100)

    /** Map a frequency in MHz to its 802.11 channel number. */
    fun frequencyToChannel(freqMhz: Int): Int? = when {
        freqMhz == 2484 -> 14
        freqMhz in 2412..2472 -> (freqMhz - 2407) / 5
        freqMhz in 5160..5885 -> (freqMhz - 5000) / 5
        freqMhz in 5955..7115 -> (freqMhz - 5950) / 5
        else -> null
    }

    /** Coarse 0..5 bar representation for UIs. */
    fun rssiToBars(rssiDbm: Int?): Int = when {
        rssiDbm == null -> 0
        rssiDbm >= -55 -> 5
        rssiDbm >= -65 -> 4
        rssiDbm >= -75 -> 3
        rssiDbm >= -85 -> 2
        else -> 1
    }
}

/** Helpers for normalising identifiers reported by different tools. */
object Identifiers {

    private val MAC_REGEX = Regex("^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")

    fun normalizeMac(mac: String?): String? {
        if (mac.isNullOrBlank()) return null
        val cleaned = mac.trim().replace('-', ':').uppercase()
        return if (MAC_REGEX.matches(cleaned)) cleaned else null
    }

    /**
     * Decode SSIDs escaped by CLI tools. nmcli escapes `\:` and `\\`;
     * iw prints hex escapes such as `\x00` for non-printable bytes.
     */
    fun unescapeSsid(raw: String): String {
        if ('\\' !in raw) return raw
        val sb = StringBuilder(raw.length)
        var i = 0
        while (i < raw.length) {
            val c = raw[i]
            if (c == '\\' && i + 1 < raw.length) {
                when (val next = raw[i + 1]) {
                    '\\' -> { sb.append('\\'); i += 2 }
                    ':' -> { sb.append(':'); i += 2 }
                    'x' -> {
                        if (i + 3 < raw.length) {
                            val hex = raw.substring(i + 2, i + 4)
                            val code = hex.toIntOrNull(16)
                            if (code != null) {
                                sb.append(code.toChar()); i += 4
                            } else { sb.append(next); i += 2 }
                        } else { sb.append(next); i += 2 }
                    }
                    else -> { sb.append(next); i += 2 }
                }
            } else {
                sb.append(c); i++
            }
        }
        return sb.toString()
    }

    /** Android and some tools wrap SSIDs in double quotes — strip them. */
    fun unquote(value: String?): String? {
        if (value == null) return null
        var t = value.trim()
        if (t.length >= 2 && t.startsWith('"') && t.endsWith('"')) {
            t = t.substring(1, t.length - 1)
        }
        return t.takeIf { it.isNotEmpty() && it != "<unknown ssid>" && it != "0x" }
    }
}

/**
 * Normalises the many ways tools spell out security:
 *  - iw / wpa_cli / Android: `[WPA2-PSK-CCMP][ESS]`, `[RSN-PSK-CCMP][ESS]`
 *  - nmcli: `WPA2`, `WPA1 WPA2`, `802.1X`, `OWE`, `WEP`, `--`
 *  - netsh: `WPA2-Personal`, `WPA3-Personal`, `WPA2-Enterprise`
 *  - airport: `WPA2(PSK/AES/AES)`, `WPA(PSK/TKIP/TKIP)`
 */
object SecurityClassifier {

    fun fromCapabilities(raw: String?): SecurityType {
        if (raw.isNullOrBlank()) return SecurityType.OPEN
        val caps = raw.uppercase()
        return when {
            "SAE" in caps && ("WPA3" in caps || "RSN" in caps) -> SecurityType.WPA3_SAE
            "WPA3" in caps && "PSK" in caps -> SecurityType.WPA3_SAE
            "OWE" in caps -> SecurityType.OWE
            "EAP" in caps || "802.1X" in caps || "MGT" in caps -> classifyEnterprise(caps)
            "WPA2" in caps || "RSN" in caps -> SecurityType.WPA2_PSK
            "WPA" in caps -> SecurityType.WPA_PSK
            "WEP" in caps -> SecurityType.WEP
            "ESS" in caps || caps == "--" || caps == "NONE" || caps == "OPEN" -> SecurityType.OPEN
            else -> SecurityType.UNKNOWN
        }
    }

    private fun classifyEnterprise(caps: String): SecurityType = when {
        "WPA3" in caps -> SecurityType.WPA3_EAP
        "WPA2" in caps || "RSN" in caps -> SecurityType.WPA2_EAP
        else -> SecurityType.WPA_EAP
    }

    /** nmcli SECURITY column, e.g. `WPA1 WPA2`, `802.1X`, `OWE`, `--`. */
    fun fromNmcli(raw: String?): SecurityType {
        if (raw.isNullOrBlank() || raw.trim() == "--") return SecurityType.OPEN
        val s = raw.uppercase()
        return when {
            "OWE" in s -> SecurityType.OWE
            "WPA3" in s || "SAE" in s -> SecurityType.WPA3_SAE
            "802.1X" in s -> SecurityType.WPA2_EAP
            "EAP" in s -> classifyEnterprise(s)
            "WPA2" in s -> SecurityType.WPA2_PSK
            "WPA" in s -> SecurityType.WPA_PSK
            "WEP" in s -> SecurityType.WEP
            else -> SecurityType.UNKNOWN
        }
    }

    /** netsh authentication column, e.g. `WPA2-Personal`. */
    fun fromNetsh(raw: String?): SecurityType {
        if (raw.isNullOrBlank()) return SecurityType.UNKNOWN
        val s = raw.uppercase()
        return when {
            "OPEN" in s || "NONE" in s -> SecurityType.OPEN
            "OWE" in s -> SecurityType.OWE
            "WPA3" in s && "ENTERPRISE" in s -> SecurityType.WPA3_EAP
            "WPA3" in s -> SecurityType.WPA3_SAE
            "WPA2" in s && "ENTERPRISE" in s -> SecurityType.WPA2_EAP
            "WPA2" in s -> SecurityType.WPA2_PSK
            "WPA" in s && "ENTERPRISE" in s -> SecurityType.WPA_EAP
            "WPA" in s -> SecurityType.WPA_PSK
            "WEP" in s -> SecurityType.WEP
            else -> SecurityType.UNKNOWN
        }
    }

    /** macOS airport SECURITY column, e.g. `WPA2(PSK/AES/AES)`. */
    fun fromAirport(raw: String?): SecurityType {
        if (raw.isNullOrBlank() || raw.trim().equals("NONE", true)) return SecurityType.OPEN
        val s = raw.uppercase()
        return when {
            "OWE" in s -> SecurityType.OWE
            "WPA3" in s || "SAE" in s -> SecurityType.WPA3_SAE
            "WPA2" in s && "EAP" in s -> SecurityType.WPA2_EAP
            "WPA2" in s -> SecurityType.WPA2_PSK
            "WPA" in s && "EAP" in s -> SecurityType.WPA_EAP
            "WPA" in s -> SecurityType.WPA_PSK
            "WEP" in s -> SecurityType.WEP
            else -> SecurityType.UNKNOWN
        }
    }

    /** Human-readable label for UIs. */
    fun label(type: SecurityType): String = when (type) {
        SecurityType.OPEN -> "Open"
        SecurityType.OWE -> "OWE"
        SecurityType.WEP -> "WEP"
        SecurityType.WPA_PSK -> "WPA"
        SecurityType.WPA2_PSK -> "WPA2"
        SecurityType.WPA3_SAE -> "WPA3"
        SecurityType.WPA_EAP -> "WPA-EAP"
        SecurityType.WPA2_EAP -> "WPA2-EAP"
        SecurityType.WPA3_EAP -> "WPA3-EAP"
        SecurityType.UNKNOWN -> "Unknown"
    }
}
