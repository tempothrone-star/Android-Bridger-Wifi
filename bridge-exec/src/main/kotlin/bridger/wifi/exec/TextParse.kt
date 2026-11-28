/** Shared text-parsing helpers for CLI tool adapters. */
object TextParse {

    private val ANSI = Regex("\u001B\\[[0-9;]*[a-zA-Z]")

    /** iwctl colourises tables even when piped — strip SGR sequences. */
    fun stripAnsi(text: String): String = ANSI.replace(text, "")

    /**
     * Split an nmcli terse line on unescaped ':' — nmcli escapes literal
     * colons (e.g. in BSSIDs) as '\:'.
     */
    fun splitTerse(line: String): List<String> {
        val parts = ArrayList<String>()
        val sb = StringBuilder()
        var i = 0
        while (i < line.length) {
            val c = line[i]
            if (c == '\\' && i + 1 < line.length) {
                sb.append(c).append(line[i + 1])
                i += 2
            } else if (c == ':') {
                parts.add(sb.toString())
                sb.setLength(0)
                i++
            } else {
                sb.append(c)
                i++
            }
        }
        parts.add(sb.toString())
        return parts
    }

    /** Parse "54/70" quality or "-55 dBm" signal into a percent. */
    fun qualityToPercent(quality: String?): Int? {
        if (quality.isNullOrBlank()) return null
        val slash = quality.indexOf('/')
        if (slash > 0) {
            val num = quality.substring(0, slash).trim().toIntOrNull() ?: return null
            val den = quality.substring(slash + 1).trim().toIntOrNull() ?: return null
            if (den <= 0) return null
            return (num * 100 / den).coerceIn(0, 100)
        }
        return quality.trim().toIntOrNull()?.coerceIn(0, 100)
    }

    fun firstInt(text: String?): Int? {
        if (text == null) return null
        val m = Regex("-?\\d+").find(text) ?: return null
        return m.value.toIntOrNull()
    }

    fun firstDouble(text: String?): Double? {
        if (text == null) return null
        val m = Regex("-?\\d+(\\.\\d+)?").find(text) ?: return null
        return m.value.toDoubleOrNull()
    }
}
