package bridger.wifi.core

/**
 * Minimal, dependency-free JSON model + parser + writer.
 *
 * The bridge deliberately avoids third-party serialisation libraries so the
 * core runs on any JVM (desktop, server, Android API 24+) and can move to a
 * Kotlin Multiplatform common source set without changes.
 */
sealed interface JsonValue {
    data class Obj(val fields: Map<String, JsonValue>) : JsonValue {
        operator fun get(key: String): JsonValue? = fields[key]
        fun string(key: String): String? = (fields[key] as? Str)?.value
        fun int(key: String): Int? = (fields[key] as? Num)?.value?.toInt()
        fun long(key: String): Long? = (fields[key] as? Num)?.value?.toLong()
        fun double(key: String): Double? = (fields[key] as? Num)?.value
        fun bool(key: String): Boolean? = (fields[key] as? Bool)?.value
        fun obj(key: String): Obj? = fields[key] as? Obj
        fun arr(key: String): Arr? = fields[key] as? Arr
    }

    data class Arr(val items: List<JsonValue>) : JsonValue {
        val size: Int get() = items.size
        operator fun get(index: Int): JsonValue = items[index]
        fun obj(index: Int): Obj? = items.getOrNull(index) as? Obj
        fun objects(): List<Obj> = items.filterIsInstance<Obj>()
    }

    data class Str(val value: String) : JsonValue
    data class Num(val value: Double) : JsonValue
    data class Bool(val value: Boolean) : JsonValue
    data object Null : JsonValue
}

/** Convenience builders. */
fun jsonObject(vararg pairs: Pair<String, Any?>): JsonValue.Obj =
    JsonValue.Obj(pairs.associate { (k, v) -> k to v.toJson() })

fun jsonArray(items: List<Any?>): JsonValue.Arr =
    JsonValue.Arr(items.map { it.toJson() })

fun Any?.toJson(): JsonValue = when (this) {
    null -> JsonValue.Null
    is JsonValue -> this
    is String -> JsonValue.Str(this)
    is Boolean -> JsonValue.Bool(this)
    is Int -> JsonValue.Num(this.toDouble())
    is Long -> JsonValue.Num(this.toDouble())
    is Double -> JsonValue.Num(this)
    is Float -> JsonValue.Num(this.toDouble())
    is Map<*, *> -> JsonValue.Obj(entries.associate { (k, v) -> k.toString() to v.toJson() })
    is List<*> -> JsonValue.Arr(map { it.toJson() })
    is Enum<*> -> JsonValue.Str(name)
    else -> JsonValue.Str(toString())
}

/** Thrown on malformed JSON input. */
class JsonParseException(message: String, val position: Int) :
    RuntimeException("$message (at offset $position)")

object Json {

    // ------------------------------------------------------------------ parse

    fun parse(text: String): JsonValue {
        val p = Parser(text)
        val v = p.parseValue()
        p.skipWhitespace()
        if (!p.atEnd()) throw JsonParseException("Trailing characters", p.pos)
        return v
    }

    fun parseObject(text: String): JsonValue.Obj =
        parse(text) as? JsonValue.Obj
            ?: throw JsonParseException("Expected a JSON object", 0)

    private class Parser(val src: String) {
        var pos = 0
        fun atEnd() = pos >= src.length
        fun peek(): Char = src[pos]

        fun skipWhitespace() {
            while (pos < src.length && src[pos].isWhitespace()) pos++
        }

        fun parseValue(): JsonValue {
            skipWhitespace()
            if (atEnd()) throw JsonParseException("Unexpected end of input", pos)
            return when (val c = peek()) {
                '{' -> parseObj()
                '[' -> parseArr()
                '"' -> JsonValue.Str(parseString())
                't', 'f' -> parseBool()
                'n' -> parseNull()
                else -> if (c == '-' || c.isDigit()) parseNumber()
                else throw JsonParseException("Unexpected character '$c'", pos)
            }
        }

        private fun expect(c: Char) {
            if (atEnd() || src[pos] != c) {
                throw JsonParseException("Expected '$c'", pos)
            }
            pos++
        }

        private fun parseObj(): JsonValue.Obj {
            expect('{')
            val fields = LinkedHashMap<String, JsonValue>()
            skipWhitespace()
            if (!atEnd() && peek() == '}') { pos++; return JsonValue.Obj(fields) }
            while (true) {
                skipWhitespace()
                val key = parseString()
                skipWhitespace()
                expect(':')
                fields[key] = parseValue()
                skipWhitespace()
                if (atEnd()) throw JsonParseException("Unterminated object", pos)
                when (peek()) {
                    ',' -> pos++
                    '}' -> { pos++; return JsonValue.Obj(fields) }
                    else -> throw JsonParseException("Expected ',' or '}'", pos)
                }
            }
        }

        private fun parseArr(): JsonValue.Arr {
            expect('[')
            val items = ArrayList<JsonValue>()
            skipWhitespace()
            if (!atEnd() && peek() == ']') { pos++; return JsonValue.Arr(items) }
            while (true) {
                items.add(parseValue())
                skipWhitespace()
                if (atEnd()) throw JsonParseException("Unterminated array", pos)
                when (peek()) {
                    ',' -> pos++
                    ']' -> { pos++; return JsonValue.Arr(items) }
                    else -> throw JsonParseException("Expected ',' or ']'", pos)
                }
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (!atEnd()) {
                when (val c = src[pos++]) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (atEnd()) throw JsonParseException("Unterminated escape", pos)
                        when (val e = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > src.length) {
                                    throw JsonParseException("Truncated unicode escape", pos)
                                }
                                val hex = src.substring(pos, pos + 4)
                                val code = hex.toIntOrNull(16)
                                    ?: throw JsonParseException("Invalid unicode escape", pos)
                                sb.append(code.toChar())
                                pos += 4
                            }
                            else -> throw JsonParseException("Invalid escape '\\$e'", pos - 1)
                        }
                    }
                    else -> sb.append(c)
                }
            }
            throw JsonParseException("Unterminated string", pos)
        }

        private fun parseNumber(): JsonValue.Num {
            val start = pos
            if (!atEnd() && peek() == '-') pos++
            while (!atEnd() && peek().isDigit()) pos++
            if (!atEnd() && peek() == '.') {
                pos++
                while (!atEnd() && peek().isDigit()) pos++
            }
            if (!atEnd() && (peek() == 'e' || peek() == 'E')) {
                pos++
                if (!atEnd() && (peek() == '+' || peek() == '-')) pos++
                while (!atEnd() && peek().isDigit()) pos++
            }
            val raw = src.substring(start, pos)
            val d = raw.toDoubleOrNull()
                ?: throw JsonParseException("Invalid number '$raw'", start)
            return JsonValue.Num(d)
        }

        private fun parseBool(): JsonValue.Bool {
            if (src.startsWith("true", pos)) { pos += 4; return JsonValue.Bool(true) }
            if (src.startsWith("false", pos)) { pos += 5; return JsonValue.Bool(false) }
            throw JsonParseException("Invalid literal", pos)
        }

        private fun parseNull(): JsonValue {
            if (src.startsWith("null", pos)) { pos += 4; return JsonValue.Null }
            throw JsonParseException("Invalid literal", pos)
        }
    }

    // ------------------------------------------------------------------ write

    fun write(value: JsonValue): String {
        val sb = StringBuilder()
        writeValue(value, sb)
        return sb.toString()
    }

    private fun writeValue(value: JsonValue, sb: StringBuilder) {
        when (value) {
            is JsonValue.Null -> sb.append("null")
            is JsonValue.Bool -> sb.append(if (value.value) "true" else "false")
            is JsonValue.Num -> {
                val d = value.value
                if (d.isNaN() || d.isInfinite()) sb.append("null")
                else if (d == kotlin.math.floor(d) && kotlin.math.abs(d) < 1e15) {
                    sb.append(d.toLong().toString())
                } else sb.append(d.toString())
            }
            is JsonValue.Str -> writeString(value.value, sb)
            is JsonValue.Arr -> {
                sb.append('[')
                value.items.forEachIndexed { i, v ->
                    if (i > 0) sb.append(',')
                    writeValue(v, sb)
                }
                sb.append(']')
            }
            is JsonValue.Obj -> {
                sb.append('{')
                var first = true
                for ((k, v) in value.fields) {
                    if (!first) sb.append(',')
                    first = false
                    writeString(k, sb)
                    sb.append(':')
                    writeValue(v, sb)
                }
                sb.append('}')
            }
        }
    }

    private fun writeString(s: String, sb: StringBuilder) {
        sb.append('"')
        for (c in s) {
            when {
                c == '"' -> sb.append("\\\"")
                c == '\\' -> sb.append("\\\\")
                c == '\n' -> sb.append("\\n")
                c == '\r' -> sb.append("\\r")
                c == '\t' -> sb.append("\\t")
                c == '\b' -> sb.append("\\b")
                c == '\u000C' -> sb.append("\\f")
                c < ' ' -> sb.append("\\u").append(c.code.toString(16).padStart(4, '0'))
                else -> sb.append(c)
            }
        }
        sb.append('"')
    }
}
