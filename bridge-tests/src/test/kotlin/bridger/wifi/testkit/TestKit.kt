package bridger.wifi.testkit

/**
 * Zero-dependency micro test framework.
 *
 * The bridge avoids third-party test runners so the exact same suites run
 * under the kotlinc sandbox build (scripts/test.sh) and the Gradle build
 * (`./gradlew runTests`) without JUnit on the classpath.
 */

class AssertionFailure(message: String) : AssertionError(message)

object Assert {
    fun fail(message: String): Nothing = throw AssertionFailure(message)

    fun assertTrue(condition: Boolean, message: String = "expected true") {
        if (!condition) fail(message)
    }

    fun assertFalse(condition: Boolean, message: String = "expected false") {
        if (condition) fail(message)
    }

    fun assertEquals(expected: Any?, actual: Any?, message: String = "") {
        if (expected != actual) {
            fail("${message.ifEmpty { "values differ" }}\n  expected: $expected\n  actual:   $actual")
        }
    }

    fun assertNull(value: Any?, message: String = "expected null") {
        if (value != null) fail("$message but was: $value")
    }

    fun <T> assertNotNull(value: T?, message: String = "expected non-null"): T {
        if (value == null) fail(message)
        return value
    }

    fun assertContains(haystack: String, needle: String, message: String = "") {
        if (needle !in haystack) {
            fail("${message.ifEmpty { "substring not found" }}: '$needle' not in '$haystack'")
        }
    }

    fun <T> assertIn(needle: T, haystack: Collection<T>, message: String = "") {
        if (needle !in haystack) fail("${message.ifEmpty { "item not in collection" }}: $needle")
    }

    inline fun <reified E : Throwable> assertThrows(message: String = "", block: () -> Unit): E {
        try {
            block()
        } catch (t: Throwable) {
            if (t is E) return t
            fail("${message.ifEmpty { "wrong exception" }}: expected ${E::class.simpleName}, got ${t::class.simpleName}: ${t.message}")
        }
        fail("${message.ifEmpty { "no exception" }}: expected ${E::class.simpleName}")
    }
}

class TestSuite(val name: String) {
    internal val tests = ArrayList<Pair<String, () -> Unit>>()

    fun test(name: String, body: () -> Unit) {
        tests.add(name to body)
    }
}

fun suite(name: String, block: TestSuite.() -> Unit): TestSuite =
    TestSuite(name).apply(block)

data class TestOutcome(val suite: String, val test: String, val passed: Boolean, val error: String?, val durationMs: Long)

class TestRunner(private val verbose: Boolean = true) {
    val outcomes = ArrayList<TestOutcome>()

    fun run(suites: List<TestSuite>): Boolean {
        var passed = 0
        var failed = 0
        val started = System.nanoTime()
        for (s in suites) {
            if (verbose) println("-- ${s.name}")
            for ((name, body) in s.tests) {
                val t0 = System.nanoTime()
                val error = try {
                    body()
                    null
                } catch (t: Throwable) {
                    t.message ?: t::class.simpleName
                }
                val ms = (System.nanoTime() - t0) / 1_000_000
                val ok = error == null
                outcomes.add(TestOutcome(s.name, name, ok, error, ms))
                if (ok) {
                    passed++
                    if (verbose) println("  [PASS] $name (${ms}ms)")
                } else {
                    failed++
                    println("  [FAIL] $name (${ms}ms)\n      $error")
                }
            }
        }
        val totalMs = (System.nanoTime() - started) / 1_000_000
        println()
        println("==============================================")
        println("  $passed passed, $failed failed, ${passed + failed} total (${totalMs}ms)")
        println("==============================================")
        return failed == 0
    }
}

/** Load a test fixture from the classpath (bridge-tests/src/test/resources). */
fun fixture(path: String): String {
    val cl = Thread.currentThread().contextClassLoader ?: ClassLoader.getSystemClassLoader()
    val stream = cl.getResourceAsStream("fixtures/$path")
        ?: throw IllegalStateException("fixture not found: fixtures/$path")
    return stream.bufferedReader().readText()
}
