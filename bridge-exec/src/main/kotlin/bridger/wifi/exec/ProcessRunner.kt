package bridger.wifi.exec

import java.io.File
import java.util.concurrent.TimeUnit

/** Outcome of a bounded external command execution. */
data class ExecResult(
    val command: List<String>,
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
    val durationMs: Long,
    val timedOut: Boolean
) {
    val ok: Boolean get() = exitCode == 0 && !timedOut
}

/**
 * Bounded, deadlock-free external process execution.
 *
 * - stdout/stderr are drained on dedicated threads so a full pipe can never
 *   wedge the child (the classic ProcessBuilder deadlock).
 * - Every command has a hard timeout; overdue children are destroyed.
 * - Optional `sudo -n` prefixing for tools that need root (iw scan, rfkill,
 *   wpa_cli). Never prompts — non-interactive sudo only.
 * - Executable discovery scans PATH without depending on `which`.
 */
open class ProcessRunner(
    val defaultTimeoutMs: Long = 15_000,
    val useSudo: Boolean = false,
    val extraEnvironment: Map<String, String> = emptyMap()
) {

    open fun run(
        command: List<String>,
        timeoutMs: Long = defaultTimeoutMs,
        stdin: String? = null
    ): ExecResult {
        require(command.isNotEmpty()) { "empty command" }
        val effective = if (useSudo && !isRoot()) listOf("sudo", "-n") + command else command
        val started = System.nanoTime()
        val pb = ProcessBuilder(effective)
        pb.environment().putAll(extraEnvironment)
        // Deterministic locale for parseable output.
        pb.environment()["LC_ALL"] = "C"
        pb.environment()["LANG"] = "C"
        val process = pb.start()
        val out = StringBuilder()
        val err = StringBuilder()
        val outThread = Thread { process.inputStream.bufferedReader().forEachLine { synchronized(out) { out.appendLine(it) } } }
        val errThread = Thread { process.errorStream.bufferedReader().forEachLine { synchronized(err) { err.appendLine(it) } } }
        outThread.isDaemon = true; errThread.isDaemon = true
        outThread.start(); errThread.start()
        if (stdin != null) {
            try {
                process.outputStream.bufferedWriter().use { it.write(stdin) }
            } catch (e: Exception) { /* child may not read stdin */ }
        } else {
            try { process.outputStream.close() } catch (e: Exception) {}
        }
        val finished = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
        if (!finished) {
            process.destroyForcibly()
            process.waitFor(2, TimeUnit.SECONDS)
        }
        outThread.join(1000)
        errThread.join(1000)
        val durationMs = (System.nanoTime() - started) / 1_000_000
        return ExecResult(
            command = effective,
            exitCode = if (finished) process.exitValue() else -1,
            stdout = synchronized(out) { out.toString() },
            stderr = synchronized(err) { err.toString() },
            durationMs = durationMs,
            timedOut = !finished
        )
    }

    /** Resolve an executable on PATH (or verify an absolute path). */
    open fun which(executable: String): String? {
        if (executable.contains('/')) {
            val f = File(executable)
            return if (f.canExecute()) f.absolutePath else null
        }
        val path = System.getenv("PATH") ?: return null
        for (dir in path.split(File.pathSeparator)) {
            if (dir.isBlank()) continue
            val f = File(dir, executable)
            if (f.canExecute()) return f.absolutePath
        }
        return null
    }

    open fun exists(executable: String): Boolean = which(executable) != null

    private fun isRoot(): Boolean = System.getProperty("user.name") == "root"
}

