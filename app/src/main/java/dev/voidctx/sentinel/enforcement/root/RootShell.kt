package dev.voidctx.sentinel.enforcement.root

import java.io.BufferedReader
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

data class ShellResult(
    val exitCode: Int,
    val stdout: String,
    val stderr: String,
    val timedOut: Boolean = false,
)

data class RootProbeResult(
    val available: Boolean,
    val detail: String,
)

object RootShell {

    private val SAFE_SU_PATHS = listOf(
        "su",
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/debug_ramdisk/su",
    )

    @Volatile
    private var resolvedSu: String? = null

    fun probeRoot(): RootProbeResult {
        for (candidate in SAFE_SU_PATHS) {
            val res = execRaw(listOf(candidate, "-c", "id -u"), timeoutMs = 4000)
            if (res.exitCode == 0 && res.stdout.trim() == "0") {
                resolvedSu = candidate
                return RootProbeResult(true, "Root granted via $candidate (uid=0)")
            }
        }
        return RootProbeResult(false, "No working su binary returned uid=0")
    }

    fun isAvailable(): Boolean = resolvedSu != null

    fun exec(args: List<String>, stdinData: String? = null, timeoutMs: Long = 8000): ShellResult {
        val su = resolvedSu ?: probeRoot().takeIf { it.available }?.let { resolvedSu }
            ?: return ShellResult(127, "", "Root unavailable")
        val cmdLine = args.joinToString(" ") { quoteArg(it) }
        return execRaw(listOf(su, "-c", cmdLine), stdinData = stdinData, timeoutMs = timeoutMs)
    }

    private fun execRaw(cmd: List<String>, stdinData: String? = null, timeoutMs: Long = 8000): ShellResult {
        return runCatching {
            val proc = ProcessBuilder(cmd).redirectErrorStream(false).start()
            if (stdinData != null) {
                proc.outputStream.bufferedWriter(Charsets.UTF_8).use { w ->
                    w.write(stdinData)
                    w.flush()
                }
            } else {
                proc.outputStream.close()
            }
            val finished = proc.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return ShellResult(-1, "", "Command timed out after ${timeoutMs}ms", timedOut = true)
            }
            val out = BufferedReader(InputStreamReader(proc.inputStream)).use { it.readText().trim() }
            val err = BufferedReader(InputStreamReader(proc.errorStream)).use { it.readText().trim() }
            ShellResult(proc.exitValue(), out, err)
        }.getOrElse { t ->
            ShellResult(-1, "", t.message ?: t.javaClass.simpleName)
        }
    }

    fun quoteArg(arg: String): String = "'" + arg.replace("'", "'\\''") + "'"
}
