package dev.voidctx.sentinel.enforcement.root

import dev.voidctx.sentinel.core.CriticalIdentityRegistry
import java.io.File

data class ProcessEntry(
    val pid: Int,
    val ppid: Int,
    val uid: Int,
    val name: String,
    val state: String,
    val vmRssKb: Long,
    val isCritical: Boolean,
)

object RootProcessBackend {

    fun listProcesses(): List<ProcessEntry> {
        val procDir = File("/proc")
        val entries = procDir.listFiles { f -> f.isDirectory && f.name.all { it.isDigit() } }
            ?: return emptyList()
        return entries.mapNotNull { dir ->
            runCatching {
                val statusText = File(dir, "status").readText()
                var name = dir.name
                var ppid = 0
                var uid = -1
                var state = "?"
                var rss = 0L
                statusText.lineSequence().forEach { line ->
                    when {
                        line.startsWith("Name:") -> name = line.substringAfter(':').trim()
                        line.startsWith("PPid:") -> ppid = line.substringAfter(':').trim().toIntOrNull() ?: 0
                        line.startsWith("Uid:") -> uid = line.substringAfter(':').trim().split(Regex("\\s+")).firstOrNull()?.toIntOrNull() ?: -1
                        line.startsWith("State:") -> state = line.substringAfter(':').trim()
                        line.startsWith("VmRSS:") -> rss = line.substringAfter(':').trim().split(Regex("\\s+")).firstOrNull()?.toLongOrNull() ?: 0L
                    }
                }
                ProcessEntry(
                    pid = dir.name.toInt(),
                    ppid = ppid,
                    uid = uid,
                    name = name,
                    state = state,
                    vmRssKb = rss,
                    isCritical = CriticalIdentityRegistry.isProtected(uid)
                )
            }.getOrNull()
        }.sortedByDescending { it.vmRssKb }
    }

    fun killProcess(pid: Int, uid: Int, force: Boolean = false): ShellResult {
        if (pid <= 1) return ShellResult(1, "", "Refusing to terminate PID <= 1")
        if (CriticalIdentityRegistry.isProtected(uid)) {
            return ShellResult(1, "", "Protected critical identity (UID $uid) cannot be terminated here")
        }
        val sig = if (force) "-9" else "-15"
        return RootShell.exec(listOf("kill", sig, pid.toString()))
    }
}
