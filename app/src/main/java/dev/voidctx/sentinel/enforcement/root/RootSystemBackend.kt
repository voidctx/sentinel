package dev.voidctx.sentinel.enforcement.root

object RootSystemBackend {
    fun getProp(name: String): String =
        RootShell.exec(listOf("getprop", name), timeoutMs = 2000).stdout.trim()

    fun getPropUnprivileged(name: String): String = runCatching {
        val p = ProcessBuilder("getprop", name).redirectErrorStream(true).start()
        val out = p.inputStream.bufferedReader().use { it.readText().trim() }
        p.waitFor()
        out
    }.getOrDefault("")

    fun listServices(): List<String> {
        val res = RootShell.exec(listOf("service", "list"), timeoutMs = 4000)
        if (res.exitCode != 0) return emptyList()
        return res.stdout.lineSequence().drop(1).filter { it.isNotBlank() }.toList()
    }

    fun readRoutingTable(): String {
        val res = RootShell.exec(listOf("ip", "route", "show"), timeoutMs = 3000)
        return if (res.exitCode == 0) res.stdout else res.stderr.ifBlank { "Root required for full route table" }
    }

    fun readSetting(namespace: String, key: String): String {
        val res = RootShell.exec(listOf("settings", "get", namespace, key), timeoutMs = 2000)
        return if (res.exitCode == 0) res.stdout else "restricted"
    }

    fun readAppOpsSummary(pkg: String): String {
        val res = RootShell.exec(listOf("cmd", "appops", "get", pkg), timeoutMs = 3000)
        return if (res.exitCode == 0) res.stdout else res.stderr.ifBlank { "restricted" }
    }
}
