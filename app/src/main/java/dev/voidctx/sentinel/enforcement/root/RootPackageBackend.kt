package dev.voidctx.sentinel.enforcement.root

object RootPackageBackend {
    private val PKG_REGEX = Regex("^[a-zA-Z0-9._]+$")

    private fun valid(pkg: String): Boolean = PKG_REGEX.matches(pkg)

    fun setEnabled(pkg: String, enabled: Boolean): ShellResult {
        if (!valid(pkg)) return ShellResult(2, "", "Invalid package name")
        val sub = if (enabled) listOf("pm", "enable", pkg) else listOf("pm", "disable-user", "--user", "0", pkg)
        return RootShell.exec(sub)
    }

    fun setSuspended(pkg: String, suspended: Boolean): ShellResult {
        if (!valid(pkg)) return ShellResult(2, "", "Invalid package name")
        val sub = if (suspended) listOf("pm", "suspend", pkg) else listOf("pm", "unsuspend", pkg)
        return RootShell.exec(sub)
    }

    fun uninstallForUser0(pkg: String): ShellResult {
        if (!valid(pkg)) return ShellResult(2, "", "Invalid package name")
        return RootShell.exec(listOf("pm", "uninstall", "--user", "0", pkg))
    }

    fun forceStop(pkg: String): ShellResult {
        if (!valid(pkg)) return ShellResult(2, "", "Invalid package name")
        return RootShell.exec(listOf("am", "force-stop", pkg))
    }
}
