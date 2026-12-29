package dev.voidctx.sentinel.enforcement.ebpf

import dev.voidctx.sentinel.core.CompiledNetworkPlan
import dev.voidctx.sentinel.core.EnforcementGrade
import dev.voidctx.sentinel.core.EnforcementResult
import dev.voidctx.sentinel.core.ModuleStatus
import dev.voidctx.sentinel.enforcement.root.RootShell
import java.io.File

object KernelModuleBackend {
    const val MODULE_NAME = "sentinel_kmi"
    const val PROC_STATUS = "/proc/sentinel_kmi/status"
    const val PROC_NET_DENY = "/proc/sentinel_kmi/net_deny"
    const val PROC_UID_ALLOW = "/proc/sentinel_kmi/uid_allow"

    fun isLoaded(): Boolean {
        if (File(PROC_STATUS).exists()) return true
        if (!RootShell.isAvailable()) return false
        return RootShell.exec(listOf("sh", "-c", "test -e $PROC_STATUS"), timeoutMs = 2000).exitCode == 0
    }

    fun tryLoadFrom(koPath: String): Boolean {
        if (isLoaded()) return true
        if (!File(koPath).exists() || !RootShell.isAvailable()) return false
        return RootShell.exec(listOf("insmod", koPath), timeoutMs = 4000).exitCode == 0 && isLoaded()
    }

    fun applyNetworkPlan(plan: CompiledNetworkPlan): EnforcementResult {
        if (!isLoaded()) {
            return EnforcementResult(
                success = false,
                status = ModuleStatus.UNSUPPORTED,
                grade = EnforcementGrade.UNSUPPORTED,
                backend = "kmod",
                message = "sentinel_kmi.ko not loaded"
            )
        }
        val sb = StringBuilder()
        sb.appendLine("echo ${if (plan.enabled && plan.defaultDeny) 1 else 0} > $PROC_NET_DENY")
        plan.effectiveAllowedUids.sorted().forEach { uid ->
            sb.appendLine("echo $uid > $PROC_UID_ALLOW")
        }
        plan.explicitBlockedUids.sorted().forEach { uid ->
            sb.appendLine("echo -$uid > $PROC_UID_ALLOW")
        }
        val r = RootShell.exec(listOf("sh", "-c", sb.toString()), timeoutMs = 5000)
        val ok = r.exitCode == 0
        return EnforcementResult(
            success = ok,
            status = if (ok) ModuleStatus.ACTIVE else ModuleStatus.FAILED,
            grade = if (ok) EnforcementGrade.FULLY_ENFORCED else EnforcementGrade.FAILED,
            backend = "sentinel_kmi.ko",
            message = if (ok) "KMI kernel module active (${plan.effectiveAllowedUids.size} allowed UIDs)" else r.stderr
        )
    }

    fun clear(): EnforcementResult {
        if (!isLoaded()) {
            return EnforcementResult(true, ModuleStatus.DISABLED, EnforcementGrade.DISABLED, "kmod", "Not loaded")
        }
        val r = RootShell.exec(listOf("sh", "-c", "echo 0 > $PROC_NET_DENY"), timeoutMs = 2000)
        return EnforcementResult(
            success = r.exitCode == 0,
            status = if (r.exitCode == 0) ModuleStatus.DISABLED else ModuleStatus.DEGRADED,
            grade = EnforcementGrade.DISABLED,
            backend = "sentinel_kmi.ko",
            message = if (r.exitCode == 0) "KMI net_deny disabled" else r.stderr
        )
    }
}
