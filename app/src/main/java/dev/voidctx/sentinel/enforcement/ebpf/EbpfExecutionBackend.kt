package dev.voidctx.sentinel.enforcement.ebpf

import android.content.Context
import dev.voidctx.sentinel.core.CapabilityIds
import dev.voidctx.sentinel.core.CapabilityRegistry
import dev.voidctx.sentinel.core.EnforcementGrade
import dev.voidctx.sentinel.core.EnforcementResult
import dev.voidctx.sentinel.core.ModuleStatus
import dev.voidctx.sentinel.enforcement.root.RootShell

class EbpfExecutionBackend(
    private val context: Context,
    private val capabilities: CapabilityRegistry,
) {
    private val loader get() = EbpfBridge.loaderPath(context)

    fun apply(enabled: Boolean, allowedUids: Set<Int>, deniedUids: Set<Int>): EnforcementResult {
        if (!enabled) {
            return EnforcementResult(
                success = true,
                status = ModuleStatus.DISABLED,
                grade = EnforcementGrade.DISABLED,
                backend = "ebpf-lsm",
                message = "Execution control disabled"
            )
        }

        val lsmCap = capabilities.get(CapabilityIds.EBPF_LSM)
        if (lsmCap?.state != dev.voidctx.sentinel.core.CapabilityState.AVAILABLE) {
            return EnforcementResult(
                success = false,
                status = ModuleStatus.UNSUPPORTED,
                grade = EnforcementGrade.UNSUPPORTED,
                backend = "ebpf-lsm",
                message = "BPF LSM (lsm/bprm_check_security) is not enabled on this kernel: ${lsmCap?.reason ?: "unknown"}. " +
                    "Ordinary eBPF tracing programs cannot veto execve."
            )
        }

        if (!capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)) {
            return EnforcementResult(
                success = false,
                status = ModuleStatus.DEGRADED,
                grade = EnforcementGrade.UNSUPPORTED,
                backend = "ebpf-lsm",
                message = "Root required to update BPF LSM policy map"
            )
        }

        val init = RootShell.exec(listOf(loader, "init-maps"))
        if (init.exitCode != 0) {
            return EnforcementResult(
                success = false,
                status = ModuleStatus.FAILED,
                grade = EnforcementGrade.FAILED,
                backend = "ebpf-lsm",
                message = "Failed to prepare exec BPF map: ${init.stderr}"
            )
        }

        val failures = mutableListOf<String>()
        RootShell.exec(listOf(loader, "set-cfg", "6", "1")).takeIf { it.exitCode != 0 }?.let {
            failures += "exec default_deny: ${it.stderr}"
        }
        allowedUids.forEach { uid ->
            val r = RootShell.exec(listOf(loader, "set-exec-uid", uid.toString(), "8"))
            if (r.exitCode != 0) failures += "allow exec uid $uid: ${r.stderr}"
        }
        deniedUids.forEach { uid ->
            val flag = (1u shl 31).toLong().toString()
            val r = RootShell.exec(listOf(loader, "set-exec-uid", uid.toString(), flag))
            if (r.exitCode != 0) failures += "deny exec uid $uid: ${r.stderr}"
        }

        return EnforcementResult(
            success = failures.isEmpty(),
            status = if (failures.isEmpty()) ModuleStatus.PARTIAL else ModuleStatus.DEGRADED,
            grade = EnforcementGrade.PARTIALLY_ENFORCED,
            backend = "ebpf-lsm (map ready)",
            message = "Execution UID policy map updated (${allowedUids.size} allowed). " +
                "Kernel LSM attachment verification required before reporting ACTIVE.",
            failures = failures
        )
    }

    fun verify(): Boolean {
        val status = RootShell.exec(listOf(loader, "status"), timeoutMs = 3000)
        return status.exitCode == 0 && status.stdout.contains("EXEC_UID=1")
    }
}
