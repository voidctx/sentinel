package dev.voidctx.sentinel.enforcement.ebpf

import android.content.Context
import dev.voidctx.sentinel.core.CapabilityIds
import dev.voidctx.sentinel.core.CapabilityRegistry
import dev.voidctx.sentinel.core.CompiledNetworkPlan
import dev.voidctx.sentinel.core.EnforcementGrade
import dev.voidctx.sentinel.core.EnforcementResult
import dev.voidctx.sentinel.core.ModuleStatus
import dev.voidctx.sentinel.enforcement.root.RootShell

class EbpfNetworkBackend(
    private val context: Context,
    private val capabilities: CapabilityRegistry,
) {
    private val loader get() = EbpfBridge.loaderPath(context)

    fun apply(plan: CompiledNetworkPlan): EnforcementResult {
        if (!capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)) {
            return EnforcementResult(
                success = false,
                status = ModuleStatus.DEGRADED,
                grade = EnforcementGrade.UNSUPPORTED,
                backend = "ebpf",
                message = "Root required to initialize BPF maps and attach programs in /sys/fs/bpf/sentinel"
            )
        }
        if (!capabilities.isAvailable(CapabilityIds.EBPF_SYSCALL)) {
            return EnforcementResult(
                success = false,
                status = ModuleStatus.UNSUPPORTED,
                grade = EnforcementGrade.UNSUPPORTED,
                backend = "ebpf",
                message = "BPF syscall unavailable on this kernel"
            )
        }
        if (!capabilities.isAvailable(CapabilityIds.EBPF_LOADER_BIN)) {
            return EnforcementResult(
                success = false,
                status = ModuleStatus.FAILED,
                grade = EnforcementGrade.FAILED,
                backend = "ebpf",
                message = "Native loader libsentinel_bpfloader.so missing"
            )
        }

        if (!plan.enabled) {
            return clear()
        }

        val init = RootShell.exec(listOf(loader, "init-maps"))
        if (init.exitCode != 0) {
            return EnforcementResult(
                success = false,
                status = ModuleStatus.FAILED,
                grade = EnforcementGrade.FAILED,
                backend = "ebpf",
                message = "Failed to initialize BPF maps: ${init.stderr.ifBlank { init.stdout }}"
            )
        }

        val failures = mutableListOf<String>()
        val cfgUpdates = listOf(
            0 to if (plan.defaultDeny) 1 else 0,
            1 to if (plan.ipv4) 1 else 0,
            2 to if (plan.ipv6) 1 else 0,
            3 to if (plan.allowTcp) 1 else 0,
            4 to if (plan.allowUdp) 1 else 0,
            5 to if (plan.allowIcmp) 1 else 0,
        )
        cfgUpdates.forEach { (k, v) ->
            val r = RootShell.exec(listOf(loader, "set-cfg", k.toString(), v.toString()))
            if (r.exitCode != 0) failures += "cfg[$k]: ${r.stderr}"
        }

        plan.effectiveAllowedUids.forEach { uid ->
            val r = RootShell.exec(listOf(loader, "set-uid", uid.toString(), "1"))
            if (r.exitCode != 0) failures += "allow uid $uid: ${r.stderr}"
        }
        plan.explicitBlockedUids.forEach { uid ->
            val flag = (1u shl 31).toLong().toString()
            val r = RootShell.exec(listOf(loader, "set-uid", uid.toString(), flag))
            if (r.exitCode != 0) failures += "block uid $uid: ${r.stderr}"
        }

        val verify = verify()
        if (failures.isNotEmpty() || !verify) {
            return EnforcementResult(
                success = false,
                status = ModuleStatus.DEGRADED,
                grade = EnforcementGrade.PARTIALLY_ENFORCED,
                backend = "ebpf",
                message = "BPF maps partially updated (${failures.size} errors)",
                failures = failures
            )
        }

        return EnforcementResult(
            success = true,
            status = ModuleStatus.PARTIAL,
            grade = EnforcementGrade.PARTIALLY_ENFORCED,
            backend = "ebpf (maps pinned)",
            message = "BPF policy maps initialized and verified (${plan.effectiveAllowedUids.size} allowed UIDs). " +
                "Verify cgroup_skb/tc program attachment via bpftool/kernel logs; Sentinel never fabricates full attachment."
        )
    }

    fun verify(): Boolean {
        val status = RootShell.exec(listOf(loader, "status"), timeoutMs = 4000)
        if (status.exitCode != 0) return false
        return status.stdout.contains("NET_UID=1") && status.stdout.contains("CFG=1")
    }

    fun readStats(): Map<String, String> {
        val status = RootShell.exec(listOf(loader, "status"), timeoutMs = 3000)
        if (status.exitCode != 0) return emptyMap()
        val out = LinkedHashMap<String, String>()
        status.stdout.split(";").forEach {
            val i = it.indexOf('=')
            if (i > 0) out[it.substring(0, i)] = it.substring(i + 1)
        }
        return out
    }

    fun clear(): EnforcementResult {
        if (!capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)) {
            return EnforcementResult(
                success = true,
                status = ModuleStatus.DISABLED,
                grade = EnforcementGrade.DISABLED,
                backend = "ebpf",
                message = "Disabled locally (root unavailable to unpin maps)"
            )
        }
        val r = RootShell.exec(listOf(loader, "detach"))
        return EnforcementResult(
            success = r.exitCode == 0,
            status = if (r.exitCode == 0) ModuleStatus.DISABLED else ModuleStatus.DEGRADED,
            grade = if (r.exitCode == 0) EnforcementGrade.DISABLED else EnforcementGrade.FAILED,
            backend = "ebpf",
            message = if (r.exitCode == 0) "Pinned BPF maps detached" else r.stderr
        )
    }
}
