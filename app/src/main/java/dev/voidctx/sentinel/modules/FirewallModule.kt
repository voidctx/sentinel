package dev.voidctx.sentinel.modules

import dev.voidctx.sentinel.core.CapabilityIds
import dev.voidctx.sentinel.core.CapabilityRegistry
import dev.voidctx.sentinel.core.CompiledNetworkPlan
import dev.voidctx.sentinel.core.EnforcementGrade
import dev.voidctx.sentinel.core.EnforcementResult
import dev.voidctx.sentinel.core.GlobalOpMode
import dev.voidctx.sentinel.core.ModuleHealth
import dev.voidctx.sentinel.core.ModuleStatus
import dev.voidctx.sentinel.core.PolicyEngine
import dev.voidctx.sentinel.enforcement.ebpf.EbpfNetworkBackend
import dev.voidctx.sentinel.enforcement.ebpf.KernelModuleBackend
import dev.voidctx.sentinel.enforcement.root.RootFirewallBackend
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class FirewallModule(
    private val policyEngine: PolicyEngine,
    private val capabilities: CapabilityRegistry,
    private val ebpfBackend: EbpfNetworkBackend,
    private val rootBackend: RootFirewallBackend,
) {
    private val _health = MutableStateFlow(
        ModuleHealth(
            moduleId = "network",
            displayName = "Network Security",
            status = ModuleStatus.DISABLED,
            grade = EnforcementGrade.DISABLED,
            backendUsed = "none",
            detail = "Disabled"
        )
    )
    val health: StateFlow<ModuleHealth> = _health.asStateFlow()

    fun applyCurrent(modeOverride: GlobalOpMode? = null): EnforcementResult {
        val policy = policyEngine.policy()
        val mode = modeOverride ?: policy.mode
        val plan = policyEngine.compileNetworkPlan(policy.copy(mode = mode))

        if (!plan.enabled) {
            val cleared = when (mode) {
                GlobalOpMode.KERNEL -> {
                    KernelModuleBackend.clear()
                    ebpfBackend.clear()
                    rootBackend.clear()
                }
                GlobalOpMode.ROOT -> rootBackend.clear()
            }
            _health.value = ModuleHealth(
                moduleId = "network",
                displayName = "Network Security",
                status = ModuleStatus.DISABLED,
                grade = EnforcementGrade.DISABLED,
                backendUsed = mode.id,
                detail = "Default-deny firewall disabled",
                lastVerifiedEpochMs = System.currentTimeMillis()
            )
            return cleared
        }

        val res = when (mode) {
            GlobalOpMode.KERNEL -> applyKernelHybrid(plan)
            GlobalOpMode.ROOT -> rootBackend.apply(plan)
        }

        _health.value = ModuleHealth(
            moduleId = "network",
            displayName = "Network Security",
            status = res.status,
            grade = res.grade,
            backendUsed = res.backend,
            detail = res.message,
            lastVerifiedEpochMs = res.timestampEpochMs,
        )
        return res
    }

    private fun applyKernelHybrid(plan: CompiledNetworkPlan): EnforcementResult {

        if (KernelModuleBackend.isLoaded()) {
            val kmodRes = KernelModuleBackend.applyNetworkPlan(plan)

            val ebpfSynced = ebpfBackend.apply(plan).success
            if (kmodRes.success) {
                return kmodRes.copy(
                    backend = if (ebpfSynced) "kernel (sentinel_kmi.ko + eBPF)" else "kernel (sentinel_kmi.ko)"
                )
            }
        }

        val ebpfRes = ebpfBackend.apply(plan)

        val rootRes = rootBackend.apply(plan)
        if (rootRes.status == ModuleStatus.ACTIVE) {
            val label = if (ebpfRes.success) "kernel (eBPF maps + root netfilter)" else "kernel (root netfilter fallback)"
            return rootRes.copy(
                backend = label,
                message = "Active default-deny verified (${plan.effectiveAllowedUids.size} allowed UIDs) • $label"
            )
        }
        return if (ebpfRes.success) ebpfRes else rootRes
    }

    fun clearMode(mode: GlobalOpMode): EnforcementResult = when (mode) {
        GlobalOpMode.KERNEL -> {
            KernelModuleBackend.clear()
            ebpfBackend.clear()
            rootBackend.clear()
        }
        GlobalOpMode.ROOT -> rootBackend.clear()
    }

    fun verify(mode: GlobalOpMode = policyEngine.policy().mode): ModuleHealth {
        val enabled = policyEngine.policy().network.enabled
        if (!enabled) {
            return _health.value.copy(
                status = ModuleStatus.DISABLED,
                grade = EnforcementGrade.DISABLED,
                lastVerifiedEpochMs = System.currentTimeMillis()
            ).also { _health.value = it }
        }
        val kmodOk = mode == GlobalOpMode.KERNEL && KernelModuleBackend.isLoaded()
        val rootOk = rootBackend.verify(
            expectV4 = policyEngine.policy().network.ipv4 && capabilities.isAvailable(CapabilityIds.ROOT_IPTABLES),
            expectV6 = policyEngine.policy().network.ipv6 && capabilities.isAvailable(CapabilityIds.ROOT_IP6TABLES),
        )
        val ebpfOk = mode == GlobalOpMode.KERNEL && ebpfBackend.verify()
        val status = when {
            kmodOk || rootOk -> ModuleStatus.ACTIVE
            ebpfOk -> ModuleStatus.PARTIAL
            else -> ModuleStatus.DEGRADED
        }
        return _health.value.copy(
            status = status,
            grade = when (status) {
                ModuleStatus.ACTIVE -> EnforcementGrade.FULLY_ENFORCED
                ModuleStatus.PARTIAL -> EnforcementGrade.PARTIALLY_ENFORCED
                else -> EnforcementGrade.REQUESTED_NOT_VERIFIED
            },
            backendUsed = when {
                kmodOk && ebpfOk -> "sentinel_kmi.ko + eBPF"
                kmodOk -> "sentinel_kmi.ko"
                mode == GlobalOpMode.KERNEL && ebpfOk && rootOk -> "eBPF maps + root netfilter"
                rootOk -> "root netfilter"
                else -> mode.id
            },
            detail = if (status == ModuleStatus.ACTIVE) "Verified default-deny enforced in kernel" else "Enforcement unverified",
            lastVerifiedEpochMs = System.currentTimeMillis()
        ).also { _health.value = it }
    }
}
