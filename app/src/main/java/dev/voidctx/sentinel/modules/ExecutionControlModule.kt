package dev.voidctx.sentinel.modules

import dev.voidctx.sentinel.core.CapabilityIds
import dev.voidctx.sentinel.core.CapabilityRegistry
import dev.voidctx.sentinel.core.CapabilityState
import dev.voidctx.sentinel.core.CriticalIdentityRegistry
import dev.voidctx.sentinel.core.EnforcementGrade
import dev.voidctx.sentinel.core.EnforcementResult
import dev.voidctx.sentinel.core.GlobalOpMode
import dev.voidctx.sentinel.core.ModuleHealth
import dev.voidctx.sentinel.core.ModuleStatus
import dev.voidctx.sentinel.core.PackageResolver
import dev.voidctx.sentinel.core.PolicyEngine
import dev.voidctx.sentinel.enforcement.ebpf.EbpfExecutionBackend
import dev.voidctx.sentinel.enforcement.root.RootPackageBackend
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class ExecutionControlModule(
    private val policyEngine: PolicyEngine,
    private val capabilities: CapabilityRegistry,
    private val packageResolver: PackageResolver,
    private val ebpfExecBackend: EbpfExecutionBackend,
) {
    private val _health = MutableStateFlow(
        ModuleHealth(
            moduleId = "execution",
            displayName = "Execution Security",
            status = ModuleStatus.DISABLED,
            grade = EnforcementGrade.DISABLED,
            backendUsed = "none",
            detail = "Not enabled"
        )
    )
    val health: StateFlow<ModuleHealth> = _health.asStateFlow()

    fun applyCurrent(modeOverride: GlobalOpMode? = null): EnforcementResult {
        val policy = policyEngine.policy()
        val mode = modeOverride ?: policy.mode
        if (!policy.execution.enabled) {
            _health.value = ModuleHealth(
                moduleId = "execution",
                displayName = "Execution Security",
                status = ModuleStatus.DISABLED,
                grade = EnforcementGrade.DISABLED,
                backendUsed = mode.id,
                detail = "Execution control disabled",
                lastVerifiedEpochMs = System.currentTimeMillis()
            )
            return EnforcementResult(true, ModuleStatus.DISABLED, EnforcementGrade.DISABLED, mode.id, "Disabled")
        }

        val allowed = policyEngine.activeExecutionAllowedUids(policy)
        val denied = policy.execution.deniedUids.filterNot { CriticalIdentityRegistry.isProtected(it) }.toSet()

        val res = when (mode) {
            GlobalOpMode.KERNEL -> ebpfExecBackend.apply(true, allowed, denied)
            GlobalOpMode.ROOT -> applyRootSuspension(denied)
        }

        _health.value = ModuleHealth(
            moduleId = "execution",
            displayName = "Execution Security",
            status = res.status,
            grade = res.grade,
            backendUsed = res.backend,
            detail = res.message,
            lastVerifiedEpochMs = res.timestampEpochMs,
            limitations = buildList {
                if (capabilities.get(CapabilityIds.EBPF_LSM)?.state != CapabilityState.AVAILABLE) {
                    add("Kernel lacks active BPF LSM; true pre-execution execve veto is unsupported.")
                }
                if (mode == GlobalOpMode.ROOT) {
                    add("Root mode uses pm suspend for explicitly denied packages — not equivalent to kernel LSM execve prevention.")
                }
            }
        )
        return res
    }

    fun setPackageSuspended(pkg: String, suspended: Boolean): EnforcementResult {
        if (!capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)) {
            return EnforcementResult(false, ModuleStatus.FAILED, EnforcementGrade.FAILED, "root", "Root unavailable")
        }
        val r = RootPackageBackend.setSuspended(pkg, suspended)
        return EnforcementResult(
            success = r.exitCode == 0,
            status = if (r.exitCode == 0) ModuleStatus.PARTIAL else ModuleStatus.FAILED,
            grade = if (r.exitCode == 0) EnforcementGrade.PARTIALLY_ENFORCED else EnforcementGrade.FAILED,
            backend = "root-pm-suspend",
            message = if (r.exitCode == 0) "$pkg ${if (suspended) "suspended" else "unsuspended"}" else r.stderr
        )
    }

    private fun applyRootSuspension(deniedUids: Set<Int>): EnforcementResult {
        if (!capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)) {
            return EnforcementResult(
                success = false,
                status = ModuleStatus.DEGRADED,
                grade = EnforcementGrade.UNSUPPORTED,
                backend = "root-pm-suspend",
                message = "Root unavailable for package suspension"
            )
        }
        val failures = mutableListOf<String>()
        var suspendedCount = 0
        deniedUids.forEach { uid ->
            packageResolver.packagesForUid(uid).forEach { pkg ->
                val r = RootPackageBackend.setSuspended(pkg, true)
                if (r.exitCode == 0) suspendedCount++ else failures += "$pkg: ${r.stderr}"
            }
        }
        return EnforcementResult(
            success = failures.isEmpty(),
            status = if (failures.isEmpty()) ModuleStatus.PARTIAL else ModuleStatus.DEGRADED,
            grade = EnforcementGrade.PARTIALLY_ENFORCED,
            backend = "root-pm-suspend",
            message = "Suspended $suspendedCount denied package(s) via pm suspend (not kernel pre-exec LSM prevention)",
            failures = failures
        )
    }

    fun verify(mode: GlobalOpMode = policyEngine.policy().mode): ModuleHealth {
        if (!policyEngine.policy().execution.enabled) {
            return _health.value.copy(
                status = ModuleStatus.DISABLED,
                grade = EnforcementGrade.DISABLED,
                lastVerifiedEpochMs = System.currentTimeMillis()
            ).also { _health.value = it }
        }
        val lsmAvailable = capabilities.get(CapabilityIds.EBPF_LSM)?.state == CapabilityState.AVAILABLE
        val status = when {
            mode == GlobalOpMode.KERNEL && !lsmAvailable -> ModuleStatus.UNSUPPORTED
            mode == GlobalOpMode.KERNEL && ebpfExecBackend.verify() -> ModuleStatus.PARTIAL
            mode == GlobalOpMode.ROOT && capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE) -> ModuleStatus.PARTIAL
            else -> ModuleStatus.DEGRADED
        }
        return _health.value.copy(
            status = status,
            grade = when (status) {
                ModuleStatus.UNSUPPORTED -> EnforcementGrade.UNSUPPORTED
                ModuleStatus.PARTIAL -> EnforcementGrade.PARTIALLY_ENFORCED
                else -> EnforcementGrade.REQUESTED_NOT_VERIFIED
            },
            lastVerifiedEpochMs = System.currentTimeMillis()
        ).also { _health.value = it }
    }
}
