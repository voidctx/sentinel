package dev.voidctx.sentinel.modules

import dev.voidctx.sentinel.core.CapabilityIds
import dev.voidctx.sentinel.core.CapabilityRegistry
import dev.voidctx.sentinel.core.EnforcementGrade
import dev.voidctx.sentinel.core.GlobalOpMode
import dev.voidctx.sentinel.core.ModuleHealth
import dev.voidctx.sentinel.core.ModuleStatus
import dev.voidctx.sentinel.core.PolicyEngine
import dev.voidctx.sentinel.enforcement.ebpf.EbpfBridge
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class IntegrityCheckItem(
    val id: String,
    val label: String,
    val passed: Boolean,
    val severity: String,
    val detail: String,
)

class IntegrityModule(
    private val policyEngine: PolicyEngine,
    private val capabilities: CapabilityRegistry,
    private val firewallModule: FirewallModule,
    private val executionModule: ExecutionControlModule,
) {
    private val _checks = MutableStateFlow<List<IntegrityCheckItem>>(emptyList())
    val checks: StateFlow<List<IntegrityCheckItem>> = _checks.asStateFlow()

    private val _health = MutableStateFlow(
        ModuleHealth(
            moduleId = "integrity",
            displayName = "Integrity Security",
            status = ModuleStatus.UNINITIALIZED,
            grade = EnforcementGrade.REQUESTED_NOT_VERIFIED,
            backendUsed = "local",
            detail = "Verification not yet run"
        )
    )
    val health: StateFlow<ModuleHealth> = _health.asStateFlow()

    fun runVerification(): List<IntegrityCheckItem> {
        val snap = policyEngine.snapshot()
        val policy = snap.policy
        val rootOk = capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)
        val selinux = capabilities.selinuxState.value
        val fwHealth = firewallModule.verify(policy.mode)
        val execHealth = executionModule.verify(policy.mode)
        val mapStatus = EbpfBridge.readPinnedMapStatus()

        val list = mutableListOf(
            IntegrityCheckItem(
                id = "mode",
                label = "Global operating mode",
                passed = policy.modeSelectedByUser,
                severity = if (policy.modeSelectedByUser) "OK" else "WARN",
                detail = "${policy.mode.displayName} (userSelected=${policy.modeSelectedByUser})"
            ),
            IntegrityCheckItem(
                id = "policy",
                label = "Canonical policy integrity",
                passed = policyEngine.validate(policy).valid,
                severity = if (policyEngine.validate(policy).valid) "OK" else "CRITICAL",
                detail = "v${policy.version} • sha256:${snap.checksumSha256.take(12)}…"
            ),
            IntegrityCheckItem(
                id = "root",
                label = "Root backend availability",
                passed = rootOk,
                severity = if (rootOk) "OK" else if (policy.mode == GlobalOpMode.ROOT) "CRITICAL" else "WARN",
                detail = capabilities.get(CapabilityIds.ROOT_AVAILABLE)?.reason ?: "Unknown"
            ),
            IntegrityCheckItem(
                id = "selinux",
                label = "SELinux enforcement",
                passed = selinux == "ENFORCING",
                severity = when (selinux) {
                    "ENFORCING" -> "OK"
                    "PERMISSIVE" -> "WARN"
                    else -> "WARN"
                },
                detail = selinux
            ),
            IntegrityCheckItem(
                id = "firewall",
                label = "Firewall enforcement state",
                passed = !policy.network.enabled || fwHealth.status.isEnforcing,
                severity = when {
                    !policy.network.enabled -> "OK"
                    fwHealth.status == ModuleStatus.ACTIVE -> "OK"
                    fwHealth.status == ModuleStatus.PARTIAL -> "WARN"
                    else -> "CRITICAL"
                },
                detail = "${fwHealth.status.label} — ${fwHealth.detail}"
            ),
            IntegrityCheckItem(
                id = "execution",
                label = "Execution control state",
                passed = !policy.execution.enabled || execHealth.status.isEnforcing,
                severity = when {
                    !policy.execution.enabled -> "OK"
                    execHealth.status == ModuleStatus.ACTIVE -> "OK"
                    execHealth.status == ModuleStatus.PARTIAL -> "WARN"
                    else -> "WARN"
                },
                detail = "${execHealth.status.label} — ${execHealth.detail}"
            ),
            IntegrityCheckItem(
                id = "bpffs",
                label = "Kernel mode (eBPF / .ko) status",
                passed = policy.mode != GlobalOpMode.KERNEL || mapStatus.contains("NET_UID=1") ||
                    capabilities.isAvailable(CapabilityIds.KERNEL_LKM_SUPPORT),
                severity = if (policy.mode == GlobalOpMode.KERNEL && !mapStatus.contains("NET_UID=1")) "WARN" else "OK",
                detail = mapStatus.ifBlank { "No pinned maps inspected" }
            ),
            IntegrityCheckItem(
                id = "safe_mode",
                label = "Recovery safe mode",
                passed = !policy.safeMode,
                severity = if (policy.safeMode) "WARN" else "OK",
                detail = if (policy.safeMode) "SAFE MODE active — auto-apply paused" else "Normal operation"
            ),
        )

        _checks.value = list
        val hasCritical = list.any { it.severity == "CRITICAL" }
        val hasWarn = list.any { it.severity == "WARN" }
        val status = when {
            hasCritical -> ModuleStatus.DEGRADED
            hasWarn -> ModuleStatus.PARTIAL
            else -> ModuleStatus.ACTIVE
        }
        _health.value = ModuleHealth(
            moduleId = "integrity",
            displayName = "Integrity Security",
            status = status,
            grade = when (status) {
                ModuleStatus.ACTIVE -> EnforcementGrade.FULLY_ENFORCED
                ModuleStatus.PARTIAL -> EnforcementGrade.PARTIALLY_ENFORCED
                else -> EnforcementGrade.REQUESTED_NOT_VERIFIED
            },
            backendUsed = "local+kernel",
            detail = "${list.count { it.passed }}/${list.size} checks passed",
            lastVerifiedEpochMs = System.currentTimeMillis()
        )
        return list
    }
}
