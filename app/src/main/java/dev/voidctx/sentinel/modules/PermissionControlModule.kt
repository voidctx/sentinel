package dev.voidctx.sentinel.modules

import dev.voidctx.sentinel.core.CapabilityIds
import dev.voidctx.sentinel.core.CapabilityRegistry
import dev.voidctx.sentinel.core.EnforcementGrade
import dev.voidctx.sentinel.core.EnforcementResult
import dev.voidctx.sentinel.core.ModuleHealth
import dev.voidctx.sentinel.core.ModuleStatus
import dev.voidctx.sentinel.core.PolicyEngine
import dev.voidctx.sentinel.enforcement.framework.AccessAuditItem
import dev.voidctx.sentinel.enforcement.framework.FrameworkPermissionBackend
import dev.voidctx.sentinel.enforcement.root.RootHardwareBackend
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class PermissionControlModule(
    private val policyEngine: PolicyEngine,
    private val capabilities: CapabilityRegistry,
    private val permissionBackend: FrameworkPermissionBackend,
) {
    private val _health = MutableStateFlow(
        ModuleHealth(
            moduleId = "access",
            displayName = "Access Security",
            status = ModuleStatus.UNINITIALIZED,
            grade = EnforcementGrade.REQUESTED_NOT_VERIFIED,
            backendUsed = "framework",
            detail = "Pending inspection"
        )
    )
    val health: StateFlow<ModuleHealth> = _health.asStateFlow()

    fun audit(): List<AccessAuditItem> {
        val items = permissionBackend.inspectAuditItems()
        val hasRoot = capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)
        _health.value = ModuleHealth(
            moduleId = "access",
            displayName = "Access Security",
            status = if (hasRoot) ModuleStatus.ACTIVE else ModuleStatus.PARTIAL,
            grade = if (hasRoot) EnforcementGrade.FULLY_ENFORCED else EnforcementGrade.PARTIALLY_ENFORCED,
            backendUsed = if (hasRoot) "framework+root" else "framework (read-only)",
            detail = "${items.size} access surfaces audited",
            lastVerifiedEpochMs = System.currentTimeMillis()
        )
        return items
    }

    fun setAdbEnabled(enabled: Boolean): EnforcementResult {
        if (!capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)) {
            return EnforcementResult(false, ModuleStatus.FAILED, EnforcementGrade.FAILED, "root", "Root required to toggle ADB")
        }
        val r = RootHardwareBackend.setAdbEnabled(enabled)
        policyEngine.update { it.copy(access = it.access.copy(adbRestricted = !enabled)) }
        audit()
        return EnforcementResult(
            success = r.exitCode == 0,
            status = if (r.exitCode == 0) ModuleStatus.ACTIVE else ModuleStatus.FAILED,
            grade = if (r.exitCode == 0) EnforcementGrade.REQUESTED_NOT_VERIFIED else EnforcementGrade.FAILED,
            backend = "root-settings",
            message = if (r.exitCode == 0) "ADB set to ${if (enabled) "enabled" else "disabled"}" else r.stderr
        )
    }

    fun setUsbChargingOnly(chargingOnly: Boolean): EnforcementResult {
        if (!capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)) {
            return EnforcementResult(false, ModuleStatus.FAILED, EnforcementGrade.FAILED, "root", "Root required to restrict USB data")
        }
        val fn = if (chargingOnly) "charging" else "mtp"
        val r = RootHardwareBackend.setUsbFunctions(fn)
        policyEngine.update { it.copy(access = it.access.copy(usbDataRestricted = chargingOnly)) }
        audit()
        return EnforcementResult(
            success = r.exitCode == 0,
            status = if (r.exitCode == 0) ModuleStatus.ACTIVE else ModuleStatus.FAILED,
            grade = if (r.exitCode == 0) EnforcementGrade.REQUESTED_NOT_VERIFIED else EnforcementGrade.FAILED,
            backend = "root-svc-usb",
            message = if (r.exitCode == 0) "USB function set to $fn" else r.stderr
        )
    }
}
