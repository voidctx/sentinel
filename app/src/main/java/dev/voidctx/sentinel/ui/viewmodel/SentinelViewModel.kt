package dev.voidctx.sentinel.ui.viewmodel

import android.os.Build
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import dev.voidctx.sentinel.SentinelApplication
import dev.voidctx.sentinel.core.Capability
import dev.voidctx.sentinel.core.CapabilityIds
import dev.voidctx.sentinel.core.CapabilityState
import dev.voidctx.sentinel.core.GlobalOpMode
import dev.voidctx.sentinel.core.ModuleHealth
import dev.voidctx.sentinel.core.NetworkPolicy
import dev.voidctx.sentinel.core.ResolvedPackage
import dev.voidctx.sentinel.core.ResolvedUidEntry
import dev.voidctx.sentinel.core.SentinelPolicy
import dev.voidctx.sentinel.enforcement.ebpf.KernelModuleBackend
import dev.voidctx.sentinel.enforcement.framework.FrameworkPermissionBackend
import dev.voidctx.sentinel.enforcement.framework.PackageDetailInfo
import dev.voidctx.sentinel.enforcement.root.RootHardwareBackend
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File

data class SentinelUiState(
    val loading: Boolean = true,
    val policy: SentinelPolicy = SentinelPolicy(),
    val policyChecksum: String = "",
    val capabilities: Map<String, Capability> = emptyMap(),
    val kernelVersion: String = "unknown",
    val selinuxState: String = "UNKNOWN",
    val seccompState: String = "Unknown",
    val deviceModel: String = Build.MODEL,
    val deviceFingerprint: String = Build.FINGERPRINT,
    val recommendedMode: GlobalOpMode = GlobalOpMode.ROOT,
    val networkHealth: ModuleHealth? = null,
    val executionHealth: ModuleHealth? = null,
    val integrityHealth: ModuleHealth? = null,
    val kmodLoaded: Boolean = false,
    val lockdownBusy: Boolean = false,
    val safeModeActive: Boolean = false,
    val adbEnabled: Boolean = false,
    val usbChargeOnly: Boolean = false,
    val packages: List<ResolvedPackage> = emptyList(),
    val uidCatalog: List<ResolvedUidEntry> = emptyList(),
    val catalogLoading: Boolean = false,
    val selectedPackageDetail: PackageDetailInfo? = null,
) {
    val rootAvailable: Boolean
        get() = capabilities[CapabilityIds.ROOT_AVAILABLE]?.state == CapabilityState.AVAILABLE

    val ebpfAvailable: Boolean
        get() = capabilities[CapabilityIds.EBPF_SYSCALL]?.state == CapabilityState.AVAILABLE

    val lkmAvailable: Boolean
        get() = kmodLoaded || capabilities[CapabilityIds.KERNEL_LKM_SUPPORT]?.state == CapabilityState.AVAILABLE
}

class SentinelViewModel(private val app: SentinelApplication) : ViewModel() {

    private val _ui = MutableStateFlow(SentinelUiState())
    val ui: StateFlow<SentinelUiState> = _ui.asStateFlow()

    init {
        refreshHome()
    }

    private fun readSeccompState(): String = runCatching {
        File("/proc/self/status").useLines { lines ->
            when (lines.firstOrNull { it.startsWith("Seccomp:") }?.substringAfter(':')?.trim()) {
                "0" -> "Disabled"
                "1" -> "Strict"
                "2" -> "Filter"
                else -> "Unknown"
            }
        }
    }.getOrDefault("Unknown")

    fun refreshHome() {
        viewModelScope.launch(Dispatchers.IO) {
            val caps = app.capabilities.refresh()
            app.integrityModule.runVerification()
            val snap = app.policyEngine.snapshot()
            val adbOn = FrameworkPermissionBackend(app, app.capabilities).isAdbEnabled() == true
            val kmod = KernelModuleBackend.isLoaded()
            _ui.update {
                it.copy(
                    loading = false,
                    policy = snap.policy,
                    policyChecksum = snap.checksumSha256,
                    capabilities = caps,
                    kernelVersion = app.capabilities.kernelVersion.value,
                    selinuxState = app.capabilities.selinuxState.value,
                    seccompState = readSeccompState(),
                    recommendedMode = app.capabilities.recommendedMode(),
                    networkHealth = app.firewallModule.health.value,
                    executionHealth = app.executionModule.health.value,
                    integrityHealth = app.integrityModule.health.value,
                    kmodLoaded = kmod,
                    safeModeActive = app.recoveryManager.isSafeMode(),
                    adbEnabled = adbOn,
                    usbChargeOnly = snap.policy.access.usbDataRestricted,
                )
            }
        }
    }

    private fun syncPolicy() {
        val snap = app.policyEngine.snapshot()
        _ui.update {
            it.copy(
                policy = snap.policy,
                policyChecksum = snap.checksumSha256,
                networkHealth = app.firewallModule.health.value,
                executionHealth = app.executionModule.health.value,
                integrityHealth = app.integrityModule.health.value,
                safeModeActive = app.recoveryManager.isSafeMode(),
                usbChargeOnly = snap.policy.access.usbDataRestricted,
            )
        }
    }

    fun selectInitialMode(mode: GlobalOpMode) {
        viewModelScope.launch(Dispatchers.IO) {
            app.coordinator.selectInitialMode(mode)
            syncPolicy()
        }
    }

    fun switchOperatingMode(target: GlobalOpMode) {
        viewModelScope.launch(Dispatchers.IO) {
            app.coordinator.switchMode(target)
            _ui.update {
                it.copy(
                    capabilities = app.capabilities.capabilities.value,
                    kmodLoaded = KernelModuleBackend.isLoaded(),
                )
            }
            syncPolicy()
        }
    }

    fun updateNetworkPolicy(transform: (NetworkPolicy) -> NetworkPolicy) {
        viewModelScope.launch(Dispatchers.IO) {
            if (app.policyEngine.update { it.copy(network = transform(it.network)) }.isSuccess) {
                app.firewallModule.applyCurrent()
                app.integrityModule.runVerification()
                syncPolicy()
            }
        }
    }

    fun toggleSharedPackageNetwork(pkgName: String, allow: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            app.policyEngine.update { p ->
                val nextAllow = if (allow) p.network.allowedPackages + pkgName else p.network.allowedPackages - pkgName
                val nextBlock = if (allow) p.network.blockedPackages - pkgName else p.network.blockedPackages + pkgName
                p.copy(network = p.network.copy(allowedPackages = nextAllow, blockedPackages = nextBlock))
            }
            syncPolicy()
        }
    }

    fun setExecutionEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            app.policyEngine.update { it.copy(execution = it.execution.copy(enabled = enabled)) }
            app.executionModule.applyCurrent()
            app.integrityModule.runVerification()
            syncPolicy()
        }
    }

    fun toggleExecutionUidAllow(uid: Int, allow: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            val res = app.policyEngine.update { p ->
                val nextAllowed = if (allow) p.execution.allowedUids + uid else p.execution.allowedUids - uid
                val nextDenied = if (allow) p.execution.deniedUids - uid else p.execution.deniedUids + uid
                p.copy(execution = p.execution.copy(allowedUids = nextAllowed, deniedUids = nextDenied))
            }
            if (res.isSuccess && app.policyEngine.policy().execution.enabled) {
                app.executionModule.applyCurrent()
            }
            syncPolicy()
        }
    }

    fun toggleSharedPackageExecution(pkgName: String, allow: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            app.policyEngine.update { p ->
                val nextAllow = if (allow) p.execution.allowedPackages + pkgName else p.execution.allowedPackages - pkgName
                val nextDeny = if (allow) p.execution.deniedPackages - pkgName else p.execution.deniedPackages + pkgName
                p.copy(execution = p.execution.copy(allowedPackages = nextAllow, deniedPackages = nextDeny))
            }
            if (app.policyEngine.policy().execution.enabled) {
                app.executionModule.setPackageSuspended(pkgName, suspended = !allow)
            }
            syncPolicy()
        }
    }

    fun tempAllowExecutionUid(uid: Int, durationMs: Long = 15 * 60_000L) {
        viewModelScope.launch(Dispatchers.IO) {
            val exp = System.currentTimeMillis() + durationMs
            app.policyEngine.update { p ->
                p.copy(execution = p.execution.copy(temporaryAllowedUids = p.execution.temporaryAllowedUids + (uid to exp)))
            }
            if (app.policyEngine.policy().execution.enabled) app.executionModule.applyCurrent()
            syncPolicy()
        }
    }

    fun activateEmergencyLockdown() {
        viewModelScope.launch(Dispatchers.IO) {
            _ui.update { it.copy(lockdownBusy = true) }
            app.coordinator.applyEmergencyLockdown()
            syncPolicy()
            _ui.update { it.copy(lockdownBusy = false) }
        }
    }

    fun releaseEmergencyLockdown() {
        viewModelScope.launch(Dispatchers.IO) {
            _ui.update { it.copy(lockdownBusy = true) }
            app.coordinator.releaseEmergencyLockdown()
            syncPolicy()
            _ui.update { it.copy(lockdownBusy = false) }
        }
    }

    fun setAdbEnabled(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            val r = app.permissionModule.setAdbEnabled(enabled)
            if (r.success) _ui.update { it.copy(adbEnabled = enabled) }
            syncPolicy()
        }
    }

    fun setUsbChargeOnly(chargingOnly: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            val r = RootHardwareBackend.setUsbChargeOnly(chargingOnly)
            if (r.exitCode == 0) {
                app.policyEngine.update { it.copy(access = it.access.copy(usbDataRestricted = chargingOnly)) }
                _ui.update { it.copy(usbChargeOnly = chargingOnly) }
            }
            syncPolicy()
        }
    }

    fun setBootAutoApply(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            app.policyEngine.update { it.copy(bootAutoApply = enabled) }
            syncPolicy()
        }
    }

    fun setSafeMode(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            if (enabled) app.recoveryManager.enableSafeMode() else app.recoveryManager.clearSafeMode()
            syncPolicy()
        }
    }

    fun bootLoopInstructions(): String = app.recoveryManager.bootLoopRecoveryInstructions()

    fun ensurePackagesLoaded(force: Boolean = false) {
        if (!force && _ui.value.packages.isNotEmpty()) return
        reloadBothCatalogs()
    }

    fun ensureUidCatalogLoaded(force: Boolean = false) {
        if (!force && _ui.value.uidCatalog.isNotEmpty()) return
        reloadBothCatalogs()
    }

    private fun reloadBothCatalogs() {
        viewModelScope.launch(Dispatchers.IO) {
            _ui.update { it.copy(catalogLoading = true) }
            val pkgs = app.packageResolver.listPackages()
            val uids = app.packageResolver.buildUidCatalog(pkgs)
            _ui.update { it.copy(packages = pkgs, uidCatalog = uids, catalogLoading = false) }
        }
    }

    fun inspectPackage(pkg: String) {
        viewModelScope.launch(Dispatchers.IO) {
            _ui.update { it.copy(selectedPackageDetail = app.systemInspectors.inspectPackage(pkg)) }
        }
    }

    fun clearPackageDetail() {
        _ui.update { it.copy(selectedPackageDetail = null) }
    }

    fun launchPackage(pkg: String) {
        app.systemInspectors.launchPackage(pkg)
    }

    fun setPackageEnabled(pkg: String, enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            app.systemInspectors.setPackageEnabled(pkg, enabled)
            val pkgs = app.packageResolver.listPackages()
            val uids = app.packageResolver.buildUidCatalog(pkgs)
            _ui.update { it.copy(packages = pkgs, uidCatalog = uids) }
        }
    }

    fun uninstallPackageForUser(pkg: String) {
        viewModelScope.launch(Dispatchers.IO) {
            app.systemInspectors.uninstallPackageForUser(pkg)
            val pkgs = app.packageResolver.listPackages()
            val uids = app.packageResolver.buildUidCatalog(pkgs)
            _ui.update { it.copy(packages = pkgs, uidCatalog = uids) }
        }
    }

    class Factory(private val app: SentinelApplication) : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T = SentinelViewModel(app) as T
    }
}
