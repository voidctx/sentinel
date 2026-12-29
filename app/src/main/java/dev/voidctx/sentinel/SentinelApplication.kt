package dev.voidctx.sentinel

import android.app.Application
import dev.voidctx.sentinel.core.CapabilityRegistry
import dev.voidctx.sentinel.core.EnforcementCoordinator
import dev.voidctx.sentinel.core.PackageResolver
import dev.voidctx.sentinel.core.PolicyEngine
import dev.voidctx.sentinel.core.RecoveryManager
import dev.voidctx.sentinel.core.StateRepository
import dev.voidctx.sentinel.enforcement.ebpf.EbpfExecutionBackend
import dev.voidctx.sentinel.enforcement.ebpf.EbpfNetworkBackend
import dev.voidctx.sentinel.enforcement.framework.FrameworkPackageBackend
import dev.voidctx.sentinel.enforcement.framework.FrameworkPermissionBackend
import dev.voidctx.sentinel.enforcement.framework.FrameworkRadioBackend
import dev.voidctx.sentinel.enforcement.framework.FrameworkSensorBackend
import dev.voidctx.sentinel.enforcement.root.RootFirewallBackend
import dev.voidctx.sentinel.modules.ExecutionControlModule
import dev.voidctx.sentinel.modules.FirewallModule
import dev.voidctx.sentinel.modules.HardwareControlModule
import dev.voidctx.sentinel.modules.IntegrityModule
import dev.voidctx.sentinel.modules.PermissionControlModule
import dev.voidctx.sentinel.modules.SystemInspectors

class SentinelApplication : Application() {

    lateinit var stateRepository: StateRepository
        private set
    lateinit var policyEngine: PolicyEngine
        private set
    lateinit var recoveryManager: RecoveryManager
        private set
    lateinit var capabilities: CapabilityRegistry
        private set
    lateinit var packageResolver: PackageResolver
        private set
    lateinit var firewallModule: FirewallModule
        private set
    lateinit var executionModule: ExecutionControlModule
        private set
    lateinit var hardwareModule: HardwareControlModule
        private set
    lateinit var permissionModule: PermissionControlModule
        private set
    lateinit var integrityModule: IntegrityModule
        private set
    lateinit var systemInspectors: SystemInspectors
        private set
    lateinit var coordinator: EnforcementCoordinator
        private set

    override fun onCreate() {
        super.onCreate()
        stateRepository = StateRepository(this)
        policyEngine = PolicyEngine(stateRepository)
        recoveryManager = RecoveryManager(policyEngine, stateRepository)
        capabilities = CapabilityRegistry(this)
        packageResolver = PackageResolver(this)

        val ebpfNet = EbpfNetworkBackend(this, capabilities)
        val ebpfExec = EbpfExecutionBackend(this, capabilities)
        val rootFw = RootFirewallBackend(capabilities)
        val radioBackend = FrameworkRadioBackend(this)
        val sensorBackend = FrameworkSensorBackend(this)
        val permBackend = FrameworkPermissionBackend(this, capabilities)
        val pkgBackend = FrameworkPackageBackend(this)

        firewallModule = FirewallModule(policyEngine, capabilities, ebpfNet, rootFw)
        executionModule = ExecutionControlModule(policyEngine, capabilities, packageResolver, ebpfExec)
        hardwareModule = HardwareControlModule(policyEngine, capabilities, radioBackend, sensorBackend)
        permissionModule = PermissionControlModule(policyEngine, capabilities, permBackend)
        integrityModule = IntegrityModule(policyEngine, capabilities, firewallModule, executionModule)
        systemInspectors = SystemInspectors(this, packageResolver, pkgBackend, sensorBackend, capabilities)

        coordinator = EnforcementCoordinator(
            policyEngine = policyEngine,
            capabilities = capabilities,
            firewallModule = firewallModule,
            executionModule = executionModule,
            hardwareModule = hardwareModule,
            permissionModule = permissionModule,
            integrityModule = integrityModule,
            recoveryManager = recoveryManager,
        )
    }

    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        dev.voidctx.sentinel.ui.components.AppIconCache.clear()
    }
}
