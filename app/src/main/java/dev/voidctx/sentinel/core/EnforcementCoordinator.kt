package dev.voidctx.sentinel.core

import dev.voidctx.sentinel.enforcement.ebpf.KernelModuleBackend
import dev.voidctx.sentinel.enforcement.root.RootShell
import dev.voidctx.sentinel.modules.ExecutionControlModule
import dev.voidctx.sentinel.modules.FirewallModule
import dev.voidctx.sentinel.modules.HardwareControlModule
import dev.voidctx.sentinel.modules.IntegrityModule
import dev.voidctx.sentinel.modules.PermissionControlModule

data class ModeTransitionResult(
    val success: Boolean,
    val previousMode: GlobalOpMode,
    val currentMode: GlobalOpMode,
    val message: String,
    val rolledBack: Boolean = false,
)

class EnforcementCoordinator(
    val policyEngine: PolicyEngine,
    val capabilities: CapabilityRegistry,
    val firewallModule: FirewallModule,
    val executionModule: ExecutionControlModule,
    val hardwareModule: HardwareControlModule,
    val permissionModule: PermissionControlModule,
    val integrityModule: IntegrityModule,
    val recoveryManager: RecoveryManager,
) {
    fun switchMode(target: GlobalOpMode): ModeTransitionResult {
        val previous = policyEngine.policy().mode
        if (previous == target) {
            return ModeTransitionResult(true, previous, previous, "Already running in ${target.displayName}")
        }

        capabilities.refresh()
        if (target == GlobalOpMode.ROOT && !capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)) {
            return ModeTransitionResult(false, previous, previous, "Root (su) unavailable.")
        }
        if (target == GlobalOpMode.KERNEL &&
            !capabilities.isAvailable(CapabilityIds.EBPF_SYSCALL) &&
            !capabilities.isAvailable(CapabilityIds.KERNEL_LKM_SUPPORT) &&
            !KernelModuleBackend.isLoaded()
        ) {
            return ModeTransitionResult(
                false, previous, previous,
                "Neither eBPF syscall nor .ko LKM support verified on this kernel."
            )
        }

        val fwActive = policyEngine.policy().network.enabled
        val newFwRes = if (fwActive) firewallModule.applyCurrent(modeOverride = target) else null
        if (fwActive && newFwRes != null && !newFwRes.success) {
            firewallModule.applyCurrent(modeOverride = previous)
            return ModeTransitionResult(false, previous, previous, "Destination backend failed. Rolled back.", rolledBack = true)
        }

        policyEngine.update { it.copy(mode = target, modeSelectedByUser = true) }
        if (fwActive && target == GlobalOpMode.ROOT) {

            KernelModuleBackend.clear()
            firewallModule.clearMode(GlobalOpMode.KERNEL)
            firewallModule.applyCurrent(modeOverride = GlobalOpMode.ROOT)
        }
        executionModule.applyCurrent(modeOverride = target)
        integrityModule.runVerification()
        return ModeTransitionResult(true, previous, target, "Switched to ${target.displayName}")
    }

    fun selectInitialMode(mode: GlobalOpMode): ModeTransitionResult {
        policyEngine.update { it.copy(mode = mode, modeSelectedByUser = true) }
        integrityModule.runVerification()
        return ModeTransitionResult(true, mode, mode, "Initialized in ${mode.displayName}")
    }

    fun applyEmergencyLockdown() {
        val current = policyEngine.policy()
        val snapshot = capturePreLockdownSnapshot(current.network.enabled)

        policyEngine.update {
            it.copy(
                network = it.network.copy(enabled = true, defaultDeny = true),
                emergencyProfile = it.emergencyProfile.copy(
                    lockdownActive = true,
                    savedState = snapshot,
                ),
                hardware = it.hardware.copy(
                    killSwitchActive = true,
                    camera = RestrictionTargetState.RESTRICTED,
                    microphone = RestrictionTargetState.RESTRICTED,
                )
            )
        }

        firewallModule.applyCurrent()

        val script = """
            cmd connectivity airplane-mode enable 2>/dev/null || (settings put global airplane_mode_on 1; am broadcast -a android.intent.action.AIRPLANE_MODE --ez state true >/dev/null 2>&1)
            svc wifi disable 2>/dev/null || true
            cmd bluetooth_manager disable 2>/dev/null || svc bluetooth disable 2>/dev/null || true
            svc nfc disable 2>/dev/null || true
            svc data disable 2>/dev/null || true
            settings put secure location_mode 0 2>/dev/null || true
            cmd sensor_privacy enable 0 camera 2>/dev/null || true
            cmd sensor_privacy enable 0 microphone 2>/dev/null || true
            svc usb setFunctions none 2>/dev/null || svc usb setFunctions charging 2>/dev/null || true
            for f in /sys/class/power_supply/usb/otg_switch /sys/class/power_supply/usb/otg_enable /sys/class/qcom-battery/otg_enable; do
                [ -e "${'$'}f" ] && echo 0 > "${'$'}f" 2>/dev/null || true
            done
        """.trimIndent()
        RootShell.exec(listOf("sh", "-c", script), timeoutMs = 8000)

        integrityModule.runVerification()
    }

    fun releaseEmergencyLockdown() {
        val current = policyEngine.policy()
        val snap = current.emergencyProfile.savedState
        val keepUsbChargeOnly = current.access.usbDataRestricted

        policyEngine.update {
            it.copy(
                network = it.network.copy(enabled = snap?.networkEnabled ?: false),
                emergencyProfile = it.emergencyProfile.copy(
                    lockdownActive = false,
                    savedState = null,
                ),
                hardware = it.hardware.copy(
                    killSwitchActive = false,
                    camera = RestrictionTargetState.NORMAL,
                    microphone = RestrictionTargetState.NORMAL,
                )
            )
        }
        firewallModule.applyCurrent()

        val sb = StringBuilder()

        sb.appendLine("cmd sensor_privacy disable 0 camera 2>/dev/null || true")
        sb.appendLine("cmd sensor_privacy disable 0 microphone 2>/dev/null || true")
        sb.appendLine("for f in /sys/class/power_supply/usb/otg_switch /sys/class/power_supply/usb/otg_enable /sys/class/qcom-battery/otg_enable; do [ -e \"\$f\" ] && echo 1 > \"\$f\" 2>/dev/null || true; done")
        if (!keepUsbChargeOnly) {
            sb.appendLine("svc usb setFunctions mtp 2>/dev/null || true")
        }

        if (snap == null || !snap.airplaneModeOn) {
            sb.appendLine("cmd connectivity airplane-mode disable 2>/dev/null || (settings put global airplane_mode_on 0; am broadcast -a android.intent.action.AIRPLANE_MODE --ez state false >/dev/null 2>&1)")
        }
        if (snap?.wifiEnabled == true) sb.appendLine("svc wifi enable 2>/dev/null || true")
        if (snap?.bluetoothEnabled == true) sb.appendLine("cmd bluetooth_manager enable 2>/dev/null || svc bluetooth enable 2>/dev/null || true")
        if (snap?.nfcEnabled == true) sb.appendLine("svc nfc enable 2>/dev/null || true")
        if (snap?.gnssEnabled == true) sb.appendLine("settings put secure location_mode 3 2>/dev/null || true")

        if (snap?.cellularDataEnabled == true) {
            sb.appendLine("sleep 1.2")
            sb.appendLine("svc data enable 2>/dev/null || true")
        }
        RootShell.exec(listOf("sh", "-c", sb.toString()), timeoutMs = 10000)

        integrityModule.runVerification()
    }

    private fun capturePreLockdownSnapshot(networkEnabled: Boolean): LockdownSnapshot {
        val probe = RootShell.exec(
            listOf(
                "sh", "-c",
                "echo AP=\$(settings get global airplane_mode_on 2>/dev/null); " +
                    "echo WF=\$(settings get global wifi_on 2>/dev/null); " +
                    "echo BT=\$(settings get global bluetooth_on 2>/dev/null); " +
                    "echo MD=\$(settings get global mobile_data 2>/dev/null); " +
                    "echo GN=\$(settings get secure location_mode 2>/dev/null); " +
                    "echo NF=\$(dumpsys nfc 2>/dev/null | grep -m1 'mState=' || true)"
            ),
            timeoutMs = 3500
        ).stdout

        val kv = HashMap<String, String>()
        probe.lineSequence().forEach { line ->
            val i = line.indexOf('=')
            if (i > 0) kv[line.substring(0, i).trim()] = line.substring(i + 1).trim()
        }
        return LockdownSnapshot(
            networkEnabled = networkEnabled,
            airplaneModeOn = kv["AP"] == "1",
            wifiEnabled = (kv["WF"]?.toIntOrNull() ?: 0) >= 1,
            bluetoothEnabled = kv["BT"] == "1",
            nfcEnabled = kv["NF"]?.contains("on", ignoreCase = true) == true,
            cellularDataEnabled = kv["MD"] == "1",
            gnssEnabled = (kv["GN"]?.toIntOrNull() ?: 0) > 0,
        )
    }
}
