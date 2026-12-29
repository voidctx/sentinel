package dev.voidctx.sentinel.core

data class SentinelPolicy(
    val version: Int = 1,
    val mode: GlobalOpMode = GlobalOpMode.ROOT,
    val modeSelectedByUser: Boolean = false,
    val bootAutoApply: Boolean = false,
    val safeMode: Boolean = false,
    val network: NetworkPolicy = NetworkPolicy(),
    val execution: ExecutionPolicy = ExecutionPolicy(),
    val hardware: HardwarePolicy = HardwarePolicy(),
    val access: AccessPolicy = AccessPolicy(),
    val integrity: IntegrityPolicy = IntegrityPolicy(),
    val emergencyProfile: EmergencyProfile = EmergencyProfile(),
    val updatedEpochMs: Long = System.currentTimeMillis(),
)

data class NetworkPolicy(
    val enabled: Boolean = false,
    val defaultDeny: Boolean = true,
    val ipv4: Boolean = true,
    val ipv6: Boolean = true,
    val allowTcp: Boolean = true,
    val allowUdp: Boolean = true,
    val allowIcmp: Boolean = true,
    val allowedUids: Set<Int> = setOf(0, 1000, 1051, 1073),
    val blockedUids: Set<Int> = emptySet(),

    val allowedPackages: Set<String> = emptySet(),
    val blockedPackages: Set<String> = emptySet(),
    val blockedInterfaces: Set<String> = emptySet(),
    val allowLoopback: Boolean = true,
    val allowDhcpDnsControl: Boolean = true,
    val failClosed: Boolean = true,
)

data class ExecutionPolicy(
    val enabled: Boolean = false,
    val defaultDeny: Boolean = true,
    val allowedUids: Set<Int> = CriticalIdentityRegistry.defaultProtectedUids(),
    val temporaryAllowedUids: Map<Int, Long> = emptyMap(),
    val deniedUids: Set<Int> = emptySet(),

    val allowedPackages: Set<String> = emptySet(),
    val deniedPackages: Set<String> = emptySet(),
    val failClosed: Boolean = true,
)

enum class RestrictionTargetState {
    NORMAL,
    DISABLED,
    RESTRICTED,
}

data class HardwarePolicy(
    val wifi: RestrictionTargetState = RestrictionTargetState.NORMAL,
    val bluetooth: RestrictionTargetState = RestrictionTargetState.NORMAL,
    val nfc: RestrictionTargetState = RestrictionTargetState.NORMAL,
    val cellular: RestrictionTargetState = RestrictionTargetState.NORMAL,
    val gnss: RestrictionTargetState = RestrictionTargetState.NORMAL,
    val camera: RestrictionTargetState = RestrictionTargetState.NORMAL,
    val microphone: RestrictionTargetState = RestrictionTargetState.NORMAL,
    val sensorsRestricted: Set<Int> = emptySet(),
    val killSwitchActive: Boolean = false,
)

data class AccessPolicy(
    val adbRestricted: Boolean = false,
    val usbDataRestricted: Boolean = false,
    val unknownSourcesBlocked: Boolean = true,
    val accessibilityAllowlist: Set<String> = emptySet(),
    val notificationListenerAllowlist: Set<String> = emptySet(),
)

data class IntegrityPolicy(
    val enabled: Boolean = true,
    val failClosed: Boolean = true,
    val verifyIntervalMinutes: Int = 60,
)

data class LockdownSnapshot(
    val networkEnabled: Boolean = false,
    val airplaneModeOn: Boolean = false,
    val wifiEnabled: Boolean = false,
    val bluetoothEnabled: Boolean = false,
    val nfcEnabled: Boolean = false,
    val cellularDataEnabled: Boolean = false,
    val gnssEnabled: Boolean = false,
)

data class EmergencyProfile(
    val applyNetworkLockdown: Boolean = true,
    val disableWifi: Boolean = true,
    val disableBluetooth: Boolean = true,
    val disableNfc: Boolean = true,
    val disableCellular: Boolean = true,
    val disableGnss: Boolean = true,
    val restrictCamera: Boolean = true,
    val restrictMicrophone: Boolean = true,
    val restrictSensors: Boolean = true,
    val applyExecutionLockdown: Boolean = false,
    val restrictAdb: Boolean = false,
    val restrictUsbData: Boolean = true,
    val lockdownActive: Boolean = false,
    val savedState: LockdownSnapshot? = null,
)

data class PolicyValidationResult(
    val valid: Boolean,
    val errors: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
)

data class PolicySnapshot(
    val policy: SentinelPolicy,
    val checksumSha256: String,
    val createdEpochMs: Long = System.currentTimeMillis(),
)

data class CompiledNetworkPlan(
    val mode: GlobalOpMode,
    val enabled: Boolean,
    val defaultDeny: Boolean,
    val ipv4: Boolean,
    val ipv6: Boolean,
    val allowTcp: Boolean,
    val allowUdp: Boolean,
    val allowIcmp: Boolean,
    val effectiveAllowedUids: Set<Int>,
    val explicitBlockedUids: Set<Int>,
    val blockedInterfaces: Set<String>,
    val allowLoopback: Boolean,
    val allowDhcpDnsControl: Boolean,
)
