package dev.voidctx.sentinel.modules

import android.hardware.Sensor
import dev.voidctx.sentinel.core.CapabilityIds
import dev.voidctx.sentinel.core.CapabilityRegistry
import dev.voidctx.sentinel.core.EnforcementGrade
import dev.voidctx.sentinel.core.EnforcementResult
import dev.voidctx.sentinel.core.ModuleHealth
import dev.voidctx.sentinel.core.ModuleStatus
import dev.voidctx.sentinel.core.PolicyEngine
import dev.voidctx.sentinel.enforcement.framework.FrameworkRadioBackend
import dev.voidctx.sentinel.enforcement.framework.FrameworkSensorBackend
import dev.voidctx.sentinel.enforcement.root.RootHardwareBackend
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class HardwareTargetState(
    val id: String,
    val label: String,
    val category: String,
    val present: Boolean,
    val restrictedOrOff: Boolean?,
    val enforcementNote: String,
    val controllable: Boolean,
    val limitation: String,
)

data class KillSwitchStepResult(
    val target: String,
    val success: Boolean,
    val verifiedState: String,
)

data class KillSwitchReport(
    val totalSteps: Int,
    val succeededSteps: Int,
    val steps: List<KillSwitchStepResult>,
    val overallStatus: ModuleStatus,
    val timestampEpochMs: Long = System.currentTimeMillis(),
)

class HardwareControlModule(
    private val policyEngine: PolicyEngine,
    private val capabilities: CapabilityRegistry,
    private val radioBackend: FrameworkRadioBackend,
    private val sensorBackend: FrameworkSensorBackend,
) {
    private val _health = MutableStateFlow(
        ModuleHealth(
            moduleId = "hardware",
            displayName = "Hardware Security",
            status = ModuleStatus.DISABLED,
            grade = EnforcementGrade.DISABLED,
            backendUsed = "framework/root",
            detail = "No active hardware restrictions"
        )
    )
    val health: StateFlow<ModuleHealth> = _health.asStateFlow()

    private val _lastKillSwitchReport = MutableStateFlow<KillSwitchReport?>(null)
    val lastKillSwitchReport: StateFlow<KillSwitchReport?> = _lastKillSwitchReport.asStateFlow()

    fun enumerateTargets(): List<HardwareTargetState> {
        val radios = radioBackend.queryStates()
        val hasRoot = capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)
        val hasSensorPriv = capabilities.isAvailable(CapabilityIds.ROOT_CMD_SENSOR_PRIVACY)
        val policy = policyEngine.policy().hardware

        val targets = mutableListOf(
            HardwareTargetState(
                id = "wifi", label = "Wi-Fi", category = "Radio",
                present = radios.wifiPresent,
                restrictedOrOff = radios.wifiEnabled?.not(),
                enforcementNote = if (hasRoot) "svc wifi disable/enable" else "Requires root",
                controllable = radios.wifiPresent && hasRoot,
                limitation = "Disables Wi-Fi radio at Android framework level; firmware power state depends on vendor HAL."
            ),
            HardwareTargetState(
                id = "bluetooth", label = "Bluetooth", category = "Radio",
                present = radios.bluetoothPresent,
                restrictedOrOff = radios.bluetoothEnabled?.not(),
                enforcementNote = if (hasRoot) "cmd bluetooth_manager disable/enable" else "Requires root",
                controllable = radios.bluetoothPresent && hasRoot,
                limitation = "Disables Bluetooth adapter; BLE scanning policy may differ on vendor builds."
            ),
            HardwareTargetState(
                id = "nfc", label = "NFC", category = "Radio",
                present = radios.nfcPresent,
                restrictedOrOff = radios.nfcEnabled?.not(),
                enforcementNote = if (hasRoot) "svc nfc disable/enable" else "Requires root",
                controllable = radios.nfcPresent && hasRoot,
                limitation = "Disables NFC reader/HCE; hardware-backed secure element power is vendor-controlled."
            ),
            HardwareTargetState(
                id = "cellular", label = "Cellular Data", category = "Radio",
                present = radios.cellularPresent,
                restrictedOrOff = radios.cellularDataEnabled?.not(),
                enforcementNote = if (hasRoot) "svc data disable/enable" else "Requires root",
                controllable = radios.cellularPresent && hasRoot,
                limitation = "Disables mobile data session; does NOT power down baseband modem or prevent modem signalling."
            ),
            HardwareTargetState(
                id = "gnss", label = "GNSS / Location", category = "Radio",
                present = radios.gnssPresent,
                restrictedOrOff = radios.gnssEnabled?.not(),
                enforcementNote = if (hasRoot) "settings secure location_mode" else "Requires root",
                controllable = radios.gnssPresent && hasRoot,
                limitation = "Disables Android location services; baseband E911/SUPL remains controlled by modem."
            ),
            HardwareTargetState(
                id = "camera", label = "Camera Privacy", category = "Privacy",
                present = capabilities.isAvailable(CapabilityIds.ANDROID_CAMERA),
                restrictedOrOff = policy.camera != dev.voidctx.sentinel.core.RestrictionTargetState.NORMAL,
                enforcementNote = if (hasSensorPriv) "cmd sensor_privacy (camera)" else "Root CLI unavailable",
                controllable = capabilities.isAvailable(CapabilityIds.ANDROID_CAMERA) && hasSensorPriv,
                limitation = "Blocks app camera access via SensorPrivacyManager; does not physically disconnect camera module."
            ),
            HardwareTargetState(
                id = "microphone", label = "Microphone Privacy", category = "Privacy",
                present = capabilities.isAvailable(CapabilityIds.ANDROID_MIC),
                restrictedOrOff = policy.microphone != dev.voidctx.sentinel.core.RestrictionTargetState.NORMAL,
                enforcementNote = if (hasSensorPriv) "cmd sensor_privacy (microphone)" else "Root CLI unavailable",
                controllable = capabilities.isAvailable(CapabilityIds.ANDROID_MIC) && hasSensorPriv,
                limitation = "Mutes app mic capture via SensorPrivacyManager; does not power down physical MEMS mic."
            ),
        )

        val motionSensors = listOf(
            Sensor.TYPE_ACCELEROMETER to "Accelerometer",
            Sensor.TYPE_GYROSCOPE to "Gyroscope",
            Sensor.TYPE_MAGNETIC_FIELD to "Magnetometer",
            Sensor.TYPE_PROXIMITY to "Proximity",
            Sensor.TYPE_LIGHT to "Light Sensor",
        )
        motionSensors.forEach { (type, name) ->
            val present = sensorBackend.hasSensorType(type)
            if (present) {
                targets += HardwareTargetState(
                    id = "sensor_$type", label = name, category = "Sensor",
                    present = true,
                    restrictedOrOff = if (type in policy.sensorsRestricted) true else null,
                    enforcementNote = "Android framework global mute unsupported without Sensors Off dev toggle",
                    controllable = false,
                    limitation = "Individual sensor powering down is not safely exposed on stock HyperOS; reported honestly."
                )
            }
        }
        return targets
    }

    fun toggleTarget(id: String, restrict: Boolean): EnforcementResult {
        val r = when (id) {
            "wifi" -> RootHardwareBackend.setWifiEnabled(!restrict)
            "bluetooth" -> RootHardwareBackend.setBluetoothEnabled(!restrict)
            "nfc" -> RootHardwareBackend.setNfcEnabled(!restrict)
            "cellular" -> RootHardwareBackend.setCellularDataEnabled(!restrict)
            "gnss" -> RootHardwareBackend.setGnssEnabled(!restrict)
            "camera" -> RootHardwareBackend.setSensorPrivacy("camera", restrict)
            "microphone" -> RootHardwareBackend.setSensorPrivacy("microphone", restrict)
            else -> return EnforcementResult(
                false, ModuleStatus.UNSUPPORTED, EnforcementGrade.UNSUPPORTED,
                "framework/root", "Per-sensor hardware power toggle unsupported for $id"
            )
        }
        val ok = r.exitCode == 0
        val res = EnforcementResult(
            success = ok,
            status = if (ok) ModuleStatus.ACTIVE else ModuleStatus.FAILED,
            grade = if (ok) EnforcementGrade.REQUESTED_NOT_VERIFIED else EnforcementGrade.FAILED,
            backend = "root-framework",
            message = if (ok) "$id set to ${if (restrict) "restricted/off" else "normal"}" else r.stderr.ifBlank { "exit ${r.exitCode}" }
        )
        updateHealthFromTargets()
        return res
    }

    fun activateMasterKillSwitch(applyNetworkLockdown: () -> EnforcementResult): KillSwitchReport {
        val steps = mutableListOf<KillSwitchStepResult>()

        val netRes = applyNetworkLockdown()
        steps += KillSwitchStepResult("Network default-deny", netRes.success, "${netRes.status.label}: ${netRes.message}")

        val orderedTargets = listOf(
            "wifi" to "Wi-Fi",
            "bluetooth" to "Bluetooth",
            "nfc" to "NFC",
            "cellular" to "Cellular Data",
            "gnss" to "GNSS / Location",
            "camera" to "Camera Privacy",
            "microphone" to "Microphone Privacy",
        )
        orderedTargets.forEach { (id, label) ->
            val r = toggleTarget(id, restrict = true)
            steps += KillSwitchStepResult(label, r.success, r.message)
        }

        val radios = radioBackend.queryStates()
        if (radios.wifiPresent && radios.wifiEnabled == true) {
            steps += KillSwitchStepResult("Wi-Fi verify", false, "Still reported enabled by WifiManager")
        }
        if (radios.bluetoothPresent && radios.bluetoothEnabled == true) {
            steps += KillSwitchStepResult("Bluetooth verify", false, "Still reported enabled by BluetoothAdapter")
        }

        val succeeded = steps.count { it.success }
        val overall = when {
            succeeded == steps.size -> ModuleStatus.ACTIVE
            succeeded > 0 -> ModuleStatus.PARTIAL
            else -> ModuleStatus.FAILED
        }
        val report = KillSwitchReport(
            totalSteps = steps.size,
            succeededSteps = succeeded,
            steps = steps,
            overallStatus = overall
        )
        _lastKillSwitchReport.value = report
        policyEngine.update {
            it.copy(
                hardware = it.hardware.copy(
                    killSwitchActive = overall.isEnforcing,
                    camera = dev.voidctx.sentinel.core.RestrictionTargetState.RESTRICTED,
                    microphone = dev.voidctx.sentinel.core.RestrictionTargetState.RESTRICTED,
                )
            )
        }
        _health.value = ModuleHealth(
            moduleId = "hardware",
            displayName = "Hardware Security",
            status = overall,
            grade = if (overall == ModuleStatus.ACTIVE) EnforcementGrade.FULLY_ENFORCED else EnforcementGrade.PARTIALLY_ENFORCED,
            backendUsed = "root-framework",
            detail = "Kill switch: $succeeded/${steps.size} steps succeeded",
            lastVerifiedEpochMs = report.timestampEpochMs,
            limitations = listOf("Cellular modem baseband & physical sensor power cannot be cut via userspace APIs.")
        )
        return report
    }

    fun updateHealthFromTargets() {
        val radios = radioBackend.queryStates()
        val anyOff = listOfNotNull(
            radios.wifiEnabled?.not(),
            radios.bluetoothEnabled?.not(),
            radios.nfcEnabled?.not(),
            radios.cellularDataEnabled?.not(),
            radios.gnssEnabled?.not(),
        ).any { it }
        _health.value = ModuleHealth(
            moduleId = "hardware",
            displayName = "Hardware Security",
            status = if (anyOff || policyEngine.policy().hardware.killSwitchActive) ModuleStatus.PARTIAL else ModuleStatus.ACTIVE,
            grade = EnforcementGrade.PARTIALLY_ENFORCED,
            backendUsed = "framework/root",
            detail = if (anyOff) "One or more radios/privacy switches restricted" else "All enumerated radios active",
            lastVerifiedEpochMs = System.currentTimeMillis(),
            limitations = listOf("Distinguishes Android framework access blocking from physical power cutoff.")
        )
    }
}
