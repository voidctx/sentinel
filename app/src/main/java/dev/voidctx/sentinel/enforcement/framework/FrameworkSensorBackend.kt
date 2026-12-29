package dev.voidctx.sentinel.enforcement.framework

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorManager

data class SensorInfo(
    val type: Int,
    val name: String,
    val vendor: String,
    val version: Int,
    val resolution: Float,
    val maxRange: Float,
    val powerMa: Float,
    val reportingMode: String,
    val isWakeUp: Boolean,
)

class FrameworkSensorBackend(private val context: Context) {

    fun listSensors(): List<SensorInfo> {
        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return emptyList()
        return sm.getSensorList(Sensor.TYPE_ALL).map { s ->
            SensorInfo(
                type = s.type,
                name = s.name,
                vendor = s.vendor,
                version = s.version,
                resolution = s.resolution,
                maxRange = s.maximumRange,
                powerMa = s.power,
                reportingMode = when (s.reportingMode) {
                    Sensor.REPORTING_MODE_CONTINUOUS -> "CONTINUOUS"
                    Sensor.REPORTING_MODE_ON_CHANGE -> "ON_CHANGE"
                    Sensor.REPORTING_MODE_ONE_SHOT -> "ONE_SHOT"
                    Sensor.REPORTING_MODE_SPECIAL_TRIGGER -> "SPECIAL_TRIGGER"
                    else -> "UNKNOWN"
                },
                isWakeUp = s.isWakeUpSensor,
            )
        }.sortedBy { it.name.lowercase() }
    }

    fun hasSensorType(type: Int): Boolean {
        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return false
        return sm.getDefaultSensor(type) != null
    }
}
