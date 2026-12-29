package dev.voidctx.sentinel.enforcement.root

import java.io.File

object RootHardwareBackend {

    fun setWifiEnabled(enabled: Boolean): ShellResult =
        RootShell.exec(listOf("svc", "wifi", if (enabled) "enable" else "disable"))

    fun setCellularDataEnabled(enabled: Boolean): ShellResult =
        RootShell.exec(listOf("svc", "data", if (enabled) "enable" else "disable"))

    fun setAirplaneMode(enabled: Boolean): ShellResult {
        val state = if (enabled) "enable" else "disable"
        val r = RootShell.exec(listOf("cmd", "connectivity", "airplane-mode", state))
        if (r.exitCode == 0) return r

        val v = if (enabled) "1" else "0"
        return RootShell.exec(
            listOf(
                "sh", "-c",
                "settings put global airplane_mode_on $v && " +
                    "am broadcast -a android.intent.action.AIRPLANE_MODE --ez state $enabled"
            )
        )
    }

    fun setBluetoothEnabled(enabled: Boolean): ShellResult {
        val r = RootShell.exec(listOf("cmd", "bluetooth_manager", if (enabled) "enable" else "disable"))
        if (r.exitCode == 0) return r
        return RootShell.exec(listOf("svc", "bluetooth", if (enabled) "enable" else "disable"))
    }

    fun setNfcEnabled(enabled: Boolean): ShellResult =
        RootShell.exec(listOf("svc", "nfc", if (enabled) "enable" else "disable"))

    fun setGnssEnabled(enabled: Boolean): ShellResult =
        RootShell.exec(listOf("settings", "put", "secure", "location_mode", if (enabled) "3" else "0"))

    fun setSensorPrivacy(sensor: String, restricted: Boolean): ShellResult {
        val action = if (restricted) "enable" else "disable"
        return RootShell.exec(listOf("cmd", "sensor_privacy", action, "0", sensor))
    }

    fun setAdbEnabled(enabled: Boolean): ShellResult =
        RootShell.exec(listOf("settings", "put", "global", "adb_enabled", if (enabled) "1" else "0"))

    fun setUsbFunctions(function: String): ShellResult {
        val allowed = setOf("none", "charging", "mtp", "ptp", "rndis", "adb")
        if (function !in allowed) return ShellResult(2, "", "Unsupported USB function: $function")
        return RootShell.exec(listOf("svc", "usb", "setFunctions", function))
    }

    fun setUsbChargeOnly(chargingOnly: Boolean): ShellResult {
        val fn = if (chargingOnly) "none" else "mtp"
        val r = RootShell.exec(listOf("svc", "usb", "setFunctions", fn))
        return if (r.exitCode == 0) r else setUsbFunctions(if (chargingOnly) "charging" else "mtp")
    }

    fun setOtgPowerDisabled(disable: Boolean): ShellResult {
        val valStr = if (disable) "0" else "1"
        val candidates = listOf(
            "/sys/class/power_supply/usb/otg_switch",
            "/sys/class/power_supply/usb/otg_enable",
            "/sys/class/qcom-battery/otg_enable",
            "/sys/class/power_supply/otg/online",
        )
        val existing = candidates.firstOrNull { File(it).exists() }
        if (existing != null) {
            val r = RootShell.exec(listOf("sh", "-c", "echo $valStr > ${RootShell.quoteArg(existing)}"))
            if (r.exitCode == 0) return ShellResult(0, "OTG switch set via $existing", "")
        }

        val role = if (disable) "device" else "host"
        val res = RootShell.exec(listOf("sh", "-c", "dumpsys usb >/dev/null 2>&1 && svc usb setScreenUnlockedFunctions none"))
        return if (existing == null && res.exitCode != 0) {
            ShellResult(1, "", "OTG VBUS hardware switch not exposed on this kernel (role=$role)")
        } else {
            ShellResult(res.exitCode, if (disable) "USB host/OTG restricted (best-effort)" else "USB host restored", res.stderr)
        }
    }
}
