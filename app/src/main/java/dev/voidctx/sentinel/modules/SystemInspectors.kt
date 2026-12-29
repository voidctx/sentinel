package dev.voidctx.sentinel.modules

import android.app.ActivityManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.StatFs
import dev.voidctx.sentinel.core.CapabilityRegistry
import dev.voidctx.sentinel.core.PackageResolver
import dev.voidctx.sentinel.core.ResolvedPackage
import dev.voidctx.sentinel.enforcement.framework.FrameworkPackageBackend
import dev.voidctx.sentinel.enforcement.framework.FrameworkSensorBackend
import dev.voidctx.sentinel.enforcement.framework.PackageDetailInfo
import dev.voidctx.sentinel.enforcement.framework.SensorInfo
import dev.voidctx.sentinel.enforcement.root.ProcessEntry
import dev.voidctx.sentinel.enforcement.root.RootPackageBackend
import dev.voidctx.sentinel.enforcement.root.RootProcessBackend
import dev.voidctx.sentinel.enforcement.root.RootSystemBackend
import dev.voidctx.sentinel.enforcement.root.ShellResult
import java.io.File
import java.net.NetworkInterface

data class NetworkInterfaceSnapshot(
    val name: String,
    val isUp: Boolean,
    val isLoopback: Boolean,
    val addresses: List<String>,
    val mtu: Int,
)

data class DeviceInfoSnapshot(
    val entries: List<Pair<String, String>>,
)

class SystemInspectors(
    private val context: Context,
    private val packageResolver: PackageResolver,
    private val packageBackend: FrameworkPackageBackend,
    private val sensorBackend: FrameworkSensorBackend,
    private val capabilities: CapabilityRegistry,
) {

    fun listPackages(): List<ResolvedPackage> = packageResolver.listPackages()
    fun inspectPackage(pkg: String): PackageDetailInfo? = packageBackend.inspectPackage(pkg)
    fun launchPackage(pkg: String): Boolean = packageBackend.launchPackage(pkg)
    fun setPackageEnabled(pkg: String, enabled: Boolean): ShellResult = RootPackageBackend.setEnabled(pkg, enabled)
    fun uninstallPackageForUser(pkg: String): ShellResult = RootPackageBackend.uninstallForUser0(pkg)

    fun listProcesses(): List<ProcessEntry> = RootProcessBackend.listProcesses()
    fun killProcess(pid: Int, uid: Int, force: Boolean = false): ShellResult = RootProcessBackend.killProcess(pid, uid, force)

    fun listServices(): List<String> = RootSystemBackend.listServices()

    fun listNetworkInterfaces(): List<NetworkInterfaceSnapshot> = runCatching {
        NetworkInterface.getNetworkInterfaces()?.toList().orEmpty().map { nif ->
            NetworkInterfaceSnapshot(
                name = nif.name,
                isUp = runCatching { nif.isUp }.getOrDefault(false),
                isLoopback = runCatching { nif.isLoopback }.getOrDefault(false),
                addresses = runCatching {
                    nif.inetAddresses.toList().mapNotNull { it.hostAddress }
                }.getOrDefault(emptyList()),
                mtu = runCatching { nif.mtu }.getOrDefault(-1),
            )
        }.sortedBy { it.name }
    }.getOrDefault(emptyList())

    fun activeTransports(): String = runCatching {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return "unknown"
        val net = cm.activeNetwork ?: return "Offline (no active network)"
        val caps = cm.getNetworkCapabilities(net) ?: return "Connected (capabilities unavailable)"
        buildList {
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) add("Wi-Fi")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) add("Cellular")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) add("Ethernet")
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) add("VPN (external)")
        }.joinToString(", ").ifBlank { "Other" }
    }.getOrDefault("unknown")

    fun routingTable(): String = RootSystemBackend.readRoutingTable()

    fun listSensors(): List<SensorInfo> = sensorBackend.listSensors()

    fun inspectDevice(): DeviceInfoSnapshot {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val memInfo = ActivityManager.MemoryInfo()
        am?.getMemoryInfo(memInfo)
        val totalRamGb = "%.2f GB".format(memInfo.totalMem / (1024.0 * 1024.0 * 1024.0))
        val availRamGb = "%.2f GB".format(memInfo.availMem / (1024.0 * 1024.0 * 1024.0))

        val stat = StatFs(Environment.getDataDirectory().path)
        val totalStorage = "%.1f GB".format(stat.totalBytes / (1024.0 * 1024.0 * 1024.0))
        val freeStorage = "%.1f GB".format(stat.availableBytes / (1024.0 * 1024.0 * 1024.0))

        val dm = context.resources.displayMetrics
        val bm = context.getSystemService(Context.BATTERY_SERVICE) as? BatteryManager
        val batCap = bm?.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)

        val entries = listOf(
            "Model" to "${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE})",
            "Hardware / SoC" to "${Build.HARDWARE} / ${Build.SOC_MODEL}",
            "Android Release" to "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
            "Build ID" to Build.DISPLAY,
            "Security Patch" to Build.VERSION.SECURITY_PATCH,
            "CPU ABIs" to Build.SUPPORTED_ABIS.joinToString(", "),
            "CPU Cores" to Runtime.getRuntime().availableProcessors().toString(),
            "Kernel" to capabilities.kernelVersion.value,
            "RAM (Avail / Total)" to "$availRamGb / $totalRamGb",
            "Data Storage (Free / Total)" to "$freeStorage / $totalStorage",
            "Display" to "${dm.widthPixels}×${dm.heightPixels} @ ${dm.densityDpi} dpi",
            "Battery" to if (batCap != null && batCap >= 0) "$batCap%" else "unknown",
            "SELinux" to capabilities.selinuxState.value,
        )
        return DeviceInfoSnapshot(entries)
    }

    fun inspectBoot(): DeviceInfoSnapshot {
        val vbState = RootSystemBackend.getPropUnprivileged("ro.boot.verifiedbootstate").ifBlank { "unknown" }
        val bootMode = RootSystemBackend.getPropUnprivileged("ro.bootmode").ifBlank { "normal" }
        val flashLocked = RootSystemBackend.getPropUnprivileged("ro.boot.flash.locked").ifBlank { "unknown" }
        val slot = RootSystemBackend.getPropUnprivileged("ro.boot.slot_suffix").ifBlank { "n/a" }
        val cmdlineReadable = File("/proc/cmdline").canRead()

        return DeviceInfoSnapshot(
            listOf(
                "Kernel" to capabilities.kernelVersion.value,
                "Boot Mode" to bootMode,
                "Verified Boot State" to vbState,
                "Bootloader Locked" to flashLocked,
                "Active Slot" to slot,
                "SELinux" to capabilities.selinuxState.value,
                "Active LSMs" to capabilities.activeLsms.value.ifBlank { "restricted" },
                "/proc/cmdline" to if (cmdlineReadable) "readable" else "restricted",
                "Root Backend" to (capabilities.get("root.available")?.reason ?: "unavailable"),
                "Boot Auto-Apply" to "Uses direct-boot aware BootReceiver (note: runs after init/system_server; early pre-network enforcement requires systemless boot integration)",
            )
        )
    }
}
