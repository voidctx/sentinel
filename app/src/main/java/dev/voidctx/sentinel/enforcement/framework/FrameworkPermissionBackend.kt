package dev.voidctx.sentinel.enforcement.framework

import android.content.Context
import android.provider.Settings
import dev.voidctx.sentinel.core.CapabilityIds
import dev.voidctx.sentinel.core.CapabilityRegistry
import dev.voidctx.sentinel.enforcement.root.RootSystemBackend

data class AccessAuditItem(
    val id: String,
    val title: String,
    val permissionState: String,
    val appOpsState: String,
    val effectiveState: String,
    val detail: String,
)

class FrameworkPermissionBackend(
    private val context: Context,
    private val capabilities: CapabilityRegistry,
) {
    fun getEnabledAccessibilityServices(): List<String> = runCatching {
        Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        )?.split(":")?.filter { it.isNotBlank() } ?: emptyList()
    }.getOrDefault(emptyList())

    fun getEnabledNotificationListeners(): List<String> = runCatching {
        Settings.Secure.getString(
            context.contentResolver,
            "enabled_notification_listeners"
        )?.split(":")?.filter { it.isNotBlank() } ?: emptyList()
    }.getOrDefault(emptyList())

    fun isAdbEnabled(): Boolean? = runCatching {
        Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED) == 1
    }.getOrNull()

    fun isInstallUnknownAppsDefault(): String {
        return if (capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)) {
            RootSystemBackend.readSetting("secure", "install_non_market_apps")
        } else "Per-app on Android 14+ (AppOps)"
    }

    fun inspectAuditItems(): List<AccessAuditItem> {
        val hasRoot = capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)
        val adb = isAdbEnabled()
        val accServices = getEnabledAccessibilityServices()
        val notifListeners = getEnabledNotificationListeners()
        val usbCfg = if (hasRoot) RootSystemBackend.getProp("sys.usb.state") else "restricted"
        val adbKeys = if (hasRoot) {
            dev.voidctx.sentinel.enforcement.root.RootShell.exec(
                listOf("sh", "-c", "wc -l < /data/misc/adb/adb_keys 2>/dev/null || echo 0")
            ).stdout.trim()
        } else "restricted"

        return listOf(
            AccessAuditItem(
                id = "adb",
                title = "USB Debugging (ADB)",
                permissionState = when (adb) { true -> "ENABLED"; false -> "DISABLED"; null -> "UNKNOWN" },
                appOpsState = "Global setting",
                effectiveState = when (adb) { true -> "ACTIVE"; false -> "BLOCKED"; null -> "UNVERIFIED" },
                detail = "Authorized ADB keys count: $adbKeys"
            ),
            AccessAuditItem(
                id = "usb_data",
                title = "USB Data State",
                permissionState = usbCfg.ifBlank { "unknown" },
                appOpsState = "Kernel USB gadget",
                effectiveState = if (usbCfg.contains("mtp") || usbCfg.contains("adb")) "DATA_ACTIVE" else "RESTRICTED/UNKNOWN",
                detail = "sys.usb.state=$usbCfg"
            ),
            AccessAuditItem(
                id = "accessibility",
                title = "Accessibility Services",
                permissionState = "${accServices.size} enabled",
                appOpsState = if (hasRoot) "Inspectable via cmd appops" else "Requires root",
                effectiveState = if (accServices.isEmpty()) "NONE_ACTIVE" else "ACTIVE",
                detail = if (accServices.isEmpty()) "No third-party accessibility services active" else accServices.joinToString("\n")
            ),
            AccessAuditItem(
                id = "notifications",
                title = "Notification Listeners",
                permissionState = "${notifListeners.size} enabled",
                appOpsState = if (hasRoot) "Inspectable via cmd appops" else "Requires root",
                effectiveState = if (notifListeners.isEmpty()) "NONE_ACTIVE" else "ACTIVE",
                detail = if (notifListeners.isEmpty()) "No notification listeners active" else notifListeners.joinToString("\n")
            ),
            AccessAuditItem(
                id = "unknown_sources",
                title = "Unknown-source Installation",
                permissionState = "REQUEST_INSTALL_PACKAGES",
                appOpsState = "OP_REQUEST_INSTALL_PACKAGES",
                effectiveState = "PER_APP_CONTROLLED",
                detail = isInstallUnknownAppsDefault()
            ),
            AccessAuditItem(
                id = "clipboard",
                title = "Clipboard Access",
                permissionState = "Framework protected (Android 14+)",
                appOpsState = "OP_READ_CLIPBOARD / ACCESS_RESTRICTED_SETTINGS",
                effectiveState = if (hasRoot) "AUDITABLE" else "PLATFORM_ENFORCED",
                detail = "Background clipboard reads blocked by Android; toast notification shown on access"
            ),
        )
    }
}
