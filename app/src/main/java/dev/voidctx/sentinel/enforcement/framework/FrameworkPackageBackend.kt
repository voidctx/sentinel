package dev.voidctx.sentinel.enforcement.framework

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager

data class PackageDetailInfo(
    val packageName: String,
    val versionName: String,
    val apkPath: String,
    val requestedPermissions: List<String>,
    val grantedPermissions: List<String>,
    val activities: List<String>,
    val services: List<String>,
    val providers: List<String>,
)

class FrameworkPackageBackend(private val context: Context) {

    fun inspectPackage(packageName: String): PackageDetailInfo? = runCatching {
        val pm = context.packageManager
        val flags = PackageManager.GET_PERMISSIONS or
            PackageManager.GET_ACTIVITIES or
            PackageManager.GET_SERVICES or
            PackageManager.GET_PROVIDERS
        val info = pm.getPackageInfo(packageName, flags)
        val reqPerms = info.requestedPermissions?.toList() ?: emptyList()
        val permFlags = info.requestedPermissionsFlags
        val granted = reqPerms.filterIndexed { idx, _ ->
            permFlags != null && idx < permFlags.size &&
                (permFlags[idx] and android.content.pm.PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
        }
        PackageDetailInfo(
            packageName = packageName,
            versionName = info.versionName ?: "?",
            apkPath = info.applicationInfo?.sourceDir ?: "",
            requestedPermissions = reqPerms,
            grantedPermissions = granted,
            activities = info.activities?.map { it.name } ?: emptyList(),
            services = info.services?.map { it.name } ?: emptyList(),
            providers = info.providers?.map { it.name } ?: emptyList(),
        )
    }.getOrNull()

    fun launchPackage(packageName: String): Boolean = runCatching {
        val intent = context.packageManager.getLaunchIntentForPackage(packageName) ?: return false
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(intent)
        true
    }.getOrDefault(false)
}
