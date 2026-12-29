package dev.voidctx.sentinel.core

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import dev.voidctx.sentinel.enforcement.root.RootShell
import java.io.File

data class ResolvedPackage(
    val packageName: String,
    val label: String,
    val uid: Int,
    val userId: Int,
    val sharedUserId: String?,
    val isSystemApp: Boolean,
    val isEnabled: Boolean,
    val versionName: String,
    val versionCode: Long,
    val apkPath: String,
    val installerPackage: String?,
)

enum class UidKind(val label: String) {
    CRITICAL("Critical"),
    SYSTEM_DAEMON("Daemon"),
    APP("App"),
    SHARED_UID("Shared"),
    ISOLATED("Isolated"),
    SDK_SANDBOX("Sandbox"),
    OTHER("Other"),
}

data class ResolvedUidEntry(
    val uid: Int,
    val userId: Int,
    val title: String,
    val subtitle: String,
    val kind: UidKind,
    val isCritical: Boolean,
    val isSystem: Boolean,
    val isShared: Boolean,
    val packages: List<ResolvedPackage>,
    val activeProcessCount: Int,
)

class PackageResolver(private val context: Context) {

    fun listPackages(): List<ResolvedPackage> {
        val pm = context.packageManager
        val selfPkg = context.packageName

        val primaryPackages = runCatching {
            pm.getInstalledPackages(PackageManager.MATCH_DISABLED_COMPONENTS)
        }.getOrDefault(emptyList())

        var liveEnabledSet: Set<String>? = null
        var liveDisabledSet: Set<String>? = null
        var liveAllUser0Set: Set<String>? = null
        var multiUserLines: List<String> = emptyList()

        if (RootShell.isAvailable() || RootShell.probeRoot().available) {
            val res = RootShell.exec(
                listOf(
                    "sh", "-c",
                    "echo '===E==='; pm list packages -e --user 0; " +
                        "echo '===D==='; pm list packages -d --user 0; " +
                        "echo '===U==='; pm list packages -U --user all"
                ),
                timeoutMs = 7000
            )
            if (res.exitCode == 0 && res.stdout.contains("===E===")) {
                val sections = parsePmSections(res.stdout)
                liveEnabledSet = sections.first
                liveDisabledSet = sections.second
                liveAllUser0Set = sections.first + sections.second
                multiUserLines = sections.third
            }
        }

        val byPkgAndUid = LinkedHashMap<String, ResolvedPackage>()
        primaryPackages.forEach { pkg ->
            if (pkg.packageName == selfPkg) return@forEach
            val appInfo = pkg.applicationInfo ?: return@forEach
            val pkgName = pkg.packageName

            if (liveAllUser0Set != null && liveAllUser0Set.isNotEmpty() && pkgName !in liveAllUser0Set) {
                return@forEach
            }
            val uid = appInfo.uid
            val isEnabledLive = when {
                liveDisabledSet != null && pkgName in liveDisabledSet -> false
                liveEnabledSet != null && pkgName in liveEnabledSet -> true
                else -> appInfo.enabled
            }
            val entry = ResolvedPackage(
                packageName = pkgName,
                label = runCatching { pm.getApplicationLabel(appInfo).toString() }.getOrDefault(pkgName),
                uid = uid,
                userId = CriticalIdentityRegistry.userIdFor(uid),
                sharedUserId = pkg.sharedUserId,
                isSystemApp = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0,
                isEnabled = isEnabledLive,
                versionName = pkg.versionName ?: "?",
                versionCode = pkg.longVersionCode,
                apkPath = appInfo.sourceDir ?: "",
                installerPackage = runCatching {
                    pm.getInstallSourceInfo(pkgName).installingPackageName
                }.getOrNull(),
            )
            byPkgAndUid["$uid:$pkgName"] = entry
        }

        if (multiUserLines.isNotEmpty()) {
            val baseByPkg = byPkgAndUid.values.associateBy { it.packageName }
            multiUserLines.forEach { line ->
                val match = PKG_LINE_REGEX.find(line) ?: return@forEach
                val pkgName = match.groupValues[1]
                if (pkgName == selfPkg) return@forEach
                val uid = match.groupValues[2].toIntOrNull() ?: return@forEach
                val key = "$uid:$pkgName"
                if (!byPkgAndUid.containsKey(key)) {
                    val template = baseByPkg[pkgName]
                    byPkgAndUid[key] = ResolvedPackage(
                        packageName = pkgName,
                        label = template?.label ?: pkgName.substringAfterLast('.'),
                        uid = uid,
                        userId = CriticalIdentityRegistry.userIdFor(uid),
                        sharedUserId = template?.sharedUserId,
                        isSystemApp = template?.isSystemApp ?: false,
                        isEnabled = template?.isEnabled ?: true,
                        versionName = template?.versionName ?: "?",
                        versionCode = template?.versionCode ?: 0L,
                        apkPath = template?.apkPath ?: "",
                        installerPackage = template?.installerPackage,
                    )
                }
            }
        }

        return byPkgAndUid.values.sortedWith(
            compareBy<ResolvedPackage> { it.userId }
                .thenBy { it.label.lowercase() }
                .thenBy { it.packageName }
        )
    }

    fun buildUidCatalog(packages: List<ResolvedPackage> = listPackages()): List<ResolvedUidEntry> {
        val selfUid = android.os.Process.myUid()
        val grouped = packages.groupBy { it.uid }
        val procCounts = readProcUidCounts()
        val allUids = LinkedHashSet<Int>()

        CriticalIdentityRegistry.identities.forEach { allUids += it.uid }
        allUids += grouped.keys
        allUids += procCounts.keys

        if (grouped[selfUid].isNullOrEmpty()) {
            allUids.remove(selfUid)
        }

        return allUids.sorted().map { uid ->
            val pkgs = grouped[uid].orEmpty().sortedBy { it.label.lowercase() }
            val known = CriticalIdentityRegistry.identityFor(uid)
            val isCritical = CriticalIdentityRegistry.isProtected(uid)
            val isShared = pkgs.size > 1 || pkgs.any { it.sharedUserId != null }
            val isIsolated = CriticalIdentityRegistry.isIsolatedUid(uid)
            val isSandbox = CriticalIdentityRegistry.isSdkSandboxUid(uid)
            val isDaemon = CriticalIdentityRegistry.isSystemDaemonUid(uid)
            val userId = CriticalIdentityRegistry.userIdFor(uid)

            val kind = when {
                isShared -> UidKind.SHARED_UID
                isCritical -> UidKind.CRITICAL
                isIsolated -> UidKind.ISOLATED
                isSandbox -> UidKind.SDK_SANDBOX
                pkgs.isNotEmpty() -> UidKind.APP
                isDaemon -> UidKind.SYSTEM_DAEMON
                else -> UidKind.OTHER
            }

            val title = when {
                isShared && known != null -> "${known.name} (${pkgs.size} packages)"
                isShared && pkgs.isNotEmpty() -> pkgs.first().sharedUserId ?: "shared_uid_$uid"
                pkgs.size == 1 -> pkgs.first().label
                known != null -> known.name
                isIsolated -> "isolated_process"
                isSandbox -> "sdk_sandbox"
                else -> "uid_$uid"
            }

            val subtitle = when {
                isShared -> "${pkgs.size} packages share UID $uid — tap to configure"
                pkgs.size == 1 -> pkgs.first().packageName
                known != null -> known.role
                isIsolated -> "Isolated sandbox process (user $userId)"
                isSandbox -> "SDK sandbox runtime (user $userId)"
                else -> "Native / kernel / vendor identity"
            }

            ResolvedUidEntry(
                uid = uid,
                userId = userId,
                title = title,
                subtitle = subtitle,
                kind = kind,
                isCritical = isCritical,
                isSystem = isDaemon || pkgs.any { it.isSystemApp },
                isShared = isShared,
                packages = pkgs,
                activeProcessCount = procCounts[uid] ?: 0,
            )
        }
    }

    private fun parsePmSections(output: String): Triple<Set<String>, Set<String>, List<String>> {
        val enabled = LinkedHashSet<String>()
        val disabled = LinkedHashSet<String>()
        val multi = ArrayList<String>()
        var section = 0
        output.lineSequence().forEach { raw ->
            val line = raw.trim()
            when (line) {
                "===E===" -> section = 1
                "===D===" -> section = 2
                "===U===" -> section = 3
                else -> when (section) {
                    1 -> if (line.startsWith("package:")) enabled += line.removePrefix("package:").trim()
                    2 -> if (line.startsWith("package:")) disabled += line.removePrefix("package:").trim()
                    3 -> if (line.startsWith("package:")) multi += line
                }
            }
        }
        return Triple(enabled, disabled, multi)
    }

    private fun readProcUidCounts(): Map<Int, Int> {
        val counts = HashMap<Int, Int>()
        val procDirs = File("/proc").listFiles { f -> f.isDirectory && f.name.all { it.isDigit() } }
            ?: return counts
        procDirs.forEach { dir ->
            runCatching {
                File(dir, "status").useLines { lines ->
                    lines.firstOrNull { it.startsWith("Uid:") }?.let { line ->
                        val uid = line.substringAfter(':').trim().split(Regex("\\s+")).firstOrNull()?.toIntOrNull()
                        if (uid != null && uid >= 0) counts[uid] = (counts[uid] ?: 0) + 1
                    }
                }
            }
        }
        return counts
    }

    fun packagesForUid(uid: Int): List<String> = runCatching {
        context.packageManager.getPackagesForUid(uid)?.toList() ?: emptyList()
    }.getOrDefault(emptyList())

    companion object {
        private val PKG_LINE_REGEX = Regex("^package:(\\S+)\\s+uid:(\\d+)")
    }
}
