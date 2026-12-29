package dev.voidctx.sentinel.core

import android.content.Context
import android.util.AtomicFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

class StateRepository(context: Context) : PolicyStore {

    private val policyFile = File(context.filesDir, "sentinel_policy.json")
    private val safeModeFlag = File(context.filesDir, "SAFE_MODE")

    override fun loadPolicy(): SentinelPolicy? = readFile(policyFile)

    override fun savePolicy(policy: SentinelPolicy): Boolean = writeFile(policyFile, policy)

    fun isSafeModeFlagPresent(): Boolean = safeModeFlag.exists()

    fun setSafeModeFlag(enabled: Boolean): Boolean = runCatching {
        if (enabled) {
            safeModeFlag.writeText("1")
        } else if (safeModeFlag.exists()) {
            return@runCatching safeModeFlag.delete()
        }
        true
    }.getOrDefault(false)

    private fun writeFile(file: File, policy: SentinelPolicy): Boolean = runCatching {
        val atomic = AtomicFile(file)
        val out = atomic.startWrite()
        try {
            out.write(serialize(policy).toString().toByteArray(Charsets.UTF_8))
            atomic.finishWrite(out)
        } catch (t: Throwable) {
            atomic.failWrite(out)
            throw t
        }
        true
    }.getOrDefault(false)

    private fun readFile(file: File): SentinelPolicy? {
        if (!file.exists()) return null
        return runCatching {
            val text = AtomicFile(file).readFully().toString(Charsets.UTF_8)
            deserialize(JSONObject(text))
        }.getOrNull()
    }

    private fun serialize(p: SentinelPolicy): JSONObject = JSONObject().apply {
        put("version", p.version)
        put("mode", p.mode.id)
        put("modeSelectedByUser", p.modeSelectedByUser)
        put("bootAutoApply", p.bootAutoApply)
        put("safeMode", p.safeMode)
        put("updatedEpochMs", p.updatedEpochMs)

        put("network", JSONObject().apply {
            put("enabled", p.network.enabled)
            put("defaultDeny", p.network.defaultDeny)
            put("ipv4", p.network.ipv4)
            put("ipv6", p.network.ipv6)
            put("allowTcp", p.network.allowTcp)
            put("allowUdp", p.network.allowUdp)
            put("allowIcmp", p.network.allowIcmp)
            put("allowedUids", JSONArray(p.network.allowedUids.sorted()))
            put("blockedUids", JSONArray(p.network.blockedUids.sorted()))
            put("allowedPackages", JSONArray(p.network.allowedPackages.sorted()))
            put("blockedPackages", JSONArray(p.network.blockedPackages.sorted()))
            put("blockedInterfaces", JSONArray(p.network.blockedInterfaces.sorted()))
            put("allowLoopback", p.network.allowLoopback)
            put("allowDhcpDnsControl", p.network.allowDhcpDnsControl)
            put("failClosed", p.network.failClosed)
        })

        put("execution", JSONObject().apply {
            put("enabled", p.execution.enabled)
            put("defaultDeny", p.execution.defaultDeny)
            put("allowedUids", JSONArray(p.execution.allowedUids.sorted()))
            put("deniedUids", JSONArray(p.execution.deniedUids.sorted()))
            put("allowedPackages", JSONArray(p.execution.allowedPackages.sorted()))
            put("deniedPackages", JSONArray(p.execution.deniedPackages.sorted()))
            put("failClosed", p.execution.failClosed)
            put("temporaryAllowedUids", JSONObject().apply {
                p.execution.temporaryAllowedUids.forEach { (uid, exp) -> put(uid.toString(), exp) }
            })
        })

        put("access", JSONObject().apply {
            put("adbRestricted", p.access.adbRestricted)
            put("usbDataRestricted", p.access.usbDataRestricted)
            put("unknownSourcesBlocked", p.access.unknownSourcesBlocked)
        })

        put("emergencyProfile", JSONObject().apply {
            put("lockdownActive", p.emergencyProfile.lockdownActive)
            p.emergencyProfile.savedState?.let { s ->
                put("savedState", JSONObject().apply {
                    put("networkEnabled", s.networkEnabled)
                    put("airplaneModeOn", s.airplaneModeOn)
                    put("wifiEnabled", s.wifiEnabled)
                    put("bluetoothEnabled", s.bluetoothEnabled)
                    put("nfcEnabled", s.nfcEnabled)
                    put("cellularDataEnabled", s.cellularDataEnabled)
                    put("gnssEnabled", s.gnssEnabled)
                })
            }
        })
    }

    private fun deserialize(j: JSONObject): SentinelPolicy {
        val net = j.optJSONObject("network")
        val exec = j.optJSONObject("execution")
        val acc = j.optJSONObject("access")
        val em = j.optJSONObject("emergencyProfile")
        val saved = em?.optJSONObject("savedState")

        val tempMap = LinkedHashMap<Int, Long>()
        exec?.optJSONObject("temporaryAllowedUids")?.let { obj ->
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                k.toIntOrNull()?.let { uid -> tempMap[uid] = obj.optLong(k, 0L) }
            }
        }

        return SentinelPolicy(
            version = j.optInt("version", 1),
            mode = GlobalOpMode.fromId(j.optString("mode")) ?: GlobalOpMode.ROOT,
            modeSelectedByUser = j.optBoolean("modeSelectedByUser", false),
            bootAutoApply = j.optBoolean("bootAutoApply", false),
            safeMode = j.optBoolean("safeMode", false),
            updatedEpochMs = j.optLong("updatedEpochMs", System.currentTimeMillis()),
            network = if (net == null) NetworkPolicy() else NetworkPolicy(
                enabled = net.optBoolean("enabled", false),
                defaultDeny = net.optBoolean("defaultDeny", true),
                ipv4 = net.optBoolean("ipv4", true),
                ipv6 = net.optBoolean("ipv6", true),
                allowTcp = net.optBoolean("allowTcp", true),
                allowUdp = net.optBoolean("allowUdp", true),
                allowIcmp = net.optBoolean("allowIcmp", true),
                allowedUids = net.optJSONArray("allowedUids").toIntSet(setOf(0, 1000, 1051, 1073)),
                blockedUids = net.optJSONArray("blockedUids").toIntSet(emptySet()),
                allowedPackages = net.optJSONArray("allowedPackages").toStringSet(),
                blockedPackages = net.optJSONArray("blockedPackages").toStringSet(),
                blockedInterfaces = net.optJSONArray("blockedInterfaces").toStringSet(),
                allowLoopback = net.optBoolean("allowLoopback", true),
                allowDhcpDnsControl = net.optBoolean("allowDhcpDnsControl", true),
                failClosed = net.optBoolean("failClosed", true),
            ),
            execution = if (exec == null) ExecutionPolicy() else ExecutionPolicy(
                enabled = exec.optBoolean("enabled", false),
                defaultDeny = exec.optBoolean("defaultDeny", true),
                allowedUids = exec.optJSONArray("allowedUids").toIntSet(CriticalIdentityRegistry.defaultProtectedUids()) +
                    CriticalIdentityRegistry.defaultProtectedUids(),
                temporaryAllowedUids = tempMap,
                deniedUids = exec.optJSONArray("deniedUids").toIntSet(emptySet()),
                allowedPackages = exec.optJSONArray("allowedPackages").toStringSet(),
                deniedPackages = exec.optJSONArray("deniedPackages").toStringSet(),
                failClosed = exec.optBoolean("failClosed", true),
            ),
            access = if (acc == null) AccessPolicy() else AccessPolicy(
                adbRestricted = acc.optBoolean("adbRestricted", false),
                usbDataRestricted = acc.optBoolean("usbDataRestricted", false),
                unknownSourcesBlocked = acc.optBoolean("unknownSourcesBlocked", true),
            ),
            emergencyProfile = if (em == null) EmergencyProfile() else EmergencyProfile(
                lockdownActive = em.optBoolean("lockdownActive", false),
                savedState = saved?.let {
                    LockdownSnapshot(
                        networkEnabled = it.optBoolean("networkEnabled", false),
                        airplaneModeOn = it.optBoolean("airplaneModeOn", false),
                        wifiEnabled = it.optBoolean("wifiEnabled", false),
                        bluetoothEnabled = it.optBoolean("bluetoothEnabled", false),
                        nfcEnabled = it.optBoolean("nfcEnabled", false),
                        cellularDataEnabled = it.optBoolean("cellularDataEnabled", false),
                        gnssEnabled = it.optBoolean("gnssEnabled", false),
                    )
                }
            )
        )
    }

    private fun JSONArray?.toIntSet(default: Set<Int>): Set<Int> {
        if (this == null) return default
        val out = LinkedHashSet<Int>(length())
        for (i in 0 until length()) out += optInt(i)
        return out
    }

    private fun JSONArray?.toStringSet(): Set<String> {
        if (this == null) return emptySet()
        val out = LinkedHashSet<String>(length())
        for (i in 0 until length()) optString(i).takeIf { it.isNotBlank() }?.let(out::add)
        return out
    }
}
