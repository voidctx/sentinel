package dev.voidctx.sentinel.core

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.SensorManager
import android.net.ConnectivityManager
import android.nfc.NfcAdapter
import android.os.Build
import dev.voidctx.sentinel.enforcement.ebpf.EbpfBridge
import dev.voidctx.sentinel.enforcement.root.RootShell
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class CapabilityState {
    AVAILABLE,
    UNAVAILABLE,
    RESTRICTED,
    UNKNOWN,
}

data class Capability(
    val id: String,
    val category: String,
    val label: String,
    val state: CapabilityState,
    val reason: String?,
    val verified: Boolean,
)

object CapabilityIds {
    const val EBPF_SYSCALL = "ebpf.syscall"
    const val EBPF_BPFFS = "ebpf.bpffs"
    const val EBPF_CGROUP = "ebpf.cgroup"
    const val EBPF_TC = "ebpf.tc"
    const val EBPF_LSM = "ebpf.lsm"
    const val EBPF_CONFIG_READABLE = "ebpf.config_readable"
    const val EBPF_LOADER_BIN = "ebpf.loader_bin"
    const val KERNEL_LKM_SUPPORT = "kernel.lkm"
    const val ROOT_AVAILABLE = "root.available"
    const val ROOT_IPTABLES = "root.iptables"
    const val ROOT_IP6TABLES = "root.ip6tables"
    const val ROOT_NFTABLES = "root.nftables"
    const val ROOT_OWNER_MATCH = "root.owner_match"
    const val ROOT_CONNTRACK_REVOKE = "root.conntrack_revoke"
    const val ROOT_CMD_SENSOR_PRIVACY = "root.cmd_sensor_privacy"
    const val ROOT_SVC_RADIO = "root.svc_radio"
    const val SELINUX_STATE = "kernel.selinux"
    const val ANDROID_SENSOR_PRIVACY = "android.sensor_privacy"
    const val ANDROID_WIFI = "android.wifi"
    const val ANDROID_BLUETOOTH = "android.bluetooth"
    const val ANDROID_NFC = "android.nfc"
    const val ANDROID_CELLULAR = "android.cellular"
    const val ANDROID_GNSS = "android.gnss"
    const val ANDROID_CAMERA = "android.camera"
    const val ANDROID_MIC = "android.microphone"
    const val ANDROID_QUERY_PACKAGES = "android.query_packages"
    const val ANDROID_APPOPS = "android.appops"
}

class CapabilityRegistry(private val context: Context) {

    private val _capabilities = MutableStateFlow<Map<String, Capability>>(emptyMap())
    val capabilities: StateFlow<Map<String, Capability>> = _capabilities.asStateFlow()

    private val _kernelVersion = MutableStateFlow("unknown")
    val kernelVersion: StateFlow<String> = _kernelVersion.asStateFlow()

    private val _selinuxState = MutableStateFlow("UNKNOWN")
    val selinuxState: StateFlow<String> = _selinuxState.asStateFlow()

    private val _activeLsms = MutableStateFlow("")
    val activeLsms: StateFlow<String> = _activeLsms.asStateFlow()

    private val _kernelConfigFlags = MutableStateFlow<Map<String, String>>(emptyMap())
    val kernelConfigFlags: StateFlow<Map<String, String>> = _kernelConfigFlags.asStateFlow()

    private val _lastProbeEpochMs = MutableStateFlow(0L)
    val lastProbeEpochMs: StateFlow<Long> = _lastProbeEpochMs.asStateFlow()

    fun get(id: String): Capability? = _capabilities.value[id]

    fun isAvailable(id: String): Boolean = _capabilities.value[id]?.state == CapabilityState.AVAILABLE

    fun recommendedMode(): GlobalOpMode {
        val map = _capabilities.value
        val kernelCapable = map[CapabilityIds.ROOT_AVAILABLE]?.state == CapabilityState.AVAILABLE && (
            (map[CapabilityIds.EBPF_SYSCALL]?.state == CapabilityState.AVAILABLE &&
                map[CapabilityIds.EBPF_BPFFS]?.state == CapabilityState.AVAILABLE) ||
                map[CapabilityIds.KERNEL_LKM_SUPPORT]?.state == CapabilityState.AVAILABLE
            )
        return if (kernelCapable) GlobalOpMode.KERNEL else GlobalOpMode.ROOT
    }

    fun refresh(): Map<String, Capability> {
        val result = LinkedHashMap<String, Capability>()

        val kernelVer = EbpfBridge.readKernelVersion()
        _kernelVersion.value = kernelVer

        val selinux = EbpfBridge.readSelinuxEnforce()
        _selinuxState.value = selinux

        val lsms = EbpfBridge.readActiveLsms()
        _activeLsms.value = lsms

        val rawCfg = EbpfBridge.readBpfKernelConfig()
        val cfgMap = parseKv(rawCfg)
        _kernelConfigFlags.value = cfgMap

        val rootProbe = RootShell.probeRoot()
        result[CapabilityIds.ROOT_AVAILABLE] = Capability(
            id = CapabilityIds.ROOT_AVAILABLE,
            category = "Root",
            label = "Root execution (su)",
            state = if (rootProbe.available) CapabilityState.AVAILABLE else CapabilityState.UNAVAILABLE,
            reason = rootProbe.detail,
            verified = rootProbe.available
        )

        val loaderPath = EbpfBridge.loaderPath(context)
        val loaderExists = java.io.File(loaderPath).let { it.exists() && it.canExecute() }
        result[CapabilityIds.EBPF_LOADER_BIN] = Capability(
            id = CapabilityIds.EBPF_LOADER_BIN,
            category = "eBPF",
            label = "Sentinel BPF loader",
            state = if (loaderExists) CapabilityState.AVAILABLE else CapabilityState.UNAVAILABLE,
            reason = if (loaderExists) loaderPath else "Executable not found at $loaderPath",
            verified = loaderExists
        )

        val unprivSyscall = EbpfBridge.probeBpfSyscall()
        val unprivBpffs = parseKv(EbpfBridge.checkBpffs())
        var bpfSyscallOk = unprivSyscall == "OK"
        var bpfSyscallReason = "unprivileged probe: $unprivSyscall"
        var bpffsOk = unprivBpffs["MOUNTED"] == "1" && unprivBpffs["ACCESS"] == "1"
        var bpffsReason = "mounted=${unprivBpffs["MOUNTED"] ?: "0"}, access=${unprivBpffs["ACCESS"] ?: "0"}"
        var bpfLsmActive = lsms.split(",").any { it.trim() == "bpf" }
        var bpfVerified = bpfSyscallOk

        if (rootProbe.available && loaderExists) {
            val privRes = RootShell.exec(listOf(loaderPath, "probe"), timeoutMs = 4000)
            val kv = parseKv(privRes.stdout)
            if (kv.containsKey("BPF_SYSCALL")) {
                bpfSyscallOk = kv["BPF_SYSCALL"] == "1"
                bpfSyscallReason = if (bpfSyscallOk) {
                    "Verified via privileged BPF_MAP_CREATE"
                } else {
                    "Privileged probe errno=${kv["BPF_ERRNO"]}"
                }
                bpfVerified = true
            }
            if (kv.containsKey("BPFFS")) {
                bpffsOk = kv["BPFFS"] == "1"
                bpffsReason = if (bpffsOk) "/sys/fs/bpf mounted (BPF_FS_MAGIC)" else "/sys/fs/bpf not mounted"
            }
            if (kv.containsKey("BPF_LSM")) {
                bpfLsmActive = kv["BPF_LSM"] == "1"
            }
            val privLsm = kv["LSM"]
            if (!privLsm.isNullOrBlank()) {
                _activeLsms.value = privLsm
            }
        } else if (!bpfSyscallOk && (unprivSyscall == "EPERM" || unprivSyscall == "EACCES")) {
            bpfSyscallReason = "Unprivileged bpf() blocked ($unprivSyscall); root required to verify"
        }

        result[CapabilityIds.EBPF_SYSCALL] = Capability(
            id = CapabilityIds.EBPF_SYSCALL,
            category = "eBPF",
            label = "BPF syscall",
            state = when {
                bpfSyscallOk -> CapabilityState.AVAILABLE
                unprivSyscall == "ENOSYS" -> CapabilityState.UNAVAILABLE
                !rootProbe.available && (unprivSyscall == "EPERM" || unprivSyscall == "EACCES") -> CapabilityState.RESTRICTED
                else -> CapabilityState.UNAVAILABLE
            },
            reason = bpfSyscallReason,
            verified = bpfVerified
        )

        result[CapabilityIds.EBPF_BPFFS] = Capability(
            id = CapabilityIds.EBPF_BPFFS,
            category = "eBPF",
            label = "BPF filesystem (/sys/fs/bpf)",
            state = if (bpffsOk) CapabilityState.AVAILABLE else CapabilityState.RESTRICTED,
            reason = bpffsReason,
            verified = rootProbe.available && loaderExists
        )

        result[CapabilityIds.EBPF_CONFIG_READABLE] = Capability(
            id = CapabilityIds.EBPF_CONFIG_READABLE,
            category = "eBPF",
            label = "Kernel config (/proc/config.gz)",
            state = if (cfgMap.isNotEmpty()) CapabilityState.AVAILABLE else CapabilityState.RESTRICTED,
            reason = if (cfgMap.isNotEmpty()) "${cfgMap.size} flags read" else "Unreadable ($rawCfg)",
            verified = cfgMap.isNotEmpty()
        )

        val cgroupCfg = cfgMap["CONFIG_CGROUP_BPF"]
        result[CapabilityIds.EBPF_CGROUP] = Capability(
            id = CapabilityIds.EBPF_CGROUP,
            category = "eBPF",
            label = "Cgroup BPF hooks",
            state = when {
                cgroupCfg == "y" -> CapabilityState.AVAILABLE
                cgroupCfg == "n" -> CapabilityState.UNAVAILABLE
                bpfSyscallOk -> CapabilityState.UNKNOWN
                else -> CapabilityState.UNAVAILABLE
            },
            reason = when (cgroupCfg) {
                "y" -> "CONFIG_CGROUP_BPF=y"
                "n" -> "CONFIG_CGROUP_BPF=n"
                else -> "Requires readable kernel config or root cgroup attach test"
            },
            verified = cgroupCfg == "y"
        )

        val tcCfg = cfgMap["CONFIG_NET_CLS_BPF"]
        val tcAct = cfgMap["CONFIG_NET_CLS_ACT"]
        result[CapabilityIds.EBPF_TC] = Capability(
            id = CapabilityIds.EBPF_TC,
            category = "eBPF",
            label = "TC eBPF classifier",
            state = when {
                tcCfg == "y" && tcAct == "y" -> CapabilityState.AVAILABLE
                tcCfg == "n" || tcAct == "n" -> CapabilityState.UNAVAILABLE
                else -> CapabilityState.UNKNOWN
            },
            reason = "CONFIG_NET_CLS_BPF=${tcCfg ?: "?"}, CONFIG_NET_CLS_ACT=${tcAct ?: "?"}",
            verified = tcCfg == "y" && tcAct == "y"
        )

        val bpfLsmCfg = cfgMap["CONFIG_BPF_LSM"]
        result[CapabilityIds.EBPF_LSM] = Capability(
            id = CapabilityIds.EBPF_LSM,
            category = "eBPF",
            label = "BPF LSM execution hook",
            state = when {
                bpfLsmActive -> CapabilityState.AVAILABLE
                bpfLsmCfg == "n" -> CapabilityState.UNAVAILABLE
                lsms.isNotBlank() -> CapabilityState.UNAVAILABLE
                else -> CapabilityState.UNKNOWN
            },
            reason = when {
                bpfLsmActive -> "bpf present in active LSM list"
                lsms.isNotBlank() -> "Active LSMs: $lsms (bpf not enabled)"
                bpfLsmCfg == "n" -> "CONFIG_BPF_LSM=n"
                else -> "Cannot read /sys/kernel/security/lsm; typical Linux 5.10 HyperOS kernels omit BPF LSM"
            },
            verified = lsms.isNotBlank() || bpfLsmCfg != null
        )

        val modulesReadable = java.io.File("/proc/modules").canRead()
        val lkmAvailable = rootProbe.available && RootShell.exec(
            listOf("sh", "-c", "test -r /proc/modules && (command -v insmod >/dev/null 2>&1 || command -v modprobe >/dev/null 2>&1)"),
            timeoutMs = 2500
        ).exitCode == 0
        result[CapabilityIds.KERNEL_LKM_SUPPORT] = Capability(
            id = CapabilityIds.KERNEL_LKM_SUPPORT,
            category = "Kernel",
            label = "Loadable kernel modules (.ko)",
            state = when {
                lkmAvailable -> CapabilityState.AVAILABLE
                modulesReadable -> CapabilityState.RESTRICTED
                else -> CapabilityState.UNAVAILABLE
            },
            reason = when {
                lkmAvailable -> "/proc/modules accessible with insmod/modprobe"
                modulesReadable -> "Read-only /proc/modules; root required to load .ko"
                else -> "LKM interface unavailable or restricted"
            },
            verified = lkmAvailable
        )

        if (rootProbe.available) {
            val iptCheck = RootShell.exec(listOf("iptables", "-w", "-L", "OUTPUT", "-n"), timeoutMs = 4000)
            result[CapabilityIds.ROOT_IPTABLES] = Capability(
                id = CapabilityIds.ROOT_IPTABLES,
                category = "Root",
                label = "iptables (IPv4)",
                state = if (iptCheck.exitCode == 0) CapabilityState.AVAILABLE else CapabilityState.UNAVAILABLE,
                reason = if (iptCheck.exitCode == 0) "OUTPUT chain readable via kernel netfilter" else iptCheck.stderr.ifBlank { "exit ${iptCheck.exitCode}" },
                verified = iptCheck.exitCode == 0
            )

            val ip6tCheck = RootShell.exec(listOf("ip6tables", "-w", "-L", "OUTPUT", "-n"), timeoutMs = 4000)
            result[CapabilityIds.ROOT_IP6TABLES] = Capability(
                id = CapabilityIds.ROOT_IP6TABLES,
                category = "Root",
                label = "ip6tables (IPv6)",
                state = if (ip6tCheck.exitCode == 0) CapabilityState.AVAILABLE else CapabilityState.UNAVAILABLE,
                reason = if (ip6tCheck.exitCode == 0) "IPv6 OUTPUT chain readable" else ip6tCheck.stderr.ifBlank { "exit ${ip6tCheck.exitCode}" },
                verified = ip6tCheck.exitCode == 0
            )

            val nftCheck = RootShell.exec(listOf("nft", "list", "tables"), timeoutMs = 4000)
            result[CapabilityIds.ROOT_NFTABLES] = Capability(
                id = CapabilityIds.ROOT_NFTABLES,
                category = "Root",
                label = "nftables",
                state = if (nftCheck.exitCode == 0) CapabilityState.AVAILABLE else CapabilityState.UNAVAILABLE,
                reason = if (nftCheck.exitCode == 0) "Kernel nftables accessible" else nftCheck.stderr.ifBlank { "exit ${nftCheck.exitCode}" },
                verified = nftCheck.exitCode == 0
            )

            val ownerCheck = RootShell.exec(
                listOf("sh", "-c", "iptables -w -m owner --help >/dev/null 2>&1"),
                timeoutMs = 3000
            )
            result[CapabilityIds.ROOT_OWNER_MATCH] = Capability(
                id = CapabilityIds.ROOT_OWNER_MATCH,
                category = "Root",
                label = "Netfilter UID owner match",
                state = if (ownerCheck.exitCode == 0) CapabilityState.AVAILABLE else CapabilityState.UNAVAILABLE,
                reason = if (ownerCheck.exitCode == 0) "xt_owner match supported" else "xt_owner unavailable",
                verified = ownerCheck.exitCode == 0
            )

            val conntrackCheck = RootShell.exec(
                listOf("sh", "-c", "command -v ss || command -v conntrack"),
                timeoutMs = 3000
            )
            result[CapabilityIds.ROOT_CONNTRACK_REVOKE] = Capability(
                id = CapabilityIds.ROOT_CONNTRACK_REVOKE,
                category = "Root",
                label = "Connection revocation",
                state = if (conntrackCheck.exitCode == 0 && conntrackCheck.stdout.isNotBlank()) {
                    CapabilityState.AVAILABLE
                } else CapabilityState.UNAVAILABLE,
                reason = conntrackCheck.stdout.ifBlank { "Neither ss nor conntrack found" },
                verified = conntrackCheck.exitCode == 0 && conntrackCheck.stdout.isNotBlank()
            )

            val spCheck = RootShell.exec(listOf("cmd", "sensor_privacy", "help"), timeoutMs = 3000)
            result[CapabilityIds.ROOT_CMD_SENSOR_PRIVACY] = Capability(
                id = CapabilityIds.ROOT_CMD_SENSOR_PRIVACY,
                category = "Root",
                label = "cmd sensor_privacy",
                state = if (spCheck.exitCode == 0) CapabilityState.AVAILABLE else CapabilityState.RESTRICTED,
                reason = if (spCheck.exitCode == 0) "Framework sensor privacy CLI available" else spCheck.stderr.ifBlank { "exit ${spCheck.exitCode}" },
                verified = spCheck.exitCode == 0
            )

            val svcCheck = RootShell.exec(listOf("sh", "-c", "command -v svc"), timeoutMs = 2000)
            result[CapabilityIds.ROOT_SVC_RADIO] = Capability(
                id = CapabilityIds.ROOT_SVC_RADIO,
                category = "Root",
                label = "svc radio controller",
                state = if (svcCheck.exitCode == 0 && svcCheck.stdout.isNotBlank()) CapabilityState.AVAILABLE else CapabilityState.UNAVAILABLE,
                reason = svcCheck.stdout.ifBlank { "svc not found" },
                verified = svcCheck.exitCode == 0 && svcCheck.stdout.isNotBlank()
            )
        } else {
            val noRootMsg = "Root unavailable"
            listOf(
                CapabilityIds.ROOT_IPTABLES to "iptables (IPv4)",
                CapabilityIds.ROOT_IP6TABLES to "ip6tables (IPv6)",
                CapabilityIds.ROOT_NFTABLES to "nftables",
                CapabilityIds.ROOT_OWNER_MATCH to "Netfilter UID owner match",
                CapabilityIds.ROOT_CONNTRACK_REVOKE to "Connection revocation",
                CapabilityIds.ROOT_CMD_SENSOR_PRIVACY to "cmd sensor_privacy",
                CapabilityIds.ROOT_SVC_RADIO to "svc radio controller",
            ).forEach { (id, label) ->
                result[id] = Capability(id, "Root", label, CapabilityState.UNAVAILABLE, noRootMsg, verified = false)
            }
        }

        result[CapabilityIds.SELINUX_STATE] = Capability(
            id = CapabilityIds.SELINUX_STATE,
            category = "Kernel",
            label = "SELinux status",
            state = when (selinux) {
                "ENFORCING", "PERMISSIVE" -> CapabilityState.AVAILABLE
                "RESTRICTED" -> CapabilityState.RESTRICTED
                else -> CapabilityState.UNKNOWN
            },
            reason = selinux,
            verified = selinux == "ENFORCING" || selinux == "PERMISSIVE"
        )

        val pm = context.packageManager
        result[CapabilityIds.ANDROID_WIFI] = featureCap(
            CapabilityIds.ANDROID_WIFI, "Wi-Fi hardware",
            pm.hasSystemFeature(PackageManager.FEATURE_WIFI)
        )
        result[CapabilityIds.ANDROID_BLUETOOTH] = featureCap(
            CapabilityIds.ANDROID_BLUETOOTH, "Bluetooth hardware",
            pm.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH)
        )
        result[CapabilityIds.ANDROID_NFC] = featureCap(
            CapabilityIds.ANDROID_NFC, "NFC hardware",
            pm.hasSystemFeature(PackageManager.FEATURE_NFC) && NfcAdapter.getDefaultAdapter(context) != null
        )
        result[CapabilityIds.ANDROID_CELLULAR] = featureCap(
            CapabilityIds.ANDROID_CELLULAR, "Cellular telephony",
            pm.hasSystemFeature(PackageManager.FEATURE_TELEPHONY)
        )
        result[CapabilityIds.ANDROID_GNSS] = featureCap(
            CapabilityIds.ANDROID_GNSS, "GNSS / Location hardware",
            pm.hasSystemFeature(PackageManager.FEATURE_LOCATION_GPS)
        )
        result[CapabilityIds.ANDROID_CAMERA] = featureCap(
            CapabilityIds.ANDROID_CAMERA, "Camera hardware",
            pm.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
        )
        result[CapabilityIds.ANDROID_MIC] = featureCap(
            CapabilityIds.ANDROID_MIC, "Microphone hardware",
            pm.hasSystemFeature(PackageManager.FEATURE_MICROPHONE)
        )
        result[CapabilityIds.ANDROID_SENSOR_PRIVACY] = Capability(
            id = CapabilityIds.ANDROID_SENSOR_PRIVACY,
            category = "Android",
            label = "SensorPrivacyManager (API ${Build.VERSION.SDK_INT})",
            state = if (rootProbe.available) CapabilityState.AVAILABLE else CapabilityState.RESTRICTED,
            reason = if (rootProbe.available) {
                "Privileged sensor privacy toggle accessible via root CLI"
            } else {
                "Read-only status; modifying global sensor privacy requires privileged/root access"
            },
            verified = rootProbe.available
        )

        val canQueryAll = runCatching { pm.getInstalledPackages(0).size > 1 }.getOrDefault(false)
        result[CapabilityIds.ANDROID_QUERY_PACKAGES] = Capability(
            id = CapabilityIds.ANDROID_QUERY_PACKAGES,
            category = "Android",
            label = "Package visibility",
            state = if (canQueryAll) CapabilityState.AVAILABLE else CapabilityState.RESTRICTED,
            reason = if (canQueryAll) "QUERY_ALL_PACKAGES active" else "Restricted package list",
            verified = canQueryAll
        )

        val hasSensors = (context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager)
            ?.getSensorList(android.hardware.Sensor.TYPE_ALL)?.isNotEmpty() == true
        val hasConn = context.getSystemService(Context.CONNECTIVITY_SERVICE) is ConnectivityManager
        result[CapabilityIds.ANDROID_APPOPS] = Capability(
            id = CapabilityIds.ANDROID_APPOPS,
            category = "Android",
            label = "AppOps inspection",
            state = if (rootProbe.available) CapabilityState.AVAILABLE else CapabilityState.RESTRICTED,
            reason = if (rootProbe.available) {
                "cmd appops accessible via root (sensors=$hasSensors, conn=$hasConn)"
            } else {
                "Privileged AppOps inspection requires root"
            },
            verified = rootProbe.available
        )

        _capabilities.value = result
        _lastProbeEpochMs.value = System.currentTimeMillis()
        return result
    }

    private fun featureCap(id: String, label: String, present: Boolean): Capability = Capability(
        id = id,
        category = "Android",
        label = label,
        state = if (present) CapabilityState.AVAILABLE else CapabilityState.UNAVAILABLE,
        reason = if (present) "Hardware feature present" else "Not present on device",
        verified = true
    )

    private fun parseKv(raw: String): Map<String, String> {
        if (raw.isBlank() || raw == "UNREADABLE" || raw == "EMPTY") return emptyMap()
        val out = LinkedHashMap<String, String>()
        raw.split(";").forEach { part ->
            val idx = part.indexOf('=')
            if (idx > 0) {
                out[part.substring(0, idx).trim()] = part.substring(idx + 1).trim()
            }
        }
        return out
    }
}
