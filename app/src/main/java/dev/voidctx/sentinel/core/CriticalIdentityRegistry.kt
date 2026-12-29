package dev.voidctx.sentinel.core

object CriticalIdentityRegistry {

    data class CriticalIdentity(
        val uid: Int,
        val name: String,
        val role: String,
        val protectedFromRemoval: Boolean = true,
    )

    val identities: List<CriticalIdentity> = listOf(
        CriticalIdentity(0, "root", "Kernel, init, zygote, core daemons"),
        CriticalIdentity(1000, "system", "system_server, Android framework services"),
        CriticalIdentity(1001, "radio", "Telephony / RIL / modem daemon"),
        CriticalIdentity(1002, "bluetooth", "Bluetooth system stack"),
        CriticalIdentity(1003, "graphics", "SurfaceFlinger / graphics allocator", protectedFromRemoval = false),
        CriticalIdentity(1004, "input", "Input event devices", protectedFromRemoval = false),
        CriticalIdentity(1005, "audio", "Audio device group", protectedFromRemoval = false),
        CriticalIdentity(1006, "camera", "Camera device group", protectedFromRemoval = false),
        CriticalIdentity(1007, "log", "Kernel log access", protectedFromRemoval = false),
        CriticalIdentity(1008, "compass", "Compass sensor group", protectedFromRemoval = false),
        CriticalIdentity(1009, "mount", "Mount / vold group", protectedFromRemoval = false),
        CriticalIdentity(1010, "wifi", "wpa_supplicant / Wi-Fi HAL"),
        CriticalIdentity(1011, "adb", "adbd daemon", protectedFromRemoval = false),
        CriticalIdentity(1012, "install", "installd storage daemon", protectedFromRemoval = false),
        CriticalIdentity(1013, "media", "mediaserver / codec services"),
        CriticalIdentity(1014, "dhcp", "DHCP client daemon", protectedFromRemoval = false),
        CriticalIdentity(1016, "vpn", "VPN subsystem", protectedFromRemoval = false),
        CriticalIdentity(1017, "keystore", "Keystore2 / Gatekeeper"),
        CriticalIdentity(1019, "drm", "DRM server", protectedFromRemoval = false),
        CriticalIdentity(1020, "mdnsr", "mDNS responder", protectedFromRemoval = false),
        CriticalIdentity(1021, "gps", "GNSS daemon"),
        CriticalIdentity(1023, "media_rw", "Media read/write storage", protectedFromRemoval = false),
        CriticalIdentity(1024, "mtp", "MTP USB daemon", protectedFromRemoval = false),
        CriticalIdentity(1027, "nfc", "NFC daemon"),
        CriticalIdentity(1031, "clat", "464XLAT daemon", protectedFromRemoval = false),
        CriticalIdentity(1036, "logd", "System log daemon"),
        CriticalIdentity(1037, "shared_relro", "WebView shared RELRO", protectedFromRemoval = false),
        CriticalIdentity(1040, "mediaex", "Media extractor service", protectedFromRemoval = false),
        CriticalIdentity(1041, "audioserver", "AudioFlinger / AudioPolicy"),
        CriticalIdentity(1046, "mediacodec", "MediaCodec hardware service", protectedFromRemoval = false),
        CriticalIdentity(1047, "cameraserver", "Camera service"),
        CriticalIdentity(1051, "netd", "Network daemon / routing"),
        CriticalIdentity(1052, "dns_tether", "DNS tether daemon", protectedFromRemoval = false),
        CriticalIdentity(1053, "webview_zygote", "WebView isolated zygote"),
        CriticalIdentity(1058, "tombstoned", "Crash tombstone daemon", protectedFromRemoval = false),
        CriticalIdentity(1062, "uwb", "UWB service", protectedFromRemoval = false),
        CriticalIdentity(1066, "statsd", "Framework stats daemon"),
        CriticalIdentity(1067, "incidentd", "Incident report daemon", protectedFromRemoval = false),
        CriticalIdentity(1068, "se", "Secure Element service"),
        CriticalIdentity(1072, "gpuservice", "GPU service daemon", protectedFromRemoval = false),
        CriticalIdentity(1073, "network_stack", "NetworkStack / DHCP / captive portal"),
        CriticalIdentity(1076, "credstore", "Credential store"),
        CriticalIdentity(1077, "external_storage", "FUSE / MediaProvider storage", protectedFromRemoval = false),
        CriticalIdentity(1079, "media_transcoding", "Media transcoding service", protectedFromRemoval = false),
        CriticalIdentity(1082, "artd", "ART compilation daemon"),
        CriticalIdentity(1090, "prng_seeder", "PRNG seeder daemon", protectedFromRemoval = false),
        CriticalIdentity(2000, "shell", "ADB shell user", protectedFromRemoval = false),
        CriticalIdentity(9997, "everybody", "Shared world-readable UID", protectedFromRemoval = false),
        CriticalIdentity(9999, "nobody", "Unprivileged fallback UID", protectedFromRemoval = false),
    )

    private val protectedUidSet: Set<Int> =
        identities.filter { it.protectedFromRemoval }.map { it.uid }.toSet()

    private val byUid: Map<Int, CriticalIdentity> = identities.associateBy { it.uid }

    fun isProtected(uid: Int): Boolean {
        val appId = uid % 100000
        return appId in protectedUidSet
    }

    fun isSystemDaemonUid(uid: Int): Boolean {
        val appId = uid % 100000
        return appId < 10000
    }

    fun isIsolatedUid(uid: Int): Boolean {
        val appId = uid % 100000
        return appId in 90000..98999 || appId in 99000..99999
    }

    fun isSdkSandboxUid(uid: Int): Boolean {
        val appId = uid % 100000
        return appId in 20000..29999
    }

    fun defaultProtectedUids(): Set<Int> = protectedUidSet

    fun identityFor(uid: Int): CriticalIdentity? = byUid[uid % 100000]

    fun labelFor(uid: Int): String? {
        val appId = uid % 100000
        byUid[appId]?.let { return it.name }
        if (isIsolatedUid(uid)) return "isolated_process"
        if (isSdkSandboxUid(uid)) return "sdk_sandbox"
        return null
    }

    fun userIdFor(uid: Int): Int = if (uid >= 0) uid / 100000 else 0
}
