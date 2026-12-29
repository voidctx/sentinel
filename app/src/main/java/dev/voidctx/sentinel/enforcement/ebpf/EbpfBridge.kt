package dev.voidctx.sentinel.enforcement.ebpf

import android.content.Context
import java.io.File

object EbpfBridge {
    private val loaded: Boolean = runCatching {
        System.loadLibrary("sentinel_native")
        true
    }.getOrDefault(false)

    fun isNativeLoaded(): Boolean = loaded

    fun readKernelVersion(): String = if (loaded) {
        runCatching { nativeReadKernelVersion() }.getOrDefault("unknown")
    } else {
        System.getProperty("os.version") ?: "unknown"
    }

    fun probeBpfSyscall(): String = if (loaded) {
        runCatching { nativeProbeBpfSyscall() }.getOrDefault("UNLOADED")
    } else "NATIVE_LIB_MISSING"

    fun checkBpffs(): String = if (loaded) {
        runCatching { nativeCheckBpffs() }.getOrDefault("UNAVAILABLE")
    } else "NATIVE_LIB_MISSING"

    fun readSelinuxEnforce(): String = if (loaded) {
        runCatching { nativeReadSelinuxEnforce() }.getOrDefault("UNKNOWN")
    } else "UNKNOWN"

    fun readActiveLsms(): String = if (loaded) {
        runCatching { nativeReadActiveLsms() }.getOrDefault("")
    } else ""

    fun readBpfKernelConfig(): String = if (loaded) {
        runCatching { nativeReadBpfKernelConfig() }.getOrDefault("UNREADABLE")
    } else "UNREADABLE"

    fun readPinnedMapStatus(): String = if (loaded) {
        runCatching { nativeReadPinnedMapStatus() }.getOrDefault("")
    } else ""

    fun loaderPath(context: Context): String =
        File(context.applicationInfo.nativeLibraryDir, "libsentinel_bpfloader.so").absolutePath

    @JvmStatic private external fun nativeReadKernelVersion(): String
    @JvmStatic private external fun nativeProbeBpfSyscall(): String
    @JvmStatic private external fun nativeCheckBpffs(): String
    @JvmStatic private external fun nativeReadSelinuxEnforce(): String
    @JvmStatic private external fun nativeReadActiveLsms(): String
    @JvmStatic private external fun nativeReadBpfKernelConfig(): String
    @JvmStatic private external fun nativeReadPinnedMapStatus(): String
}
