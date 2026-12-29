package dev.voidctx.sentinel.core

enum class GlobalOpMode(
    val id: String,
    val displayName: String,
    val summary: String,
) {
    KERNEL(
        id = "kernel",
        displayName = "Kernel Mode",
        summary = "Prefer kernel-level enforcement via eBPF, loadable .ko modules, or both as required."
    ),
    ROOT(
        id = "root",
        displayName = "Root Mode",
        summary = "Prefer root-based netfilter and system mechanisms without eBPF or .ko modules."
    );

    companion object {
        fun fromId(id: String?): GlobalOpMode? = when (id) {
            "kernel", "ebpf" -> KERNEL
            "root" -> ROOT
            else -> null
        }
    }
}
