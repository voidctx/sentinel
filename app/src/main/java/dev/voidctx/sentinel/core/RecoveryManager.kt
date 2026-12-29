package dev.voidctx.sentinel.core

class RecoveryManager(
    private val policyEngine: PolicyEngine,
    private val repository: StateRepository,
) {
    fun isSafeMode(): Boolean = repository.isSafeModeFlagPresent() || policyEngine.policy().safeMode

    fun enableSafeMode(): Boolean {
        repository.setSafeModeFlag(true)
        return policyEngine.update { it.copy(safeMode = true) }.isSuccess
    }

    fun clearSafeMode(): Boolean {
        repository.setSafeModeFlag(false)
        return policyEngine.update { it.copy(safeMode = false) }.isSuccess
    }

    fun bootLoopRecoveryInstructions(): String = """
        Sentinel Recovery (without UI)
        1. Boot to recovery or connect ADB shell with root.
        2. Flush Sentinel netfilter chains:
           su -c "iptables -w -D OUTPUT -j SENTINEL_OUT 2>/dev/null; iptables -w -F SENTINEL_OUT 2>/dev/null; iptables -w -X SENTINEL_OUT 2>/dev/null"
           su -c "ip6tables -w -D OUTPUT -j SENTINEL_OUT 2>/dev/null; ip6tables -w -F SENTINEL_OUT 2>/dev/null; ip6tables -w -X SENTINEL_OUT 2>/dev/null"
        3. Unload Sentinel .ko module (if loaded):
           su -c "rmmod sentinel_kmi 2>/dev/null"
        4. Unpin Sentinel eBPF maps (if active):
           su -c "rm -rf /sys/fs/bpf/sentinel"
        5. Enable Sentinel safe mode flag:
           su -c "touch /data/data/dev.voidctx.sentinel/files/SAFE_MODE"
        6. Reboot.
    """.trimIndent()
}
