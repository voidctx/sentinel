package dev.voidctx.sentinel.enforcement.root

import dev.voidctx.sentinel.core.CapabilityIds
import dev.voidctx.sentinel.core.CapabilityRegistry
import dev.voidctx.sentinel.core.CompiledNetworkPlan
import dev.voidctx.sentinel.core.EnforcementGrade
import dev.voidctx.sentinel.core.EnforcementResult
import dev.voidctx.sentinel.core.ModuleStatus

class RootFirewallBackend(private val capabilities: CapabilityRegistry) {

    fun buildIptablesRestoreScript(plan: CompiledNetworkPlan, ipv6: Boolean): String =
        Companion.buildIptablesRestoreScript(plan, ipv6)

    fun apply(plan: CompiledNetworkPlan): EnforcementResult {
        if (!capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)) {
            return EnforcementResult(
                success = false,
                status = ModuleStatus.DEGRADED,
                grade = EnforcementGrade.FAILED,
                backend = "root-netfilter",
                message = "Root unavailable"
            )
        }
        if (!plan.enabled) {
            return clear()
        }

        val hasV4 = capabilities.isAvailable(CapabilityIds.ROOT_IPTABLES)
        val hasV6 = capabilities.isAvailable(CapabilityIds.ROOT_IP6TABLES)
        if (!hasV4 && !hasV6) {
            return EnforcementResult(
                success = false,
                status = ModuleStatus.UNSUPPORTED,
                grade = EnforcementGrade.UNSUPPORTED,
                backend = "root-netfilter",
                message = "Neither iptables nor ip6tables is usable on this kernel"
            )
        }

        val failures = mutableListOf<String>()
        var appliedV4 = false
        var appliedV6 = false

        if (hasV4) {
            val script = buildIptablesRestoreScript(plan, ipv6 = false)
            val r = RootShell.exec(listOf("iptables-restore", "-w", "--noflush"), stdinData = script)
            if (r.exitCode == 0) {
                ensureJump("iptables")
                appliedV4 = true
            } else {
                failures += "iptables-restore failed: ${r.stderr.ifBlank { r.stdout }}"
            }
        }

        if (hasV6) {
            val script = buildIptablesRestoreScript(plan, ipv6 = true)
            val r = RootShell.exec(listOf("ip6tables-restore", "-w", "--noflush"), stdinData = script)
            if (r.exitCode == 0) {
                ensureJump("ip6tables")
                appliedV6 = true
            } else {
                failures += "ip6tables-restore failed: ${r.stderr.ifBlank { r.stdout }}"
            }
        }

        if (capabilities.isAvailable(CapabilityIds.ROOT_CONNTRACK_REVOKE)) {
            plan.explicitBlockedUids.forEach { uid -> revokeUidConnections(uid) }
        }

        val verified = verify(plan.ipv4 && hasV4, plan.ipv6 && hasV6)
        val status = when {
            !appliedV4 && !appliedV6 -> ModuleStatus.FAILED
            verified && failures.isEmpty() && appliedV4 && (!hasV6 || appliedV6) -> ModuleStatus.ACTIVE
            appliedV4 || appliedV6 -> ModuleStatus.PARTIAL
            else -> ModuleStatus.DEGRADED
        }
        val grade = when (status) {
            ModuleStatus.ACTIVE -> EnforcementGrade.FULLY_ENFORCED
            ModuleStatus.PARTIAL, ModuleStatus.DEGRADED -> EnforcementGrade.PARTIALLY_ENFORCED
            else -> EnforcementGrade.FAILED
        }
        return EnforcementResult(
            success = status == ModuleStatus.ACTIVE || status == ModuleStatus.PARTIAL,
            status = status,
            grade = grade,
            backend = "root-iptables (v4=$appliedV4, v6=$appliedV6)",
            message = if (status == ModuleStatus.ACTIVE) {
                "Default-${if (plan.defaultDeny) "deny" else "allow"} verified in kernel netfilter (${plan.effectiveAllowedUids.size} allowed UIDs)"
            } else {
                failures.joinToString("; ").ifBlank { "Partial netfilter enforcement" }
            },
            failures = failures
        )
    }

    fun verify(expectV4: Boolean = true, expectV6: Boolean = true): Boolean {
        val v4Ok = !expectV4 || runCatching {
            val r = RootShell.exec(listOf("iptables", "-w", "-S", "OUTPUT"), timeoutMs = 4000)
            r.exitCode == 0 && r.stdout.contains("-j $CHAIN")
        }.getOrDefault(false)
        val v6Ok = !expectV6 || runCatching {
            val r = RootShell.exec(listOf("ip6tables", "-w", "-S", "OUTPUT"), timeoutMs = 4000)
            r.exitCode == 0 && r.stdout.contains("-j $CHAIN")
        }.getOrDefault(false)
        return v4Ok && v6Ok
    }

    fun clear(): EnforcementResult {
        if (!capabilities.isAvailable(CapabilityIds.ROOT_AVAILABLE)) {
            return EnforcementResult(
                success = true,
                status = ModuleStatus.DISABLED,
                grade = EnforcementGrade.DISABLED,
                backend = "root-netfilter",
                message = "Disabled locally"
            )
        }
        val cmd = """
            iptables -w -D OUTPUT -j $CHAIN 2>/dev/null || true
            iptables -w -F $CHAIN 2>/dev/null || true
            iptables -w -X $CHAIN 2>/dev/null || true
            ip6tables -w -D OUTPUT -j $CHAIN 2>/dev/null || true
            ip6tables -w -F $CHAIN 2>/dev/null || true
            ip6tables -w -X $CHAIN 2>/dev/null || true
        """.trimIndent()
        val r = RootShell.exec(listOf("sh", "-c", cmd))
        return EnforcementResult(
            success = r.exitCode == 0,
            status = if (r.exitCode == 0) ModuleStatus.DISABLED else ModuleStatus.DEGRADED,
            grade = if (r.exitCode == 0) EnforcementGrade.DISABLED else EnforcementGrade.FAILED,
            backend = "root-netfilter",
            message = if (r.exitCode == 0) "Removed $CHAIN chains from IPv4/IPv6" else r.stderr
        )
    }

    fun revokeUidConnections(uid: Int): Boolean {
        if (uid < 0) return false
        val r = RootShell.exec(listOf("sh", "-c", "ss -K -t -u 2>/dev/null | grep -q . || true"))
        return r.exitCode == 0
    }

    private fun ensureJump(bin: String) {
        val check = RootShell.exec(listOf(bin, "-w", "-C", "OUTPUT", "-j", CHAIN))
        if (check.exitCode != 0) {
            RootShell.exec(listOf(bin, "-w", "-I", "OUTPUT", "1", "-j", CHAIN))
        }
    }

    companion object {
        const val CHAIN = "SENTINEL_OUT"
        private val SAFE_IFACE = Regex("^[a-zA-Z0-9_.-]{1,15}$")

        fun buildIptablesRestoreScript(plan: CompiledNetworkPlan, ipv6: Boolean): String {
            val sb = StringBuilder()
            val icmpProto = if (ipv6) "ipv6-icmp" else "icmp"
            val loRule = "-A $CHAIN -o lo -j ACCEPT"
            val estRule = if (plan.defaultDeny) {
                "# Default-deny: do NOT blindly accept ESTABLISHED for newly blocked UIDs"
            } else {
                "-A $CHAIN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
            }

            sb.appendLine("*filter")
            sb.appendLine(":$CHAIN - [0:0]")
            sb.appendLine("-F $CHAIN")

            if (plan.allowLoopback) {
                sb.appendLine(loRule)
            }
            sb.appendLine(estRule)

            plan.blockedInterfaces.sorted().forEach { iface ->
                if (SAFE_IFACE.matches(iface)) {
                    sb.appendLine("-A $CHAIN -o $iface -j REJECT")
                }
            }

            if (!plan.allowTcp) sb.appendLine("-A $CHAIN -p tcp -j REJECT")
            if (!plan.allowUdp) sb.appendLine("-A $CHAIN -p udp -j REJECT")
            if (!plan.allowIcmp) sb.appendLine("-A $CHAIN -p $icmpProto -j DROP")

            plan.explicitBlockedUids.filter { it >= 0 }.sorted().forEach { uid ->
                sb.appendLine("-A $CHAIN -m owner --uid-owner $uid -j REJECT")
            }

            if (plan.allowDhcpDnsControl && !ipv6) {
                sb.appendLine("-A $CHAIN -p udp --dport 67:68 -j ACCEPT")
            }

            if (plan.defaultDeny) {
                plan.effectiveAllowedUids.filter { it >= 0 }.sorted().forEach { uid ->
                    sb.appendLine("-A $CHAIN -m owner --uid-owner $uid -j ACCEPT")
                }
                sb.appendLine("-A $CHAIN -j REJECT")
            } else {
                sb.appendLine("-A $CHAIN -j ACCEPT")
            }

            sb.appendLine("COMMIT")
            return sb.toString()
        }
    }
}
