package dev.voidctx.sentinel.core

import java.security.MessageDigest

class PolicyEngine(
    private val repository: PolicyStore,
    initialPolicy: SentinelPolicy? = null,
) {
    private val lock = Any()

    @Volatile
    private var currentSnapshot: PolicySnapshot

    init {
        val loaded = initialPolicy ?: repository.loadPolicy() ?: SentinelPolicy()
        val validated = if (validate(loaded).valid) loaded else sanitizeForRecovery(loaded)
        currentSnapshot = createSnapshot(validated)
    }

    fun snapshot(): PolicySnapshot = currentSnapshot

    fun policy(): SentinelPolicy = currentSnapshot.policy

    fun validate(policy: SentinelPolicy): PolicyValidationResult {
        val errors = mutableListOf<String>()
        val warnings = mutableListOf<String>()

        if (policy.version < 1) errors += "Policy version must be >= 1"
        if (policy.network.allowedUids.any { it < 0 }) errors += "Network allowlist contains negative UID"
        if (policy.network.blockedUids.any { it < 0 }) errors += "Network denylist contains negative UID"
        if (policy.network.enabled && policy.network.defaultDeny &&
            !policy.network.ipv4 && !policy.network.ipv6
        ) {
            warnings += "Both IPv4 and IPv6 are disabled; all traffic will be dropped"
        }
        if (policy.network.enabled && policy.network.blockedInterfaces.any { !SAFE_IFACE_REGEX.matches(it) }) {
            errors += "Invalid network interface name in blockedInterfaces"
        }
        if (policy.execution.enabled && policy.execution.defaultDeny) {
            val missingCritical = CriticalIdentityRegistry.defaultProtectedUids()
                .filter { it !in policy.execution.allowedUids }
            if (missingCritical.isNotEmpty()) {
                errors += "Execution allowlist is missing protected critical UIDs: $missingCritical"
            }
        }
        if (policy.execution.deniedUids.any { CriticalIdentityRegistry.isProtected(it) }) {
            errors += "Protected system-critical UID cannot be added to execution denylist"
        }
        if (policy.integrity.verifyIntervalMinutes < 0) {
            errors += "Integrity verification interval cannot be negative"
        }

        return PolicyValidationResult(valid = errors.isEmpty(), errors = errors, warnings = warnings)
    }

    fun update(transform: (SentinelPolicy) -> SentinelPolicy): Result<PolicySnapshot> {
        synchronized(lock) {
            val prev = currentSnapshot.policy
            val candidate = transform(prev).copy(
                version = prev.version + 1,
                updatedEpochMs = System.currentTimeMillis()
            )
            val validation = validate(candidate)
            if (!validation.valid) {
                return Result.failure(IllegalArgumentException(validation.errors.joinToString("; ")))
            }
            val nextSnapshot = createSnapshot(candidate)
            if (!repository.savePolicy(candidate)) {
                return Result.failure(IllegalStateException("Failed to persist policy locally"))
            }
            currentSnapshot = nextSnapshot
            return Result.success(nextSnapshot)
        }
    }

    fun compileNetworkPlan(policy: SentinelPolicy = currentSnapshot.policy): CompiledNetworkPlan {
        val allowed = policy.network.allowedUids.toMutableSet()
        if (policy.network.allowDhcpDnsControl) {
            allowed += 1051
            allowed += 1073
        }
        allowed.removeAll(policy.network.blockedUids)
        return CompiledNetworkPlan(
            mode = policy.mode,
            enabled = policy.network.enabled,
            defaultDeny = policy.network.defaultDeny,
            ipv4 = policy.network.ipv4,
            ipv6 = policy.network.ipv6,
            allowTcp = policy.network.allowTcp,
            allowUdp = policy.network.allowUdp,
            allowIcmp = policy.network.allowIcmp,
            effectiveAllowedUids = allowed.toSet(),
            explicitBlockedUids = policy.network.blockedUids,
            blockedInterfaces = policy.network.blockedInterfaces,
            allowLoopback = policy.network.allowLoopback,
            allowDhcpDnsControl = policy.network.allowDhcpDnsControl,
        )
    }

    fun activeExecutionAllowedUids(
        policy: SentinelPolicy = currentSnapshot.policy,
        nowEpochMs: Long = System.currentTimeMillis(),
    ): Set<Int> {
        val tempActive = policy.execution.temporaryAllowedUids
            .filterValues { it > nowEpochMs }
            .keys
        return (CriticalIdentityRegistry.defaultProtectedUids() +
            policy.execution.allowedUids + tempActive) -
            policy.execution.deniedUids.filterNot { CriticalIdentityRegistry.isProtected(it) }.toSet()
    }

    private fun sanitizeForRecovery(policy: SentinelPolicy): SentinelPolicy = policy.copy(
        network = policy.network.copy(
            allowedUids = policy.network.allowedUids.filter { it >= 0 }.toSet(),
            blockedUids = policy.network.blockedUids.filter { it >= 0 }.toSet(),
            blockedInterfaces = policy.network.blockedInterfaces.filter { SAFE_IFACE_REGEX.matches(it) }.toSet(),
        ),
        execution = policy.execution.copy(
            allowedUids = policy.execution.allowedUids + CriticalIdentityRegistry.defaultProtectedUids(),
            deniedUids = policy.execution.deniedUids.filterNot { CriticalIdentityRegistry.isProtected(it) }.toSet(),
        ),
        integrity = policy.integrity.copy(
            verifyIntervalMinutes = policy.integrity.verifyIntervalMinutes.coerceAtLeast(0)
        )
    )

    private fun createSnapshot(policy: SentinelPolicy): PolicySnapshot {
        val digest = MessageDigest.getInstance("SHA-256")
        val canonical = "${policy.version}|${policy.mode.id}|${policy.network}|${policy.execution}|${policy.hardware}|${policy.access}|${policy.integrity}|${policy.emergencyProfile}"
        val hash = digest.digest(canonical.toByteArray()).joinToString("") { "%02x".format(it) }
        return PolicySnapshot(policy = policy, checksumSha256 = hash)
    }

    companion object {
        private val SAFE_IFACE_REGEX = Regex("^[a-zA-Z0-9_.-]{1,15}$")
    }
}

interface PolicyStore {
    fun loadPolicy(): SentinelPolicy?
    fun savePolicy(policy: SentinelPolicy): Boolean
}
