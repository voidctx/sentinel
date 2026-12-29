package dev.voidctx.sentinel.core

enum class ModuleStatus(val label: String) {
    UNINITIALIZED("UNINITIALIZED"),
    INITIALIZING("INITIALIZING"),
    ACTIVE("ACTIVE"),
    DEGRADED("DEGRADED"),
    PARTIAL("PARTIAL"),
    UNSUPPORTED("UNSUPPORTED"),
    FAILED("FAILED"),
    DISABLED("DISABLED");

    val isEnforcing: Boolean get() = this == ACTIVE || this == PARTIAL
}

enum class EnforcementGrade(val label: String) {
    FULLY_ENFORCED("Fully enforced"),
    PARTIALLY_ENFORCED("Partially enforced"),
    REQUESTED_NOT_VERIFIED("Requested (not verified)"),
    UNSUPPORTED("Unsupported"),
    FAILED("Failed"),
    DISABLED("Disabled"),
}

data class ModuleHealth(
    val moduleId: String,
    val displayName: String,
    val status: ModuleStatus,
    val grade: EnforcementGrade,
    val backendUsed: String,
    val detail: String,
    val lastVerifiedEpochMs: Long = 0L,
    val limitations: List<String> = emptyList(),
)

data class EnforcementResult(
    val success: Boolean,
    val status: ModuleStatus,
    val grade: EnforcementGrade,
    val backend: String,
    val message: String,
    val failures: List<String> = emptyList(),
    val timestampEpochMs: Long = System.currentTimeMillis(),
)
