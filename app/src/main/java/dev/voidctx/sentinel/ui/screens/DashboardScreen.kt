package dev.voidctx.sentinel.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.voidctx.sentinel.BuildConfig
import dev.voidctx.sentinel.core.GlobalOpMode
import dev.voidctx.sentinel.core.ModuleStatus
import dev.voidctx.sentinel.ui.components.ConfirmActionDialog
import dev.voidctx.sentinel.ui.components.GroupCard
import dev.voidctx.sentinel.ui.components.GroupDivider
import dev.voidctx.sentinel.ui.components.InfoRow
import dev.voidctx.sentinel.ui.components.StatusPill
import dev.voidctx.sentinel.ui.components.moduleStatusColor
import dev.voidctx.sentinel.ui.theme.SentinelColors
import dev.voidctx.sentinel.ui.viewmodel.SentinelUiState
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.ChevronForward
import top.yukonga.miuix.kmp.icon.extended.Filter
import top.yukonga.miuix.kmp.icon.extended.Info
import top.yukonga.miuix.kmp.icon.extended.Lock
import top.yukonga.miuix.kmp.icon.extended.Phone
import top.yukonga.miuix.kmp.icon.extended.Refresh
import top.yukonga.miuix.kmp.icon.extended.Scan
import top.yukonga.miuix.kmp.icon.extended.Settings
import top.yukonga.miuix.kmp.icon.extended.Tune

@Composable
fun DashboardScreen(
    state: SentinelUiState,
    onRefresh: () -> Unit,
    onEmergencyLockdown: () -> Unit,
    onReleaseLockdown: () -> Unit,
    onOpenNetwork: () -> Unit,
    onOpenExecution: () -> Unit,
) {
    val scrollBehavior = MiuixScrollBehavior()
    var showLockdownConfirm by remember { mutableStateOf(false) }

    val lockdownOn = state.policy.emergencyProfile.lockdownActive
    val netActive = state.networkHealth?.status == ModuleStatus.ACTIVE
    val netPartial = state.networkHealth?.status == ModuleStatus.PARTIAL
    val degraded = state.networkHealth?.status == ModuleStatus.DEGRADED ||
        state.integrityHealth?.status == ModuleStatus.DEGRADED

    val (heroTitle, heroBg, heroAccent) = when {
        lockdownOn -> Triple("Lockdown", SentinelColors.HeroDangerBg, SentinelColors.Danger)
        state.safeModeActive -> Triple("Safe Mode", SentinelColors.HeroPartialBg, SentinelColors.Warning)
        degraded -> Triple("Degraded", SentinelColors.HeroPartialBg, SentinelColors.Warning)
        netActive -> Triple("Protected", SentinelColors.HeroOkBg, SentinelColors.Success)
        netPartial -> Triple("Partial", SentinelColors.HeroPartialBg, SentinelColors.Warning)
        else -> Triple("Standby", SentinelColors.HeroNeutralBg, SentinelColors.TextTertiary)
    }

    Scaffold(
        containerColor = SentinelColors.Black,
        topBar = {
            TopAppBar(
                title = "Sentinel",
                largeTitle = "Sentinel",
                color = SentinelColors.Black,
                scrollBehavior = scrollBehavior,
                actions = {
                    IconButton(onClick = onRefresh) {
                        Icon(MiuixIcons.Refresh, contentDescription = "Refresh", tint = SentinelColors.TextSecondary)
                    }
                    IconButton(
                        onClick = { if (lockdownOn) onReleaseLockdown() else showLockdownConfirm = true }
                    ) {
                        Icon(
                            MiuixIcons.Lock,
                            contentDescription = if (lockdownOn) "Disable lockdown" else "Emergency lockdown",
                            tint = if (lockdownOn) SentinelColors.Danger else SentinelColors.TextPrimary,
                        )
                    }
                },
            )
        },
    ) { innerPadding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .background(SentinelColors.Black)
                .nestedScroll(scrollBehavior.nestedScrollConnection)
                .padding(horizontal = 12.dp),
            contentPadding = PaddingValues(
                top = innerPadding.calculateTopPadding() + 8.dp,
                bottom = 112.dp,
            ),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {

            item(key = "hero") {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(122.dp)
                        .clip(RoundedCornerShape(18.dp))
                        .background(heroBg)
                        .clickable { if (lockdownOn) onReleaseLockdown() else onRefresh() },
                ) {
                    Column(
                        modifier = Modifier
                            .align(Alignment.TopStart)
                            .padding(horizontal = 20.dp, vertical = 18.dp),
                    ) {
                        Text(heroTitle, color = SentinelColors.TextPrimary, fontSize = 23.sp, fontWeight = FontWeight.SemiBold)
                        Spacer(Modifier.height(2.dp))
                        Text(
                            "Policy v${state.policy.version}  •  ${state.policyChecksum.take(8)}",
                            color = SentinelColors.TextPrimary.copy(alpha = 0.78f),
                            fontSize = 13.5.sp,
                        )
                    }
                    Text(
                        state.policy.mode.id.uppercase(),
                        color = SentinelColors.TextPrimary.copy(alpha = 0.92f),
                        fontSize = 13.5.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier
                            .align(Alignment.BottomStart)
                            .padding(horizontal = 20.dp, vertical = 16.dp),
                    )
                    Canvas(
                        modifier = Modifier
                            .size(108.dp)
                            .align(Alignment.BottomEnd)
                            .padding(top = 10.dp)
                    ) {
                        val stroke = Stroke(width = 8.dp.toPx(), cap = StrokeCap.Round)
                        val cx = size.width * 0.58f
                        val cy = size.height * 0.66f
                        val r = size.minDimension * 0.44f
                        drawArc(heroAccent, 0f, 360f, false, Offset(cx - r, cy - r), Size(r * 2f, r * 2f), style = stroke)
                        when {
                            netActive && !lockdownOn && !degraded -> {
                                drawLine(heroAccent, Offset(cx - r * 0.42f, cy + r * 0.02f), Offset(cx - r * 0.10f, cy + r * 0.34f), 8.dp.toPx(), StrokeCap.Round)
                                drawLine(heroAccent, Offset(cx - r * 0.10f, cy + r * 0.34f), Offset(cx + r * 0.44f, cy - r * 0.28f), 8.dp.toPx(), StrokeCap.Round)
                            }
                            lockdownOn || degraded -> {
                                drawLine(heroAccent, Offset(cx, cy - r * 0.36f), Offset(cx, cy + r * 0.10f), 8.dp.toPx(), StrokeCap.Round)
                                drawCircle(heroAccent, 4.5.dp.toPx(), Offset(cx, cy + r * 0.36f))
                            }
                            else -> {
                                drawLine(heroAccent, Offset(cx - r * 0.28f, cy), Offset(cx + r * 0.28f, cy), 8.dp.toPx(), StrokeCap.Round)
                            }
                        }
                    }
                }
            }

            item(key = "lockdown") {
                GroupCard {
                    InfoRow(
                        icon = MiuixIcons.Lock,
                        iconTint = if (lockdownOn) SentinelColors.Warning else SentinelColors.Danger,
                        title = if (lockdownOn) "Disable emergency lockdown" else "Emergency lockdown",
                        subtitle = when {
                            state.lockdownBusy -> if (lockdownOn) "Restoring radios & data…" else "Applying off-grid isolation…"
                            lockdownOn -> "Off-grid active (FLAG_SECURE on Sentinel; global FLAG_SECURE requires system hook)"
                            else -> "Default-deny net, airplane mode, radios/cam/mic off, USB charge-only & OTG cut"
                        },
                        trailing = {
                            Icon(MiuixIcons.ChevronForward, contentDescription = null, tint = SentinelColors.TextTertiary, modifier = Modifier.size(16.dp))
                        },
                        onClick = {
                            if (state.lockdownBusy) return@InfoRow
                            if (lockdownOn) onReleaseLockdown() else showLockdownConfirm = true
                        },
                    )
                }
            }

            item(key = "device_info") {
                GroupCard {
                    InfoRow(MiuixIcons.Info, "Sentinel version", "v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})")
                    GroupDivider(startPadding = 52.dp)
                    InfoRow(MiuixIcons.Settings, "Kernel version", state.kernelVersion)
                    GroupDivider(startPadding = 52.dp)
                    InfoRow(MiuixIcons.Phone, "Device model", state.deviceModel)
                    GroupDivider(startPadding = 52.dp)
                    InfoRow(MiuixIcons.Scan, "Fingerprint", state.deviceFingerprint)
                }
            }

            item(key = "kernel_status") {
                GroupCard {
                    InfoRow(
                        MiuixIcons.Lock,
                        "SELinux status",
                        state.selinuxState.lowercase().replaceFirstChar { it.uppercase() },
                        subtitleColor = if (state.selinuxState == "ENFORCING") SentinelColors.TextSecondary else SentinelColors.Warning,
                    )
                    GroupDivider(startPadding = 52.dp)
                    InfoRow(MiuixIcons.Filter, "Seccomp status", state.seccompState)
                    GroupDivider(startPadding = 52.dp)
                    InfoRow(
                        MiuixIcons.Tune,
                        if (state.policy.mode == GlobalOpMode.KERNEL) "Kernel backends" else "Root backend",
                        if (state.policy.mode == GlobalOpMode.KERNEL) {
                            "eBPF: ${if (state.ebpfAvailable) "Ready" else "No"}  •  .ko: ${if (state.kmodLoaded) "Loaded" else if (state.lkmAvailable) "Supported" else "No"}  •  Root fallback: ${if (state.rootAvailable) "Yes" else "No"}"
                        } else {
                            "Root: ${if (state.rootAvailable) "Available" else "Unavailable"}  •  eBPF/.ko prohibited"
                        },
                    )
                }
            }

            item(key = "quick_modules") {
                GroupCard {
                    state.networkHealth?.let { net ->
                        InfoRow(
                            MiuixIcons.Lock, "Network", net.backendUsed.ifBlank { net.grade.label },
                            trailing = { StatusPill(net.status.label, moduleStatusColor(net.status)) },
                            onClick = onOpenNetwork,
                        )
                        GroupDivider(startPadding = 52.dp)
                    }
                    state.executionHealth?.let { exec ->
                        InfoRow(
                            MiuixIcons.Tune, "Execution", exec.backendUsed.ifBlank { exec.grade.label },
                            trailing = { StatusPill(exec.status.label, moduleStatusColor(exec.status)) },
                            onClick = onOpenExecution,
                        )
                    }
                }
            }
        }
    }

    ConfirmActionDialog(
        show = showLockdownConfirm,
        title = "Enable emergency lockdown?",
        summary = "Applies off-grid isolation in one fast pass: default-deny firewall, airplane mode, Wi-Fi/BT/NFC/cellular/GNSS off, camera/mic privacy, USB charge-only & OTG cut, and FLAG_SECURE on Sentinel (global FLAG_SECURE on other apps/launcher requires an LSPosed/framework hook). Tap Disable anytime to restore your prior state.",
        confirmText = "Lock Down",
        isDestructive = true,
        onDismiss = { showLockdownConfirm = false },
        onConfirm = onEmergencyLockdown,
    )
}
