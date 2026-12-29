package dev.voidctx.sentinel.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.voidctx.sentinel.BuildConfig
import dev.voidctx.sentinel.core.GlobalOpMode
import dev.voidctx.sentinel.ui.components.ConfirmActionDialog
import dev.voidctx.sentinel.ui.components.GroupCard
import dev.voidctx.sentinel.ui.components.GroupDivider
import dev.voidctx.sentinel.ui.components.InfoRow
import dev.voidctx.sentinel.ui.components.SectionHeader
import dev.voidctx.sentinel.ui.components.StatusPill
import dev.voidctx.sentinel.ui.theme.SentinelColors
import dev.voidctx.sentinel.ui.viewmodel.SentinelUiState
import dev.voidctx.sentinel.ui.viewmodel.SentinelViewModel
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.Switch
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.ChevronForward
import top.yukonga.miuix.kmp.icon.extended.Info
import top.yukonga.miuix.kmp.icon.extended.Lock
import top.yukonga.miuix.kmp.icon.extended.Refresh
import top.yukonga.miuix.kmp.icon.extended.Settings
import top.yukonga.miuix.kmp.icon.extended.Tune
import top.yukonga.miuix.kmp.window.WindowDialog

@Composable
fun SettingsScreen(
    state: SentinelUiState,
    vm: SentinelViewModel,
) {
    val scrollBehavior = MiuixScrollBehavior()
    var pendingMode by remember { mutableStateOf<GlobalOpMode?>(null) }
    var showRecoveryGuide by remember { mutableStateOf(false) }

    Scaffold(
        containerColor = SentinelColors.Black,
        topBar = {
            TopAppBar(
                title = "Settings",
                largeTitle = "Settings",
                color = SentinelColors.Black,
                scrollBehavior = scrollBehavior,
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
                top = innerPadding.calculateTopPadding() + 6.dp,
                bottom = 112.dp,
            ),
        ) {
            item {
                SectionHeader("Operating mode")
                GroupCard {
                    GlobalOpMode.entries.forEachIndexed { idx, mode ->
                        val active = state.policy.mode == mode
                        val subtitle = when (mode) {
                            GlobalOpMode.KERNEL -> "Uses eBPF and/or .ko modules; falls back to root only for missing hooks"
                            GlobalOpMode.ROOT -> "Root netfilter & framework only — eBPF and .ko strictly prohibited"
                        }
                        InfoRow(
                            icon = MiuixIcons.Settings,
                            title = mode.displayName,
                            subtitle = subtitle,
                            trailing = {
                                if (active) StatusPill("ACTIVE", SentinelColors.Accent)
                                else Icon(MiuixIcons.ChevronForward, contentDescription = null, tint = SentinelColors.TextTertiary, modifier = Modifier.size(16.dp))
                            },
                            onClick = { if (!active) pendingMode = mode },
                        )
                        if (idx < GlobalOpMode.entries.lastIndex) GroupDivider(startPadding = 52.dp)
                    }
                }
            }

            item {
                SectionHeader("Access (independent of lockdown)")
                GroupCard {
                    InfoRow(
                        icon = MiuixIcons.Tune,
                        title = "USB debugging (ADB)",
                        subtitle = "Enable or disable adbd independently from lockdown mode",
                        trailing = {
                            Switch(checked = state.adbEnabled, onCheckedChange = { vm.setAdbEnabled(it) })
                        }
                    )
                    GroupDivider(startPadding = 52.dp)
                    InfoRow(
                        icon = MiuixIcons.Lock,
                        title = "USB charge-only",
                        subtitle = "Disable USB data functions independently from lockdown mode",
                        trailing = {
                            Switch(checked = state.usbChargeOnly, onCheckedChange = { vm.setUsbChargeOnly(it) })
                        }
                    )
                }
            }

            item {
                SectionHeader("Boot & recovery")
                GroupCard {
                    InfoRow(
                        icon = MiuixIcons.Refresh,
                        title = "Boot auto-apply",
                        subtitle = "Direct-boot receiver (runs after init/system_server)",
                        trailing = {
                            Switch(checked = state.policy.bootAutoApply, onCheckedChange = { vm.setBootAutoApply(it) })
                        }
                    )
                    GroupDivider(startPadding = 52.dp)
                    InfoRow(
                        icon = MiuixIcons.Lock,
                        title = "Safe mode",
                        subtitle = "Pause auto-applying policies on boot",
                        trailing = {
                            Switch(checked = state.safeModeActive, onCheckedChange = { vm.setSafeMode(it) })
                        }
                    )
                    GroupDivider(startPadding = 52.dp)
                    InfoRow(
                        icon = MiuixIcons.Info,
                        title = "Boot-loop recovery guide",
                        subtitle = "Flush rules & enable safe mode without UI",
                        trailing = { Icon(MiuixIcons.ChevronForward, contentDescription = null, tint = SentinelColors.TextTertiary, modifier = Modifier.size(16.dp)) },
                        onClick = { showRecoveryGuide = true },
                    )
                }
            }

            item {
                SectionHeader("About")
                GroupCard {
                    InfoRow(
                        icon = MiuixIcons.Info,
                        title = "Sentinel",
                        subtitle = "${BuildConfig.APPLICATION_ID}  •  v${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE})",
                    )
                    GroupDivider(startPadding = 52.dp)
                    InfoRow(
                        icon = MiuixIcons.Lock,
                        title = "Privacy",
                        subtitle = "Offline-only • No INTERNET permission • No VPN • No telemetry",
                    )
                }
            }
        }
    }

    pendingMode?.let { target ->
        ConfirmActionDialog(
            show = true,
            title = "Switch to ${target.displayName}?",
            summary = if (target == GlobalOpMode.ROOT) {
                "Switching to Root Mode disables eBPF and .ko modules completely and greys out kernel-only features."
            } else {
                "Kernel Mode uses eBPF and/or .ko modules where available and falls back to Root only for uncovered capabilities."
            },
            confirmText = "Switch",
            onDismiss = { pendingMode = null },
            onConfirm = { vm.switchOperatingMode(target) },
        )
    }

    WindowDialog(
        show = showRecoveryGuide,
        title = "Boot-Loop Recovery",
        summary = "Commands usable without Sentinel UI:",
        onDismissRequest = { showRecoveryGuide = false },
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                vm.bootLoopInstructions(),
                color = SentinelColors.TextSecondary,
                fontSize = 11.sp,
                lineHeight = 15.sp,
            )
            Spacer(Modifier.height(4.dp))
            Button(onClick = { showRecoveryGuide = false }, modifier = Modifier.fillMaxWidth()) {
                Text("Close", color = SentinelColors.TextPrimary)
            }
        }
    }
}
