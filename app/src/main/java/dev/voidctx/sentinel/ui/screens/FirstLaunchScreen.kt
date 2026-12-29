package dev.voidctx.sentinel.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.voidctx.sentinel.core.CapabilityIds
import dev.voidctx.sentinel.core.GlobalOpMode
import dev.voidctx.sentinel.ui.components.GroupCard
import dev.voidctx.sentinel.ui.components.GroupDivider
import dev.voidctx.sentinel.ui.components.SectionHeader
import dev.voidctx.sentinel.ui.components.StatusPill
import dev.voidctx.sentinel.ui.components.capabilityStateColor
import dev.voidctx.sentinel.ui.theme.SentinelColors
import dev.voidctx.sentinel.ui.viewmodel.SentinelUiState
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TopAppBar

@Composable
fun FirstLaunchScreen(
    state: SentinelUiState,
    onSelectMode: (GlobalOpMode) -> Unit,
) {
    val scrollBehavior = MiuixScrollBehavior()
    var selected by remember(state.recommendedMode) { mutableStateOf(state.recommendedMode) }

    Scaffold(
        containerColor = SentinelColors.Black,
        topBar = {
            TopAppBar(
                title = "Sentinel",
                largeTitle = "Sentinel",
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
                bottom = 36.dp,
            ),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            item {
                Text(
                    "Choose your global operating mode. Sentinel never silently switches between backends.",
                    color = SentinelColors.TextSecondary,
                    fontSize = 14.sp,
                    lineHeight = 20.sp,
                    modifier = Modifier.padding(horizontal = 6.dp),
                )
            }

            item {
                SectionHeader("Detected capabilities")
                GroupCard {
                    val caps = listOf(
                        CapabilityIds.ROOT_AVAILABLE,
                        CapabilityIds.EBPF_SYSCALL,
                        CapabilityIds.EBPF_BPFFS,
                        CapabilityIds.KERNEL_LKM_SUPPORT,
                        CapabilityIds.EBPF_LSM,
                        CapabilityIds.ROOT_IPTABLES,
                    ).mapNotNull { state.capabilities[it] }
                    caps.forEachIndexed { idx, cap ->
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(Modifier.weight(1f).padding(end = 10.dp)) {
                                Text(cap.label, color = SentinelColors.TextPrimary, fontSize = 14.5.sp, fontWeight = FontWeight.Medium)
                                cap.reason?.let {
                                    Text(it, color = SentinelColors.TextSecondary, fontSize = 12.sp)
                                }
                            }
                            StatusPill(cap.state.name, capabilityStateColor(cap.state))
                        }
                        if (idx < caps.lastIndex) GroupDivider(startPadding = 16.dp)
                    }
                }
            }

            item {
                SectionHeader("Operating mode")
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    GlobalOpMode.entries.forEach { mode ->
                        val isSelected = selected == mode
                        val isRecommended = state.recommendedMode == mode
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(18.dp))
                                .background(if (isSelected) SentinelColors.CharcoalHigh else SentinelColors.Charcoal)
                                .clickable { selected = mode }
                                .padding(horizontal = 18.dp, vertical = 16.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(mode.displayName, color = SentinelColors.TextPrimary, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
                                if (isRecommended) StatusPill("RECOMMENDED", SentinelColors.Accent)
                                else if (isSelected) StatusPill("SELECTED", SentinelColors.Accent)
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(mode.summary, color = SentinelColors.TextSecondary, fontSize = 13.sp, lineHeight = 18.sp)
                        }
                    }
                }
            }

            item {
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = { onSelectMode(selected) },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColorsPrimary(color = SentinelColors.Accent),
                ) {
                    Text("Continue in ${selected.displayName}", color = Color.White, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}
