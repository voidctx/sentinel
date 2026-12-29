package dev.voidctx.sentinel.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.voidctx.sentinel.core.GlobalOpMode
import dev.voidctx.sentinel.core.ResolvedUidEntry
import dev.voidctx.sentinel.ui.components.FilterChipPill
import dev.voidctx.sentinel.ui.components.GroupCard
import dev.voidctx.sentinel.ui.components.GroupDivider
import dev.voidctx.sentinel.ui.components.LightweightSearchBar
import dev.voidctx.sentinel.ui.components.MetaBadge
import dev.voidctx.sentinel.ui.components.SectionHeader
import dev.voidctx.sentinel.ui.components.StatusPill
import dev.voidctx.sentinel.ui.components.groupedRowShape
import dev.voidctx.sentinel.ui.components.moduleStatusColor
import dev.voidctx.sentinel.ui.theme.SentinelColors
import dev.voidctx.sentinel.ui.viewmodel.SentinelUiState
import dev.voidctx.sentinel.ui.viewmodel.SentinelViewModel
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.Refresh

@Composable
fun ExecutionScreen(
    state: SentinelUiState,
    vm: SentinelViewModel,
) {
    val scrollBehavior = MiuixScrollBehavior()
    var query by remember { mutableStateOf("") }
    var filterIdx by remember { mutableIntStateOf(0) }
    var openSharedUid by remember { mutableStateOf<ResolvedUidEntry?>(null) }

    LaunchedEffect(Unit) { vm.ensureUidCatalogLoaded() }

    val exec = state.policy.execution
    val isRootMode = state.policy.mode == GlobalOpMode.ROOT
    val filtered = remember(state.uidCatalog, query, filterIdx, exec.allowedUids) {
        filterUidEntries(state.uidCatalog, query, filterIdx) { it.isCritical || it.uid in exec.allowedUids }
    }

    Scaffold(
        containerColor = SentinelColors.Black,
        topBar = {
            TopAppBar(
                title = "Execution",
                largeTitle = "Execution",
                color = SentinelColors.Black,
                scrollBehavior = scrollBehavior,
                actions = {
                    IconButton(onClick = { vm.ensureUidCatalogLoaded(force = true) }) {
                        Icon(MiuixIcons.Refresh, contentDescription = "Refresh", tint = SentinelColors.TextSecondary)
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
                top = innerPadding.calculateTopPadding() + 6.dp,
                bottom = 112.dp,
            ),
        ) {
            item(key = "exec_controls") {
                GroupCard {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 13.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text("Execution policy", color = SentinelColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
                            Text(
                                if (isRootMode) "Root mode: pm suspend only (eBPF/.ko prohibited)"
                                else state.executionHealth?.detail ?: "Kernel mode (BPF LSM / .ko)",
                                color = SentinelColors.TextSecondary,
                                fontSize = 12.sp,
                            )
                        }
                        state.executionHealth?.let { StatusPill(it.status.label, moduleStatusColor(it.status)) }
                    }
                    GroupDivider(startPadding = 16.dp)
                    CompactSwitchRow("Enable execution policy", exec.enabled) { vm.setExecutionEnabled(it) }
                    GroupDivider(startPadding = 16.dp)

                    CompactSwitchRow(
                        title = "Kernel pre-exec veto (BPF LSM / .ko)",
                        checked = false,
                        enabled = !isRootMode && state.ebpfAvailable,
                        onCheckedChange = {},
                    )
                    if (isRootMode) {
                        Text(
                            "Disabled in Root Mode — requires Kernel Mode (eBPF / .ko).",
                            color = SentinelColors.TextTertiary,
                            fontSize = 11.5.sp,
                            modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 10.dp),
                        )
                    }
                }

                Spacer(Modifier.height(10.dp))
                LightweightSearchBar(query = query, onQueryChange = { query = it }, placeholder = "Search apps or UIDs")
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    UID_FILTERS.forEachIndexed { idx, label ->
                        FilterChipPill(text = label, selected = filterIdx == idx, onClick = { filterIdx = idx })
                    }
                }
                SectionHeader(
                    if (state.catalogLoading) "Loading all UIDs…"
                    else "Identities (${filtered.size} of ${state.uidCatalog.size})"
                )
            }

            itemsIndexed(filtered, key = { _, e -> "exec_${e.uid}" }) { idx, entry ->
                val allowed = entry.isCritical || entry.uid in exec.allowedUids
                if (entry.isShared) {
                    SharedUidRow(
                        entry = entry,
                        shape = groupedRowShape(idx, filtered.size),
                        showDivider = idx < filtered.lastIndex,
                        onClick = { openSharedUid = entry },
                    )
                } else {
                    UidSwitchRow(
                        entry = entry,
                        checked = allowed,
                        enabled = !entry.isCritical,
                        shape = groupedRowShape(idx, filtered.size),
                        showDivider = idx < filtered.lastIndex,
                        trailingBadge = if (!entry.isCritical) {
                            {
                                MetaBadge(
                                    label = "+15m",
                                    accent = true,
                                    modifier = Modifier.clickable { vm.tempAllowExecutionUid(entry.uid) },
                                )
                            }
                        } else null,
                        onCheckedChange = { allow -> vm.toggleExecutionUidAllow(entry.uid, allow) },
                    )
                }
            }
        }
    }

    openSharedUid?.let { shared ->
        SharedUidPackagesDialog(
            entry = shared,
            note = "Per-package toggles use Android `pm suspend`/`unsuspend` individually for each package sharing UID ${shared.uid}.",
            isPackageAllowed = { pkg ->
                if (pkg.packageName in exec.deniedPackages) false
                else if (pkg.packageName in exec.allowedPackages) true
                else shared.isCritical || shared.uid in exec.allowedUids
            },
            onTogglePackage = { pkg, allow -> vm.toggleSharedPackageExecution(pkg.packageName, allow) },
            onDismiss = { openSharedUid = null },
        )
    }
}
