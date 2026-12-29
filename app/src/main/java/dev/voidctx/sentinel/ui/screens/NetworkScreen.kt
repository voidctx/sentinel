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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.voidctx.sentinel.core.ResolvedUidEntry
import dev.voidctx.sentinel.core.UidKind
import dev.voidctx.sentinel.ui.components.AppIcon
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
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.Switch
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.ChevronForward
import top.yukonga.miuix.kmp.icon.extended.Refresh
import top.yukonga.miuix.kmp.window.WindowDialog

internal val UID_FILTERS = listOf("All", "Apps", "System", "Daemons", "Shared", "Isolated", "Allowed", "Blocked")

internal fun filterUidEntries(
    catalog: List<ResolvedUidEntry>,
    query: String,
    filterIdx: Int,
    isAllowed: (ResolvedUidEntry) -> Boolean,
): List<ResolvedUidEntry> {
    val q = query.trim().lowercase()
    return catalog.filter { e ->
        val matches = when (filterIdx) {
            1 -> e.packages.isNotEmpty() && !e.isSystem
            2 -> e.isSystem
            3 -> e.kind == UidKind.SYSTEM_DAEMON || e.kind == UidKind.CRITICAL
            4 -> e.isShared
            5 -> e.kind == UidKind.ISOLATED || e.kind == UidKind.SDK_SANDBOX
            6 -> isAllowed(e)
            7 -> !isAllowed(e)
            else -> true
        }
        if (!matches) return@filter false
        if (q.isEmpty()) return@filter true
        e.uid.toString().contains(q) ||
            e.title.lowercase().contains(q) ||
            e.subtitle.lowercase().contains(q) ||
            e.packages.any { it.label.lowercase().contains(q) || it.packageName.lowercase().contains(q) }
    }
}

@Composable
fun NetworkScreen(
    state: SentinelUiState,
    vm: SentinelViewModel,
) {
    val scrollBehavior = MiuixScrollBehavior()
    var query by remember { mutableStateOf("") }
    var filterIdx by remember { mutableIntStateOf(0) }
    var openSharedUid by remember { mutableStateOf<ResolvedUidEntry?>(null) }

    LaunchedEffect(Unit) { vm.ensureUidCatalogLoaded() }

    val net = state.policy.network
    val filtered = remember(state.uidCatalog, query, filterIdx, net.allowedUids) {
        filterUidEntries(state.uidCatalog, query, filterIdx) { it.uid in net.allowedUids }
    }

    Scaffold(
        containerColor = SentinelColors.Black,
        topBar = {
            TopAppBar(
                title = "Network",
                largeTitle = "Network",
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
            item(key = "net_controls") {
                GroupCard {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 13.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text("Default-deny firewall", color = SentinelColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Medium)
                            Text(state.networkHealth?.backendUsed ?: state.policy.mode.displayName, color = SentinelColors.TextSecondary, fontSize = 12.sp)
                        }
                        state.networkHealth?.let { StatusPill(it.status.label, moduleStatusColor(it.status)) }
                    }
                    GroupDivider(startPadding = 16.dp)
                    CompactSwitchRow("Enable firewall", net.enabled) { c -> vm.updateNetworkPolicy { it.copy(enabled = c) } }
                    GroupDivider(startPadding = 16.dp)
                    CompactSwitchRow("Default deny", net.defaultDeny) { c -> vm.updateNetworkPolicy { it.copy(defaultDeny = c) } }
                    GroupDivider(startPadding = 16.dp)
                    CompactSwitchRow("IPv4", net.ipv4) { c -> vm.updateNetworkPolicy { it.copy(ipv4 = c) } }
                    GroupDivider(startPadding = 16.dp)
                    CompactSwitchRow("IPv6", net.ipv6) { c -> vm.updateNetworkPolicy { it.copy(ipv6 = c) } }
                    GroupDivider(startPadding = 16.dp)
                    CompactSwitchRow("TCP", net.allowTcp) { c -> vm.updateNetworkPolicy { it.copy(allowTcp = c) } }
                    GroupDivider(startPadding = 16.dp)
                    CompactSwitchRow("UDP", net.allowUdp) { c -> vm.updateNetworkPolicy { it.copy(allowUdp = c) } }
                    GroupDivider(startPadding = 16.dp)
                    CompactSwitchRow("ICMP", net.allowIcmp) { c -> vm.updateNetworkPolicy { it.copy(allowIcmp = c) } }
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

            itemsIndexed(filtered, key = { _, e -> "net_${e.uid}" }) { idx, entry ->
                val allowed = entry.uid in net.allowedUids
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
                        enabled = true,
                        shape = groupedRowShape(idx, filtered.size),
                        showDivider = idx < filtered.lastIndex,
                        onCheckedChange = { enable ->
                            vm.updateNetworkPolicy { p ->
                                p.copy(
                                    allowedUids = if (enable) p.allowedUids + entry.uid else p.allowedUids - entry.uid,
                                    blockedUids = if (enable) p.blockedUids - entry.uid else p.blockedUids + entry.uid,
                                )
                            }
                        },
                    )
                }
            }
        }
    }

    openSharedUid?.let { shared ->
        SharedUidPackagesDialog(
            entry = shared,
            note = "Kernel UID filtering (iptables / eBPF) matches by UID ${shared.uid}, not package name. Individual package toggles are saved for granular policy tracking and future kernel-hook isolation.",
            isPackageAllowed = { pkg ->
                if (pkg.packageName in net.blockedPackages) false
                else if (pkg.packageName in net.allowedPackages) true
                else shared.uid in net.allowedUids
            },
            onTogglePackage = { pkg, allow -> vm.toggleSharedPackageNetwork(pkg.packageName, allow) },
            onDismiss = { openSharedUid = null },
        )
    }
}

@Composable
internal fun CompactSwitchRow(
    title: String,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 11.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            title,
            color = if (enabled) SentinelColors.TextPrimary else SentinelColors.TextTertiary,
            fontSize = 15.sp,
            fontWeight = FontWeight.Medium,
        )
        Switch(checked = checked, onCheckedChange = onCheckedChange, enabled = enabled)
    }
}

@Composable
internal fun SharedUidRow(
    entry: ResolvedUidEntry,
    shape: androidx.compose.ui.graphics.Shape,
    showDivider: Boolean,
    onClick: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(SentinelColors.Charcoal)
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {

            AppIcon(packageName = null, fallbackLetter = entry.title, size = 38.dp)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(entry.title, color = SentinelColors.TextPrimary, fontSize = 14.5.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(entry.subtitle, color = SentinelColors.TextTertiary, fontSize = 11.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Spacer(Modifier.height(3.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                    MetaBadge("UID ${entry.uid}")
                    MetaBadge("Shared ${entry.packages.size}", accent = true)
                    if (entry.isCritical) MetaBadge("Critical")
                }
            }
            Icon(MiuixIcons.ChevronForward, contentDescription = null, tint = SentinelColors.TextTertiary, modifier = Modifier.size(16.dp))
        }
        if (showDivider) GroupDivider(startPadding = 64.dp)
    }
}

@Composable
internal fun SharedUidPackagesDialog(
    entry: ResolvedUidEntry,
    note: String,
    isPackageAllowed: (dev.voidctx.sentinel.core.ResolvedPackage) -> Boolean,
    onTogglePackage: (dev.voidctx.sentinel.core.ResolvedPackage, Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    WindowDialog(
        show = true,
        title = entry.title,
        summary = "UID ${entry.uid} • ${entry.packages.size} packages",
        onDismissRequest = onDismiss,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(note, color = SentinelColors.Warning, fontSize = 11.5.sp, lineHeight = 15.sp)
            Spacer(Modifier.height(2.dp))
            LazyColumn(
                modifier = Modifier.fillMaxWidth().height(260.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                itemsIndexed(entry.packages, key = { _, p -> p.packageName }) { _, pkg ->
                    val allowed = isPackageAllowed(pkg)
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        AppIcon(packageName = pkg.packageName, fallbackLetter = pkg.label, size = 32.dp)
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text(pkg.label, color = SentinelColors.TextPrimary, fontSize = 13.5.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(pkg.packageName, color = SentinelColors.TextTertiary, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        Switch(checked = allowed, onCheckedChange = { onTogglePackage(pkg, it) })
                    }
                }
            }
            Button(onClick = onDismiss, modifier = Modifier.fillMaxWidth()) {
                Text("Done", color = SentinelColors.TextPrimary)
            }
        }
    }
}

@Composable
internal fun UidSwitchRow(
    entry: ResolvedUidEntry,
    checked: Boolean,
    enabled: Boolean,
    shape: androidx.compose.ui.graphics.Shape,
    showDivider: Boolean,
    trailingBadge: (@Composable () -> Unit)? = null,
    onCheckedChange: (Boolean) -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(SentinelColors.Charcoal)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            AppIcon(
                packageName = entry.packages.firstOrNull()?.packageName,
                fallbackLetter = entry.title,
                size = 38.dp,
            )
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(entry.title, color = SentinelColors.TextPrimary, fontSize = 14.5.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(entry.subtitle, color = SentinelColors.TextTertiary, fontSize = 11.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Spacer(Modifier.height(3.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalAlignment = Alignment.CenterVertically) {
                    MetaBadge("UID ${entry.uid}")
                    if (entry.userId > 0) MetaBadge("User ${entry.userId}")
                    if (entry.isCritical) MetaBadge("Critical", accent = true)
                    else if (entry.isSystem) MetaBadge("System")
                    trailingBadge?.invoke()
                }
            }
            Spacer(Modifier.width(8.dp))
            Switch(checked = checked, onCheckedChange = { if (enabled) onCheckedChange(it) }, enabled = enabled)
        }
        if (showDivider) GroupDivider(startPadding = 64.dp)
    }
}
