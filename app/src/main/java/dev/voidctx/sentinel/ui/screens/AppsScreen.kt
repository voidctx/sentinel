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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.nestedscroll.nestedScroll
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.voidctx.sentinel.core.ResolvedPackage
import dev.voidctx.sentinel.ui.components.AppIcon
import dev.voidctx.sentinel.ui.components.ConfirmActionDialog
import dev.voidctx.sentinel.ui.components.FilterChipPill
import dev.voidctx.sentinel.ui.components.GroupDivider
import dev.voidctx.sentinel.ui.components.LightweightSearchBar
import dev.voidctx.sentinel.ui.components.MetaBadge
import dev.voidctx.sentinel.ui.components.SectionHeader
import dev.voidctx.sentinel.ui.components.groupedRowShape
import dev.voidctx.sentinel.ui.theme.SentinelColors
import dev.voidctx.sentinel.ui.viewmodel.SentinelUiState
import dev.voidctx.sentinel.ui.viewmodel.SentinelViewModel
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.IconButton
import top.yukonga.miuix.kmp.basic.MiuixScrollBehavior
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.ChevronForward
import top.yukonga.miuix.kmp.icon.extended.Refresh
import top.yukonga.miuix.kmp.window.WindowDialog

private val APP_FILTERS = listOf("All", "User", "System", "Disabled")

@Composable
fun AppsScreen(
    state: SentinelUiState,
    vm: SentinelViewModel,
) {
    val scrollBehavior = MiuixScrollBehavior()
    var query by remember { mutableStateOf("") }
    var filterIdx by remember { mutableIntStateOf(0) }
    var selectedApp by remember { mutableStateOf<ResolvedPackage?>(null) }
    var pendingUninstall by remember { mutableStateOf<ResolvedPackage?>(null) }

    LaunchedEffect(Unit) { vm.ensurePackagesLoaded() }

    val filtered = remember(state.packages, query, filterIdx) {
        val q = query.trim().lowercase()
        state.packages.filter { pkg ->
            val okFilter = when (filterIdx) {
                1 -> !pkg.isSystemApp
                2 -> pkg.isSystemApp
                3 -> !pkg.isEnabled
                else -> true
            }
            if (!okFilter) return@filter false
            if (q.isEmpty()) return@filter true
            pkg.label.lowercase().contains(q) ||
                pkg.packageName.lowercase().contains(q) ||
                pkg.uid.toString().contains(q)
        }
    }

    Scaffold(
        containerColor = SentinelColors.Black,
        topBar = {
            TopAppBar(
                title = "Apps",
                largeTitle = "Apps",
                color = SentinelColors.Black,
                scrollBehavior = scrollBehavior,
                actions = {
                    IconButton(onClick = { vm.ensurePackagesLoaded(force = true) }) {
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
            item(key = "apps_top") {
                LightweightSearchBar(
                    query = query,
                    onQueryChange = { query = it },
                    placeholder = "Search apps, package or UID",
                )
                Spacer(Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    APP_FILTERS.forEachIndexed { idx, label ->
                        FilterChipPill(text = label, selected = filterIdx == idx, onClick = { filterIdx = idx })
                    }
                }
                SectionHeader(
                    if (state.catalogLoading) "Loading apps…"
                    else "Packages (${filtered.size} of ${state.packages.size})"
                )
            }

            itemsIndexed(filtered, key = { _, p -> "${p.uid}:${p.packageName}" }) { idx, pkg ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(groupedRowShape(idx, filtered.size))
                        .background(SentinelColors.Charcoal)
                        .clickable {
                            selectedApp = pkg
                            vm.inspectPackage(pkg.packageName)
                        }
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 11.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        AppIcon(packageName = pkg.packageName, fallbackLetter = pkg.label, size = 38.dp)
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(pkg.label, color = SentinelColors.TextPrimary, fontSize = 14.5.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(pkg.packageName, color = SentinelColors.TextTertiary, fontSize = 11.5.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Spacer(Modifier.height(3.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(5.dp)) {
                                MetaBadge("UID ${pkg.uid}")
                                if (pkg.userId > 0) MetaBadge("User ${pkg.userId}")
                                if (pkg.isSystemApp) MetaBadge("System")
                                if (!pkg.isEnabled) MetaBadge("Disabled")
                            }
                        }
                        Icon(MiuixIcons.ChevronForward, contentDescription = null, tint = SentinelColors.TextTertiary, modifier = Modifier.size(16.dp))
                    }
                    if (idx < filtered.lastIndex) GroupDivider(startPadding = 64.dp)
                }
            }
        }
    }

    selectedApp?.let { pkg ->
        val detail = state.selectedPackageDetail?.takeIf { it.packageName == pkg.packageName }
        WindowDialog(
            show = true,
            title = pkg.label,
            summary = "${pkg.packageName}  •  UID ${pkg.uid}  •  v${pkg.versionName}",
            onDismissRequest = {
                selectedApp = null
                vm.clearPackageDetail()
            },
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (detail != null) {
                    Text(
                        "Permissions: ${detail.grantedPermissions.size}/${detail.requestedPermissions.size} granted\n" +
                            "Activities: ${detail.activities.size}  •  Services: ${detail.services.size}  •  Providers: ${detail.providers.size}",
                        color = SentinelColors.TextSecondary,
                        fontSize = 12.sp,
                    )
                }
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { vm.launchPackage(pkg.packageName) }, modifier = Modifier.weight(1f)) {
                        Text("Launch", color = SentinelColors.TextPrimary, fontSize = 12.5.sp)
                    }
                    Button(
                        onClick = {
                            vm.setPackageEnabled(pkg.packageName, !pkg.isEnabled)
                            selectedApp = null
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(if (pkg.isEnabled) "Disable" else "Enable", color = SentinelColors.TextPrimary, fontSize = 12.5.sp)
                    }
                }

                Button(
                    onClick = {
                        pendingUninstall = pkg
                        selectedApp = null
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColorsPrimary(color = SentinelColors.Danger),
                ) {
                    Text("Uninstall (pm uninstall --user 0)", color = Color.White, fontSize = 12.5.sp)
                }
            }
        }
    }

    pendingUninstall?.let { pkg ->
        ConfirmActionDialog(
            show = true,
            title = "Uninstall for user 0?",
            summary = if (pkg.isSystemApp) {
                "SYSTEM APP: Runs `pm uninstall --user 0 ${pkg.packageName}`. Removing critical system packages may cause instability or boot loops."
            } else {
                "Runs `pm uninstall --user 0 ${pkg.packageName}`."
            },
            confirmText = "Uninstall",
            isDestructive = true,
            onDismiss = { pendingUninstall = null },
            onConfirm = { vm.uninstallPackageForUser(pkg.packageName) },
        )
    }
}
