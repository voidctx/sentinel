package dev.voidctx.sentinel.ui.navigation

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.dropShadow
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.shadow.Shadow
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.voidctx.sentinel.ui.screens.AppsScreen
import dev.voidctx.sentinel.ui.screens.DashboardScreen
import dev.voidctx.sentinel.ui.screens.ExecutionScreen
import dev.voidctx.sentinel.ui.screens.FirstLaunchScreen
import dev.voidctx.sentinel.ui.screens.NetworkScreen
import dev.voidctx.sentinel.ui.screens.SettingsScreen
import dev.voidctx.sentinel.ui.theme.SentinelColors
import dev.voidctx.sentinel.ui.viewmodel.SentinelViewModel
import top.yukonga.miuix.kmp.basic.Icon
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.icon.MiuixIcons
import top.yukonga.miuix.kmp.icon.extended.Home
import top.yukonga.miuix.kmp.icon.extended.Layers
import top.yukonga.miuix.kmp.icon.extended.Lock
import top.yukonga.miuix.kmp.icon.extended.Settings
import top.yukonga.miuix.kmp.icon.extended.Tune

private data class DockItem(val label: String, val icon: ImageVector)

private val SENTINEL_TABS = listOf(
    DockItem("Home", MiuixIcons.Home),
    DockItem("Network", MiuixIcons.Lock),
    DockItem("Execution", MiuixIcons.Tune),
    DockItem("Apps", MiuixIcons.Layers),
    DockItem("Settings", MiuixIcons.Settings),
)

@Composable
fun SentinelRoot(vm: SentinelViewModel) {
    val state by vm.ui.collectAsStateWithLifecycle()

    if (!state.loading && !state.policy.modeSelectedByUser) {
        FirstLaunchScreen(
            state = state,
            onSelectMode = { vm.selectInitialMode(it) },
        )
        return
    }

    var selectedTab by remember { mutableIntStateOf(0) }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(SentinelColors.Black)
    ) {
        when (selectedTab) {
            0 -> DashboardScreen(
                state = state,
                onRefresh = { vm.refreshHome() },
                onEmergencyLockdown = { vm.activateEmergencyLockdown() },
                onReleaseLockdown = { vm.releaseEmergencyLockdown() },
                onOpenNetwork = { selectedTab = 1 },
                onOpenExecution = { selectedTab = 2 },
            )
            1 -> NetworkScreen(state = state, vm = vm)
            2 -> ExecutionScreen(state = state, vm = vm)
            3 -> AppsScreen(state = state, vm = vm)
            4 -> SettingsScreen(state = state, vm = vm)
        }

        SentinelFloatingBottomDock(
            items = SENTINEL_TABS,
            selectedIndex = selectedTab,
            onSelect = { selectedTab = it },
            modifier = Modifier.align(Alignment.BottomCenter),
        )
    }
}

@Composable
private fun SentinelFloatingBottomDock(
    items: List<DockItem>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    modifier: Modifier = Modifier,
) {
    val navInset = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
    val bottomMargin = if (navInset > 0.dp) navInset + 8.dp else 18.dp

    Box(
        modifier = modifier
            .fillMaxWidth()
            .padding(start = 14.dp, end = 14.dp, bottom = bottomMargin),
    ) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxWidth()
                .height(60.dp)
                .dropShadow(
                    shape = CircleShape,
                    shadow = Shadow(
                        radius = 18.dp,
                        color = Color.Black,
                        alpha = 0.65f,
                    ),
                )
                .clip(CircleShape)
                .background(SentinelColors.DockSurface)
                .border(0.8.dp, SentinelColors.RimLight, CircleShape)
                .padding(5.dp),
        ) {
            val count = items.size.coerceAtLeast(1)
            val tabWidth = maxWidth / count
            val indicatorOffset by animateDpAsState(
                targetValue = tabWidth * selectedIndex.coerceIn(0, count - 1),
                animationSpec = spring(dampingRatio = 0.78f, stiffness = 420f),
                label = "dockIndicatorOffset",
            )

            Box(
                modifier = Modifier
                    .offset(x = indicatorOffset)
                    .width(tabWidth)
                    .fillMaxHeight()
                    .clip(CircleShape)
                    .background(SentinelColors.DockIndicator)
                    .border(0.6.dp, SentinelColors.Accent.copy(alpha = 0.28f), CircleShape),
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .fillMaxHeight()
                    .selectableGroup(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                items.forEachIndexed { index, item ->
                    val selected = index == selectedIndex
                    val interactionSource = remember { MutableInteractionSource() }
                    val pressed by interactionSource.collectIsPressedAsState()
                    val scale by animateFloatAsState(
                        targetValue = if (pressed) 0.92f else 1f,
                        animationSpec = spring(dampingRatio = 0.65f, stiffness = 600f),
                        label = "dockItemScale",
                    )
                    val contentColor by animateColorAsState(
                        targetValue = if (selected) SentinelColors.Accent else SentinelColors.TextSecondary,
                        animationSpec = spring(stiffness = 500f),
                        label = "dockItemTint",
                    )

                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .graphicsLayer {
                                scaleX = scale
                                scaleY = scale
                            }
                            .clip(CircleShape)
                            .clickable(
                                interactionSource = interactionSource,
                                indication = null,
                                onClick = { onSelect(index) },
                            ),
                        verticalArrangement = Arrangement.spacedBy(2.dp, Alignment.CenterVertically),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Icon(
                            imageVector = item.icon,
                            contentDescription = item.label,
                            tint = contentColor,
                            modifier = Modifier.size(20.dp),
                        )
                        Text(
                            text = item.label,
                            color = contentColor,
                            fontSize = 10.sp,
                            lineHeight = 12.sp,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            maxLines = 1,
                            softWrap = false,
                            overflow = TextOverflow.Clip,
                        )
                    }
                }
            }
        }
    }
}
