package dev.voidctx.sentinel

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.LaunchedEffect
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.voidctx.sentinel.ui.navigation.SentinelRoot
import dev.voidctx.sentinel.ui.theme.SentinelTheme
import dev.voidctx.sentinel.ui.viewmodel.SentinelViewModel

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        val app = application as SentinelApplication
        val vm = ViewModelProvider(this, SentinelViewModel.Factory(app))[SentinelViewModel::class.java]

        setContent {
            val state = vm.ui.collectAsStateWithLifecycle().value
            val lockdownActive = state.policy.emergencyProfile.lockdownActive
            LaunchedEffect(lockdownActive) {
                if (lockdownActive) {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }
            SentinelTheme {
                SentinelRoot(vm = vm)
            }
        }
    }
}
