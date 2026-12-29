package dev.voidctx.sentinel.boot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import dev.voidctx.sentinel.SentinelApplication
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        if (action != Intent.ACTION_LOCKED_BOOT_COMPLETED && action != Intent.ACTION_BOOT_COMPLETED) {
            return
        }
        val app = context.applicationContext as? SentinelApplication ?: return
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                if (app.recoveryManager.isSafeMode()) {
                    return@launch
                }
                val policy = app.policyEngine.policy()
                if (!policy.bootAutoApply) {
                    return@launch
                }
                app.capabilities.refresh()
                if (policy.network.enabled) {
                    app.firewallModule.applyCurrent()
                }
                if (policy.execution.enabled) {
                    app.executionModule.applyCurrent()
                }
                app.integrityModule.runVerification()
            } finally {
                pending.finish()
            }
        }
    }
}
