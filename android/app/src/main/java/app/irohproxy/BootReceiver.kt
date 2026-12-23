package app.irohproxy

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Reconnects after a reboot or an app update, if the user was connected without the VPN (with it,
 *  Always-on VPN does this). */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        if (Prefs(ctx).resumeSpec != null) ProxyService.resume(ctx)
    }
}
