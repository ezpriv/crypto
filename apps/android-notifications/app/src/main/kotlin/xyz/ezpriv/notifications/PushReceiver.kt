package xyz.ezpriv.notifications

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class PushReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        Push.show(context, mapOf("ezpriv" to (intent.getStringExtra("ezpriv") ?: "")))
    }
}
