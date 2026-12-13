package xyz.ezpriv.notifications

import android.app.Activity
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.widget.TextView

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= 33) requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 1)
        setContentView(TextView(this).apply {
            text = "ezpriv notifications\nWaiting for a push"
            textSize = 20f
            gravity = Gravity.CENTER
        })
    }
}
