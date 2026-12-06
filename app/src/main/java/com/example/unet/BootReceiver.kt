package com.example.unet

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

class BootReceiver : BroadcastReceiver() {
  override fun onReceive(context: Context, intent: Intent?) {
    val action = intent?.action ?: return
    if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
      return
    }
    val manager = UNetManager.getInstance(context)
    if (!manager.preferences.autoStart) return

    // Only auto-start if user has already granted VPN consent previously
    if (VpnService.prepare(context) == null) {
      manager.logger.log("Auto-starting UNet after boot")
      VpnController(context).startVpnService()
    }
  }
}
