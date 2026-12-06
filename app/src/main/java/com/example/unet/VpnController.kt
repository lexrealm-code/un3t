package com.example.unet

import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.example.model.UNetConnectionState

class VpnController(private val context: Context) {

  private val manager = UNetManager.getInstance(context)

  fun prepareVpnIntent(): Intent? = VpnService.prepare(context)

  fun startVpnService() {
    manager.updateConnectionState(UNetConnectionState.CONNECTING)
    val intent = Intent(context, UNetService::class.java).apply {
      action = UNetService.ACTION_START
      putExtra(UNetService.EXTRA_APP_STARTED, true)
    }
    ContextCompat.startForegroundService(context, intent)
  }

  fun stopVpnService() {
    val intent = Intent(context, UNetService::class.java).apply {
      action = UNetService.ACTION_STOP
    }
    context.startService(intent)
  }
}
